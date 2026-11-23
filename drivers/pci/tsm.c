// SPDX-License-Identifier: GPL-2.0
/*
 * Interface with platform TEE Security Manager (TSM) objects as defined by
 * PCIe r7.0 section 11 TEE Device Interface Security Protocol (TDISP)
 *
 * Copyright(c) 2024-2025 Intel Corporation. All rights reserved.
 */

#define dev_fmt(fmt) "PCI/TSM: " fmt

#include <linux/bitfield.h>
#include <linux/ioport.h>
#include <linux/iommufd.h>
#include <linux/jiffies.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/pci-doe.h>
#include <linux/pci-tsm.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/sysfs.h>
#include <linux/tsm.h>
#include <linux/unaligned.h>
#include <linux/xarray.h>
#include "pci.h"

/*
 * Provide a read/write lock against the init / exit of pdev tsm
 * capabilities and arrival/departure of a TSM instance
 */
DECLARE_RWSEM(pci_tsm_rwsem);
EXPORT_SYMBOL_GPL(pci_tsm_rwsem);

/*
 * Count of TSMs registered that support physical link operations vs device
 * security state management.
 */
static int pci_tsm_link_count;
static int pci_tsm_devsec_count;

static const struct pci_tsm_ops *to_pci_tsm_ops(struct pci_tsm *tsm)
{
	return tsm->tsm_dev->pci_ops;
}

struct tsm_dev *pci_tsm_get_device(struct pci_dev *pdev)
{
	const struct pci_tsm_ops *ops;
	struct tsm_dev *tsm_dev;

	guard(rwsem_read)(&pci_tsm_rwsem);
	if (!pdev->tsm)
		return NULL;

	tsm_dev = pdev->tsm->tsm_dev;
	ops = tsm_dev->pci_ops;
	if (!ops->viommu_get_ops)
		return NULL;
	return tsm_get(tsm_dev);
}
EXPORT_SYMBOL_GPL(pci_tsm_get_device);

static inline bool is_dsm(struct pci_dev *pdev)
{
	return pdev->tsm && pdev->tsm->dsm_dev == pdev;
}

static inline bool has_tee(struct pci_dev *pdev)
{
	return pdev->devcap & PCI_EXP_DEVCAP_TEE;
}

/* 'struct pci_tsm_pf0' wraps 'struct pci_tsm' when ->dsm_dev == ->pdev (self) */
static struct pci_tsm_pf0 *to_pci_tsm_pf0(struct pci_tsm *tsm)
{
	/*
	 * All "link" TSM contexts reference the device that hosts the DSM
	 * interface for a set of devices. Walk to the DSM device and cast its
	 * ->tsm context to a 'struct pci_tsm_pf0 *'.
	 */
	struct pci_dev *pf0 = tsm->dsm_dev;

	if (!is_pci_tsm_pf0(pf0) || !is_dsm(pf0)) {
		pci_WARN_ONCE(tsm->pdev, 1, "invalid context object\n");
		return NULL;
	}

	return container_of(pf0->tsm, struct pci_tsm_pf0, base_tsm);
}

static inline bool is_devsec(struct pci_dev *pdev)
{
	return pdev->tsm && pdev->tsm->dsm_dev == NULL;
}

/* 'struct pci_tsm_devsec' wraps 'struct pci_tsm' when ->dsm_dev == NULL */
struct pci_tsm_devsec *to_pci_tsm_devsec(struct pci_tsm *tsm)
{
	struct pci_dev *pdev = tsm->pdev;

	if (!is_devsec(pdev) || !has_tee(pdev)) {
		pci_WARN_ONCE(pdev, 1, "invalid context object\n");
		return NULL;
	}

	return container_of(tsm, struct pci_tsm_devsec, base_tsm);
}
EXPORT_SYMBOL_GPL(to_pci_tsm_devsec);

static void tsm_remove(struct pci_tsm *tsm)
{
	struct pci_dev *pdev;

	if (!tsm)
		return;

	pdev = tsm->pdev;
	to_pci_tsm_ops(tsm)->remove(tsm);
	pdev->tsm = NULL;
}
DEFINE_FREE(tsm_remove, struct pci_tsm *, if (_T) tsm_remove(_T))

static void pci_tsm_walk_fns(struct pci_dev *pdev,
			     int (*cb)(struct pci_dev *pdev, void *data),
			     void *data)
{
	/* Walk subordinate physical functions */
	for (int i = 0; i < 8; i++) {
		struct pci_dev *pf __free(pci_dev_put) = pci_get_slot(
			pdev->bus, PCI_DEVFN(PCI_SLOT(pdev->devfn), i));

		if (!pf)
			continue;

		/* on entry function 0 has already run @cb */
		if (i > 0)
			cb(pf, data);

		/* walk virtual functions of each pf */
		for (int j = 0; j < pci_num_vf(pf); j++) {
			struct pci_dev *vf __free(pci_dev_put) =
				pci_get_domain_bus_and_slot(
					pci_domain_nr(pf->bus),
					pci_iov_virtfn_bus(pf, j),
					pci_iov_virtfn_devfn(pf, j));

			if (!vf)
				continue;

			cb(vf, data);
		}
	}

	/*
	 * Walk downstream devices, assumes that an upstream DSM is
	 * limited to downstream physical functions
	 */
	if (pci_pcie_type(pdev) == PCI_EXP_TYPE_UPSTREAM && is_dsm(pdev))
		pci_walk_bus(pdev->subordinate, cb, data);
}

static void pci_tsm_walk_fns_reverse(struct pci_dev *pdev,
				     int (*cb)(struct pci_dev *pdev,
					       void *data),
				     void *data)
{
	/* Reverse walk downstream devices */
	if (pci_pcie_type(pdev) == PCI_EXP_TYPE_UPSTREAM && is_dsm(pdev))
		pci_walk_bus_reverse(pdev->subordinate, cb, data);

	/* Reverse walk subordinate physical functions */
	for (int i = 7; i >= 0; i--) {
		struct pci_dev *pf __free(pci_dev_put) = pci_get_slot(
			pdev->bus, PCI_DEVFN(PCI_SLOT(pdev->devfn), i));

		if (!pf)
			continue;

		/* reverse walk virtual functions */
		for (int j = pci_num_vf(pf) - 1; j >= 0; j--) {
			struct pci_dev *vf __free(pci_dev_put) =
				pci_get_domain_bus_and_slot(
					pci_domain_nr(pf->bus),
					pci_iov_virtfn_bus(pf, j),
					pci_iov_virtfn_devfn(pf, j));

			if (!vf)
				continue;
			cb(vf, data);
		}

		/* on exit, caller will run @cb on function 0 */
		if (i > 0)
			cb(pf, data);
	}
}

static void link_sysfs_disable(struct pci_dev *pdev)
{
	sysfs_update_group(&pdev->dev.kobj, &pci_tsm_auth_attr_group);
	sysfs_update_group(&pdev->dev.kobj, &pci_tsm_attr_group);
}

static void link_sysfs_enable(struct pci_dev *pdev)
{
	bool tee = has_tee(pdev);

	pci_dbg(pdev, "%s Security Manager detected (%s%s%s)\n",
		pdev->tsm ? "Device" : "Platform TEE",
		pdev->ide_cap ? "IDE" : "", pdev->ide_cap && tee ? " " : "",
		tee ? "TEE" : "");

	sysfs_update_group(&pdev->dev.kobj, &pci_tsm_auth_attr_group);
	sysfs_update_group(&pdev->dev.kobj, &pci_tsm_attr_group);
}

static int probe_fn(struct pci_dev *pdev, void *dsm)
{
	struct pci_dev *dsm_dev = dsm;
	const struct pci_tsm_ops *ops = to_pci_tsm_ops(dsm_dev->tsm);

	pdev->tsm = ops->probe(dsm_dev->tsm->tsm_dev, pdev);
	pci_dbg(pdev, "setup TSM context: DSM: %s status: %s\n",
		pci_name(dsm_dev), pdev->tsm ? "success" : "failed");
	if (pdev->tsm)
		link_sysfs_enable(pdev);
	return 0;
}

static int __pci_tsm_connect(struct pci_dev *pdev, struct tsm_dev *tsm_dev)
{
	int rc;
	struct pci_tsm_pf0 *tsm_pf0;
	const struct pci_tsm_ops *ops = tsm_dev->pci_ops;

	/* connect() mutually exclusive with subfunction pci_tsm_init() */
	lockdep_assert_held_write(&pci_tsm_rwsem);

	struct pci_tsm *pci_tsm __free(tsm_remove) = ops->probe(tsm_dev, pdev);
	if (!pci_tsm)
		return -ENXIO;

	pdev->tsm = pci_tsm;
	tsm_pf0 = to_pci_tsm_pf0(pdev->tsm);

	/* mutex_intr assumes connect() is always sysfs/user driven */
	ACQUIRE(mutex_intr, lock)(&tsm_pf0->lock);
	if ((rc = ACQUIRE_ERR(mutex_intr, &lock)))
		return rc;

	rc = ops->connect(pdev);
	if (rc)
		return rc;

	pdev->tsm = no_free_ptr(pci_tsm);

	/*
	 * Now that the DSM is established, probe() all the potential
	 * dependent functions. Failure to probe a function is not fatal
	 * to connect(), it just disables subsequent security operations
	 * for that function.
	 *
	 * Note this is done unconditionally, without regard to finding
	 * PCI_EXP_DEVCAP_TEE on the dependent function, for robustness. The DSM
	 * is the ultimate arbiter of security state relative to a given
	 * interface id, and if it says it can manage TDISP state of a function,
	 * let it.
	 */
	if (has_tee(pdev))
		pci_tsm_walk_fns(pdev, probe_fn, pdev);
	return 0;
}

static int pci_tsm_connect(struct pci_dev *pdev, struct tsm_dev *tsm_dev)
{
	int rc;

	if (!tsm_trylock_registration(tsm_dev))
		return -ENODEV;

	rc = __pci_tsm_connect(pdev, tsm_dev);
	tsm_unlock_registration(tsm_dev);
	return rc;
}

static ssize_t connect_show(struct device *dev, struct device_attribute *attr,
			    char *buf)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct tsm_dev *tsm_dev;
	int rc;

	ACQUIRE(rwsem_read_intr, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_read_intr, &lock)))
		return rc;

	if (!pdev->tsm)
		return sysfs_emit(buf, "\n");

	tsm_dev = pdev->tsm->tsm_dev;
	return sysfs_emit(buf, "%s\n", dev_name(&tsm_dev->dev));
}

/* Is @tsm_dev managing physical link / session properties... */
static bool is_link_tsm(struct tsm_dev *tsm_dev)
{
	return tsm_dev && tsm_dev->pci_ops && tsm_dev->pci_ops->link_ops.probe;
}

/* ...or is @tsm_dev managing device security state ? */
static bool is_devsec_tsm(struct tsm_dev *tsm_dev)
{
	return tsm_dev && tsm_dev->pci_ops && tsm_dev->pci_ops->devsec_ops.lock;
}

/*
 * Driver core already holds pdev->dev.mutex. Guest PCI/TSM operations take
 * that mutex before pci_tsm_rwsem, so the read acquisition can wait here.
 * The device mutex and refusal to unlock a driver-attached device keep
 * pdev->tsm unchanged through DMA configuration and driver attachment.
 */
int pci_tsm_dma_prepare(struct pci_dev *pdev)
{
	const struct pci_tsm_ops *ops;
	struct pci_tsm *tsm;
	int ret = 0;

	device_lock_assert(&pdev->dev);
	if (!pdev->dev.driver)
		return 0;

	down_read(&pci_tsm_rwsem);

	tsm = pdev->tsm;
	if (!tsm || !is_devsec_tsm(tsm->tsm_dev))
		goto out;

	ops = to_pci_tsm_ops(tsm);
	if (!ops->dma_enable)
		goto out;

	/* driver_managed_dma is unsupported. */
	if (to_pci_driver(pdev->dev.driver)->driver_managed_dma) {
		ret = -EOPNOTSUPP;
		goto out;
	}

	if (!device_cc_accepted(&pdev->dev)) {
		ret = -EACCES;
		goto out;
	}

	/*
	 * pdev->tsm does not hold a TSM user reference. Take one so
	 * tsm_unregister() waits until pci_tsm_dma_cleanup() finishes
	 * calling dma_disable(). tsm_get() also references the TSM device
	 * and module containing the callbacks.
	 *
	 * tsm_dma_pinned records whether DMA setup holds this reference;
	 * pdev->tsm can also be set when no PCI driver is attached.
	 */
	if (IS_ERR(tsm_get(tsm->tsm_dev))) {
		ret = -ENODEV;
		goto out;
	}

	pdev->tsm_dma_pinned = true;
out:
	up_read(&pci_tsm_rwsem);
	return ret;
}

int pci_tsm_dma_enable(struct pci_dev *pdev)
{
	device_lock_assert(&pdev->dev);
	if (!pdev->tsm_dma_pinned)
		return 0;

	return to_pci_tsm_ops(pdev->tsm)->dma_enable(pdev);
}

void pci_tsm_dma_cleanup(struct pci_dev *pdev)
{
	const struct pci_tsm_ops *ops;
	struct tsm_dev *tsm_dev;
	int ret;

	device_lock_assert(&pdev->dev);
	if (!pdev->tsm_dma_pinned)
		return;

	ops = to_pci_tsm_ops(pdev->tsm);
	tsm_dev = pdev->tsm->tsm_dev;
	ret = ops->dma_disable(pdev);
	if (ret)
		/* TODO: Prevent DMA to private memory before releasing the TSM reference. */
		pci_err(pdev, "Failed to revoke confidential DMA (%d)\n", ret);
	pdev->tsm_dma_pinned = false;
	tsm_put_device(tsm_dev);
}

/**
 * pci_tsm_trylock_association() - Lock and check a PCI function's TSM state
 * @tsm: struct pci_tsm kept allocated by the caller throughout the operation
 *
 * For a TSM implementing devsec_ops, first trylock tsm->pdev->dev.mutex to
 * prevent PCI driver attachment during MMIO validation and device setup.
 * Then acquire pci_tsm_rwsem for write before checking that tsm->pdev->tsm
 * still points to @tsm. A TSM implementing link_ops only needs the rwsem.
 *
 * Host disconnect holds pci_tsm_rwsem for write; guest unlock also
 * holds pdev->dev.mutex. Both unregister attestation, which waits for
 * running CTLV ioctls by taking ctlv::registration_lock for write.
 *
 * evidence-accept holds that registration lock for read when calling
 * this helper. It must return -EAGAIN rather than wait for the locks
 * held by disconnect or unlock, otherwise neither call can finish.
 *
 * Return: @tsm with the locks held, ERR_PTR(-EAGAIN) on lock contention, or
 * ERR_PTR(-ENODEV) if tsm->pdev->tsm no longer points to @tsm.
 */
struct pci_tsm *pci_tsm_trylock_association(struct pci_tsm *tsm)
{
	struct pci_dev *pdev = tsm->pdev;
	bool devsec = is_devsec_tsm(tsm->tsm_dev);

	if (devsec && !device_trylock(&pdev->dev))
		return ERR_PTR(-EAGAIN);

	if (!down_write_trylock(&pci_tsm_rwsem)) {
		if (devsec)
			device_unlock(&pdev->dev);

		return ERR_PTR(-EAGAIN);
	}

	if (pdev->tsm != tsm) {
		up_write(&pci_tsm_rwsem);

		if (devsec)
			device_unlock(&pdev->dev);

		return ERR_PTR(-ENODEV);
	}

	return tsm;
}
EXPORT_SYMBOL_GPL(pci_tsm_trylock_association);

/**
 * pci_tsm_unlock_association() - Release locks protecting a PCI function's TSM state
 * @tsm: struct pci_tsm returned by a successful pci_tsm_trylock_association()
 *
 */
void pci_tsm_unlock_association(struct pci_tsm *tsm)
{
	struct pci_dev *pdev = tsm->pdev;
	bool devsec = is_devsec_tsm(tsm->tsm_dev);

	lockdep_assert_held_write(&pci_tsm_rwsem);
	up_write(&pci_tsm_rwsem);

	if (devsec)
		device_unlock(&pdev->dev);
}
EXPORT_SYMBOL_GPL(pci_tsm_unlock_association);

/**
 * pci_tsm_set_ready() - Set when PF0 permits device assignment
 * @ready: whether the device is ready for assignment
 *
 * pci_tsm_context_get() rejects requests with -EACCES while pf0->ready
 * is false. A TSM driver can clear it during connect and set it after
 * completing authentication, evidence acceptance and device setup.
 *
 * Hold pci_tsm_rwsem for write and pf0->lock through device setup and
 * this update. pci_tsm_context_get() checks ready under pf0->lock, so
 * device assignment cannot proceed before setup completes.
 */
void pci_tsm_set_ready(struct pci_tsm_pf0 *pf0, bool ready)
{
	lockdep_assert_held_write(&pci_tsm_rwsem);
	lockdep_assert_held(&pf0->lock);
	pf0->ready = ready;
}
EXPORT_SYMBOL_GPL(pci_tsm_set_ready);

static ssize_t connect_store(struct device *dev, struct device_attribute *attr,
			     const char *buf, size_t len)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	int rc, id;

	rc = sscanf(buf, "tsm%d\n", &id);
	if (rc != 1)
		return -EINVAL;

	ACQUIRE(rwsem_write_kill, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_write_kill, &lock)))
		return rc;

	if (pdev->tsm)
		return -EBUSY;

	struct tsm_dev *tsm_dev __free(put_tsm_dev) = find_tsm_dev(id);
	if (!is_link_tsm(tsm_dev))
		return -ENXIO;

	rc = pci_tsm_connect(pdev, tsm_dev);
	if (rc)
		return rc;
	return len;
}
static DEVICE_ATTR_RW(connect);

static int remove_fn(struct pci_dev *pdev, void *data)
{
	tsm_remove(pdev->tsm);
	link_sysfs_disable(pdev);
	return 0;
}

bool pci_tsm_is_configured(struct pci_dev *pdev)
{
	guard(rwsem_read)(&pci_tsm_rwsem);

	return !!pdev->tsm;
}
EXPORT_SYMBOL_GPL(pci_tsm_is_configured);

struct pci_tsm_context {
	struct pci_tsm_pf0 *pf0;
	struct pci_dev *pdev;
	struct pci_dev *dsm_dev;
};

/**
 * pci_tsm_context_get() - Keep a device's PF0 TSM connection active
 * @pdev: PCI function whose PF0 TSM connection must remain active
 * @tsm_dev: TSM that must manage the device's connection
 *
 * Verify that @pdev is connected to @tsm_dev and prevent its PF0 connection
 * from being disconnected until pci_tsm_context_put() releases the context.
 * Each successful call allocates a separate context, even for the same device,
 * and requires a matching pci_tsm_context_put().
 * The caller must retain its tsm_get_device() reference until the context
 * is released.
 *
 * Return: A new context, or an error pointer on failure.
 */
struct pci_tsm_context *pci_tsm_context_get(struct pci_dev *pdev,
					    struct tsm_dev *tsm_dev)
{
	struct pci_tsm_context *context;
	struct pci_tsm_pf0 *pf0;

	down_read(&pci_tsm_rwsem);
	if (!pdev->tsm || !is_link_tsm(pdev->tsm->tsm_dev)) {
		context = ERR_PTR(-EOPNOTSUPP);
		goto out_unlock;
	}

	/* The device must be connected to the TSM requested by the caller. */
	if (pdev->tsm->tsm_dev != tsm_dev) {
		context = ERR_PTR(-EXDEV);
		goto out_unlock;
	}

	if (!tsm_trylock_registration(tsm_dev)) {
		context = ERR_PTR(-ENODEV);
		goto out_unlock;
	}

	context = kzalloc_obj(*context);
	if (!context) {
		context = ERR_PTR(-ENOMEM);
		goto out_unlock_registration;
	}

	pf0 = to_pci_tsm_pf0(pdev->tsm);
	mutex_lock(&pf0->lock);
	if (pf0->removing) {
		kfree(context);
		context = ERR_PTR(-ENODEV);
		goto out_unlock_mutex;
	}

	if (!pf0->ready) {
		kfree(context);
		context = ERR_PTR(-EACCES);
		goto out_unlock_mutex;
	}

	if (!pf0->dsm_context_users)
		reinit_completion(&pf0->dsm_context_drain_complete);

	pf0->dsm_context_users++;
	context->pf0 = pf0;
	context->pdev = pci_dev_get(pdev);
	context->dsm_dev = pci_dev_get(pf0->base_tsm.pdev);
out_unlock_mutex:
	mutex_unlock(&pf0->lock);
out_unlock_registration:
	tsm_unlock_registration(tsm_dev);
out_unlock:
	up_read(&pci_tsm_rwsem);
	return context;
}
EXPORT_SYMBOL_GPL(pci_tsm_context_get);

void pci_tsm_context_put(struct pci_tsm_context *context)
{
	struct pci_tsm_pf0 *pf0 = context->pf0;

	down_read(&pci_tsm_rwsem);
	mutex_lock(&pf0->lock);
	if (WARN_ON(!pf0->dsm_context_users))
		goto out_unlock;

	if (!--pf0->dsm_context_users)
		complete_all(&pf0->dsm_context_drain_complete);
out_unlock:
	mutex_unlock(&pf0->lock);
	up_read(&pci_tsm_rwsem);

	pci_dev_put(context->pdev);
	pci_dev_put(context->dsm_dev);
	kfree(context);
}
EXPORT_SYMBOL_GPL(pci_tsm_context_put);

struct pci_tsm_pf0 *pci_tsm_context_pf0(struct pci_tsm_context *context)
{
	return context->pf0;
}
EXPORT_SYMBOL_GPL(pci_tsm_context_pf0);

struct pci_dev *pci_tsm_context_dsm_dev(struct pci_tsm_context *context)
{
	return context->dsm_dev;
}
EXPORT_SYMBOL_GPL(pci_tsm_context_dsm_dev);

bool pci_tsm_context_match_device(struct pci_tsm_context *context,
				  struct pci_dev *pdev)
{
	guard(rwsem_read)(&pci_tsm_rwsem);

	return pdev->tsm && is_link_tsm(pdev->tsm->tsm_dev) &&
	       to_pci_tsm_pf0(pdev->tsm) == context->pf0;
}
EXPORT_SYMBOL_GPL(pci_tsm_context_match_device);

static int __pci_tsm_disconnect(struct pci_dev *pdev)
{
	struct pci_tsm_pf0 *tsm_pf0 = to_pci_tsm_pf0(pdev->tsm);
	const struct pci_tsm_ops *ops = to_pci_tsm_ops(pdev->tsm);

	/* disconnect() mutually exclusive with subfunction pci_tsm_init() */
	lockdep_assert_held_write(&pci_tsm_rwsem);

	/*
	 * Refuse to disconnect the link until all contexts have been released.
	 *
	 * disconnect() is uninterruptible as it may also be called for device
	 * teardown.
	 */
	guard(mutex)(&tsm_pf0->lock);
	if (tsm_pf0->dsm_context_users)
		return -EBUSY;
	pci_tsm_walk_fns_reverse(pdev, remove_fn, NULL);
	ops->disconnect(pdev);
	return 0;
}

static int pci_tsm_disconnect(struct pci_dev *pdev)
{
	int ret = __pci_tsm_disconnect(pdev);

	if (ret)
		return ret;
	tsm_remove(pdev->tsm);
	return 0;
}

static ssize_t disconnect_store(struct device *dev,
				struct device_attribute *attr, const char *buf,
				size_t len)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct tsm_dev *tsm_dev;
	int rc;

	ACQUIRE(rwsem_write_kill, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_write_kill, &lock)))
		return rc;

	if (!pdev->tsm)
		return -ENXIO;

	tsm_dev = pdev->tsm->tsm_dev;
	if (!sysfs_streq(buf, dev_name(&tsm_dev->dev)))
		return -EINVAL;

	if (is_link_tsm(tsm_dev) && is_pci_tsm_pf0(pdev) &&
	    to_pci_tsm_pf0(pdev->tsm)->removing)
		return -ENODEV;

	rc = pci_tsm_disconnect(pdev);
	if (rc)
		return rc;
	return len;
}
static DEVICE_ATTR_WO(disconnect);

static ssize_t dsm_show(struct device *dev, struct device_attribute *attr,
			char *buf)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct pci_tsm *tsm;
	int rc;

	ACQUIRE(rwsem_read_intr, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_read_intr, &lock)))
		return rc;

	tsm = pdev->tsm;
	if (!tsm)
		return sysfs_emit(buf, "\n");

	return sysfs_emit(buf, "%s\n", pci_name(tsm->dsm_dev));
}
static DEVICE_ATTR_RO(dsm);

static void mmio_teardown(struct pci_tsm_mmio *mmio, int nr)
{
	while (nr--)
		remove_resource(pci_tsm_mmio_resource(mmio, nr));
}

/**
 * pci_tsm_mmio_setup() - mark device MMIO as encrypted in iomem
 * @pdev: device owner of MMIO resources
 * @mmio: container of an array of resources to mark encrypted
 */
int pci_tsm_mmio_setup(struct pci_dev *pdev, struct pci_tsm_mmio *mmio)
{
	int i;

	device_lock_assert(&pdev->dev);
	if (pdev->dev.driver)
		return -EBUSY;

	for (i = 0; i < mmio->nr; i++) {
		struct resource *res = pci_tsm_mmio_resource(mmio, i);
		int j;

		if (resource_size(res) == 0 || !res->end)
			break;

		/* Only require the caller to set the range, init remainder */
		*res = DEFINE_RES_NAMED_DESC(res->start, resource_size(res),
					     "PCI MMIO Encrypted",
					     IORESOURCE_MEM,
					     IORES_DESC_ENCRYPTED);

		for (j = 0; j < PCI_NUM_RESOURCES; j++)
			if (resource_contains(pci_resource_n(pdev, j), res))
				break;

		/* Request is outside of device MMIO */
		if (j >= PCI_NUM_RESOURCES)
			break;

		if (insert_resource(&iomem_resource, res) != 0)
			break;
	}

	if (i >= mmio->nr)
		return 0;

	mmio_teardown(mmio, i);

	return -EINVAL;
}
EXPORT_SYMBOL_GPL(pci_tsm_mmio_setup);

void pci_tsm_mmio_teardown(struct pci_tsm_mmio *mmio)
{
	mmio_teardown(mmio, mmio->nr);
}
EXPORT_SYMBOL_GPL(pci_tsm_mmio_teardown);

/*
 * PCIe ECN TEE Device Interface Security Protocol (TDISP)
 *
 * Device Interface Report data object layout as defined by PCIe r7.0 section
 * 11.3.11
 */
#define PCI_TSM_DEVIF_REPORT_MMIO_ATTR_MSIX_TABLE BIT(0)
#define PCI_TSM_DEVIF_REPORT_MMIO_ATTR_MSIX_PBA BIT(1)
#define PCI_TSM_DEVIF_REPORT_MMIO_ATTR_IS_NON_TEE BIT(2)
#define PCI_TSM_DEVIF_REPORT_MMIO_ATTR_IS_UPDATABLE BIT(3)
#define PCI_TSM_DEVIF_REPORT_MMIO_ATTR_RANGE_ID GENMASK(31, 16)

/* An interface report 'pfn' is 4K in size */
struct pci_tsm_devif_mmio {
	__le64 pfn;
	__le32 nr_pfns;
	__le32 attributes;
};

struct pci_tsm_devif_report {
	__le16 interface_info;
	__le16 reserved;
	__le16 msi_x_message_control;
	__le16 lnr_control;
	__le32 tph_control;
	__le32 mmio_range_count;
	struct pci_tsm_devif_mmio mmio[];
};

/**
 * pci_tsm_mmio_alloc_report() - allocate encrypted MMIO range descriptor
 * @pdev: device owner of MMIO ranges
 * @report_data: TDISP Device Interface (DevIf) Report blob
 * @report_sz: DevIf Report size
 *
 * Return: the encrypted MMIO range descriptor on success, NULL on failure
 *
 * The caller keeps pdev->tsm valid throughout this call.
 */
struct pci_tsm_mmio *pci_tsm_mmio_alloc_report(struct pci_dev *pdev,
					    const void *report_data, size_t report_sz)
{
	struct pci_tsm *tsm = pdev->tsm;
	struct tsm_dev *tsm_dev = tsm->tsm_dev;
	u64 last_reporting_end;
	const struct pci_tsm_devif_report *report;
	u32 mmio_range_count;
	int last_bar = -1;
	int i;

	if (report_sz < sizeof(struct pci_tsm_devif_report))
		return NULL;

	if (dev_WARN_ONCE(&tsm_dev->dev, !IS_ALIGNED((unsigned long) report_data, 8),
			  "misaligned report data\n"))
		return NULL;

	report = report_data;
	mmio_range_count = __le32_to_cpu(report->mmio_range_count);

	/* check that the report object is self-consistent on mmio entries */
	if (report_sz < struct_size(report, mmio, mmio_range_count))
		return NULL;

	/* create pci_tsm_mmio descriptors from the report data */
	struct pci_tsm_mmio *mmio __free(kfree) =
		kzalloc(struct_size(mmio, mmio, mmio_range_count), GFP_KERNEL);
	if (!mmio)
		return NULL;

	for (i = 0; i < mmio_range_count; i++) {
		u64 range_off;
		struct range range;
		const struct pci_tsm_devif_mmio *mmio_data = &report->mmio[i];
		struct pci_tsm_mmio_entry *entry;
		/* report values in are in terms of 4K pages */
		u64 tsm_offset = __le64_to_cpu(mmio_data->pfn) * SZ_4K;
		u64 size = (u64)__le32_to_cpu(mmio_data->nr_pfns) * SZ_4K;
		u32 attr = __le32_to_cpu(mmio_data->attributes);
		int bar = FIELD_GET(PCI_TSM_DEVIF_REPORT_MMIO_ATTR_RANGE_ID,
				    attr);

		if (bar >= PCI_STD_NUM_BARS ||
		    !(pci_resource_flags(pdev, bar) & IORESOURCE_MEM)) {
			pci_dbg(pdev, "Invalid reporting bar ID %d\n", bar);
			return NULL;
		}

		if (last_bar > bar) {
			pci_dbg(pdev, "Reporting bar ID not in ascending order\n");
			return NULL;
		}

		if (last_bar < bar) {
			/* transition to a new bar */
			last_bar = bar;
		} else if (tsm_offset < last_reporting_end) {
			pci_dbg(pdev, "Reporting ranges within BAR not in ascending order\n");
			return NULL;
		}

		last_reporting_end = tsm_offset + size;
		if (last_reporting_end < tsm_offset) {
			pci_dbg(pdev, "Reporting range overflow\n");
			return NULL;
		}

		range_off = tsm_offset & (pci_resource_len(pdev, bar) - 1);

		if (pci_resource_len(pdev, bar) < range_off + size) {
			pci_dbg(pdev, "Reporting range larger than BAR size\n");
			return NULL;
		}

		range.start = pci_resource_start(pdev, bar) + range_off;
		range.end = range.start + size - 1;

		if (FIELD_GET(PCI_TSM_DEVIF_REPORT_MMIO_ATTR_IS_NON_TEE,
			      attr)) {
			pci_dbg(pdev, "Skipping non-TEE range, BAR%d %pra\n",
				bar, &range);
			continue;
		}

		/* Currently not supported */
		if (FIELD_GET(PCI_TSM_DEVIF_REPORT_MMIO_ATTR_MSIX_TABLE,
			      attr) ||
		    FIELD_GET(PCI_TSM_DEVIF_REPORT_MMIO_ATTR_MSIX_PBA, attr)) {
			pci_dbg(pdev, "Skipping MSIX range BAR%d %pra\n", bar,
				&range);
			continue;
		}

		/* Update __counted_by(nr) before accessing the new entry. */
		mmio->nr++;
		entry = pci_tsm_mmio_entry(mmio, mmio->nr - 1);
		entry->res.start = range.start;
		entry->res.end = range.end;
		entry->tsm_offset = tsm_offset;
	}

	return_ptr(mmio);
}
EXPORT_SYMBOL_GPL(pci_tsm_mmio_alloc_report);

/**
 * pci_tsm_mmio_free() - free a pci_tsm_mmio instance
 * @pdev: device owner of MMIO ranges
 * @mmio: instance to free
 *
 * Returns 0 if @mmio was idle on entry, -EBUSY otherwise
 */
int pci_tsm_mmio_free(struct pci_dev *pdev, struct pci_tsm_mmio *mmio)
{
	for (int i = 0; i < mmio->nr; i++) {
		struct resource *res = pci_tsm_mmio_resource(mmio, i);

		if (dev_WARN_ONCE(&pdev->dev, resource_assigned(res),
				  "MMIO resource still assigned %pr\n", res))
			return -EBUSY;
	}

	kfree(mmio);
	return 0;
}
EXPORT_SYMBOL_GPL(pci_tsm_mmio_free);

/**
 * pci_tsm_unlock() - Transition TDI from LOCKED/RUN to UNLOCKED
 * @pdev: TDI device to unlock
 *
 * Returns void, requires all callers to have satisfied dependencies like making
 * sure the device is locked and detached from its driver.
 */
static void pci_tsm_unlock(struct pci_dev *pdev)
{
	lockdep_assert_held_write(&pci_tsm_rwsem);
	device_lock_assert(&pdev->dev);

	if (dev_WARN_ONCE(&pdev->dev, pdev->dev.driver,
			  "unlock attempted on driver attached device\n"))
		return;

	device_cc_reject(&pdev->dev);
	to_pci_tsm_ops(pdev->tsm)->unlock(pdev->tsm);
	pdev->tsm = NULL;
}

static int pci_tsm_lock(struct pci_dev *pdev, struct tsm_dev *tsm_dev)
{
	const struct pci_tsm_ops *ops = tsm_dev->pci_ops;
	struct pci_tsm *tsm;

	device_lock_assert(&pdev->dev);
	lockdep_assert_held_write(&pci_tsm_rwsem);

	if (pdev->dev.driver)
		return -EBUSY;

	tsm = ops->lock(tsm_dev, pdev);
	if (IS_ERR(tsm))
		return PTR_ERR(tsm);

	pdev->tsm = tsm;
	return 0;
}

static ssize_t lock_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t len)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	int rc, id;

	rc = sscanf(buf, "tsm%d\n", &id);
	if (rc != 1)
		return -EINVAL;

	ACQUIRE(device_intr, dev_lock)(&pdev->dev);
	if ((rc = ACQUIRE_ERR(device_intr, &dev_lock)))
		return rc;

	ACQUIRE(rwsem_write_kill, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_write_kill, &lock)))
		return rc;

	if (pdev->tsm)
		return -EBUSY;

	struct tsm_dev *tsm_dev __free(put_tsm_dev) = find_tsm_dev(id);
	if (!is_devsec_tsm(tsm_dev))
		return -ENXIO;

	rc = pci_tsm_lock(pdev, tsm_dev);
	if (rc)
		return rc;

	return len;
}

static ssize_t lock_show(struct device *dev, struct device_attribute *attr,
			 char *buf)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct tsm_dev *tsm_dev;
	int rc;

	ACQUIRE(rwsem_read_intr, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_read_intr, &lock)))
		return rc;

	if (!pdev->tsm)
		return sysfs_emit(buf, "\n");

	tsm_dev = pdev->tsm->tsm_dev;
	return sysfs_emit(buf, "%s\n", dev_name(&tsm_dev->dev));
}
static DEVICE_ATTR_RW(lock);

static ssize_t unlock_store(struct device *dev, struct device_attribute *attr,
			  const char *buf, size_t len)
{
	struct pci_dev *pdev = to_pci_dev(dev);
	struct tsm_dev *tsm_dev;
	int rc;

	ACQUIRE(device_intr, dev_lock)(&pdev->dev);
	if ((rc = ACQUIRE_ERR(device_intr, &dev_lock)))
		return rc;

	ACQUIRE(rwsem_write_kill, lock)(&pci_tsm_rwsem);
	if ((rc = ACQUIRE_ERR(rwsem_write_kill, &lock)))
		return rc;

	if (!pdev->tsm)
		return -EINVAL;

	tsm_dev = pdev->tsm->tsm_dev;
	if (!sysfs_streq(buf, dev_name(&tsm_dev->dev)))
		return -EINVAL;

	if (pdev->dev.driver)
		return -EBUSY;

	pci_tsm_unlock(pdev);

	return len;
}
static DEVICE_ATTR_WO(unlock);

/* The 'authenticated' attribute is exclusive to the presence of a 'link' TSM */
static bool pci_tsm_link_group_visible(struct kobject *kobj)
{
	struct pci_dev *pdev = to_pci_dev(kobj_to_dev(kobj));

	if (!pci_tsm_link_count)
		return false;

	if (!pci_is_pcie(pdev))
		return false;

	if (is_pci_tsm_pf0(pdev))
		return true;

	/*
	 * Show 'authenticated' and other attributes for the managed
	 * sub-functions of a DSM.
	 */
	if (pdev->tsm)
		return true;

	return false;
}
DEFINE_SIMPLE_SYSFS_GROUP_VISIBLE(pci_tsm_link);

static bool pci_tsm_devsec_group_visible(struct kobject *kobj)
{
	struct pci_dev *pdev = to_pci_dev(kobj_to_dev(kobj));

	return pci_tsm_devsec_count && has_tee(pdev);
}

/*
 * 'link' and 'devsec' TSMs share the same 'tsm/' sysfs group, so the TSM type
 * specific attributes need individual visibility checks.
 */
static umode_t pci_tsm_attr_visible(struct kobject *kobj,
				    struct attribute *attr, int n)
{
	if (pci_tsm_link_group_visible(kobj)) {
		struct pci_dev *pdev = to_pci_dev(kobj_to_dev(kobj));

		if (attr == &dev_attr_dsm.attr) {
			if (is_pci_tsm_pf0(pdev))
				return attr->mode;
			if (pdev->tsm && has_tee(pdev->tsm->dsm_dev))
				return attr->mode;
		}

		if (attr == &dev_attr_connect.attr ||
		    attr == &dev_attr_disconnect.attr) {
			if (is_pci_tsm_pf0(pdev))
				return attr->mode;
		}
	}

	if (pci_tsm_devsec_group_visible(kobj)) {
		if (attr == &dev_attr_lock.attr ||
		    attr == &dev_attr_unlock.attr)
			return attr->mode;
	}

	return 0;
}

static bool pci_tsm_group_visible(struct kobject *kobj)
{
	return pci_tsm_link_group_visible(kobj) ||
	       pci_tsm_devsec_group_visible(kobj);
}
DEFINE_SYSFS_GROUP_VISIBLE(pci_tsm);

static struct attribute *pci_tsm_attrs[] = {
	&dev_attr_connect.attr,
	&dev_attr_disconnect.attr,
	&dev_attr_dsm.attr,
	&dev_attr_lock.attr,
	&dev_attr_unlock.attr,
	NULL
};

const struct attribute_group pci_tsm_attr_group = {
	.name = "tsm",
	.attrs = pci_tsm_attrs,
	.is_visible = SYSFS_GROUP_VISIBLE(pci_tsm),
};

static ssize_t authenticated_show(struct device *dev,
				  struct device_attribute *attr, char *buf)
{
	/*
	 * When the SPDM session established via TSM the 'authenticated' state
	 * of the device is identical to the connect state.
	 */
	return connect_show(dev, attr, buf);
}
static DEVICE_ATTR_RO(authenticated);

static struct attribute *pci_tsm_auth_attrs[] = {
	&dev_attr_authenticated.attr,
	NULL
};

const struct attribute_group pci_tsm_auth_attr_group = {
	.attrs = pci_tsm_auth_attrs,
	.is_visible = SYSFS_GROUP_VISIBLE(pci_tsm_link),
};

/*
 * Retrieve physical function0 device whether it has TEE capability or not
 */
static struct pci_dev *pf0_dev_get(struct pci_dev *pdev)
{
	struct pci_dev *pf_dev = pci_physfn(pdev);

	if (PCI_FUNC(pf_dev->devfn) == 0)
		return pci_dev_get(pf_dev);

	return pci_get_slot(pf_dev->bus,
			    pf_dev->devfn - PCI_FUNC(pf_dev->devfn));
}

/*
 * Find the PCI Device instance that serves as the Device Security Manager (DSM)
 * for @pdev. Note that no additional reference is held for the resulting device
 * because that resulting object always has a registered lifetime
 * greater-than-or-equal to that of the @pdev argument. This is by virtue of
 * @pdev being a descendant of, or identical to, the returned DSM device.
 */
static struct pci_dev *find_dsm_dev(struct pci_dev *pdev)
{
	struct device *grandparent;
	struct pci_dev *uport;

	if (is_pci_tsm_pf0(pdev))
		return pdev;

	struct pci_dev *pf0 __free(pci_dev_put) = pf0_dev_get(pdev);
	if (!pf0)
		return NULL;

	if (is_dsm(pf0))
		return pf0;

	/*
	 * For cases where a switch may be hosting TDISP services on behalf of
	 * downstream devices, check the first upstream port relative to this
	 * endpoint.
	 */
	if (!pdev->dev.parent)
		return NULL;
	grandparent = pdev->dev.parent->parent;
	if (!grandparent)
		return NULL;
	if (!dev_is_pci(grandparent))
		return NULL;
	uport = to_pci_dev(grandparent);
	if (!pci_is_pcie(uport) ||
	    pci_pcie_type(uport) != PCI_EXP_TYPE_UPSTREAM)
		return NULL;

	if (is_dsm(uport))
		return uport;
	return NULL;
}

/**
 * pci_tsm_link_constructor() - base 'struct pci_tsm' initialization for link TSMs
 * @pdev: The PCI device
 * @tsm: context to initialize
 * @tsm_dev: Platform TEE Security Manager, initiator of security operations
 */
int pci_tsm_link_constructor(struct pci_dev *pdev, struct pci_tsm *tsm,
			     struct tsm_dev *tsm_dev)
{
	if (!is_link_tsm(tsm_dev))
		return -EINVAL;

	tsm->dsm_dev = find_dsm_dev(pdev);
	if (!tsm->dsm_dev) {
		pci_warn(pdev, "failed to find Device Security Manager\n");
		return -ENXIO;
	}
	tsm->pdev = pdev;
	tsm->tsm_dev = tsm_dev;

	return 0;
}
EXPORT_SYMBOL_GPL(pci_tsm_link_constructor);

/**
 * pci_tsm_devsec_constructor() - devsec TSM context initialization
 * @pdev: The PCI device
 * @devsec: Device-security state to initialize
 * @tsm_dev: Platform TEE Security Manager, initiator of security operations
 */
int pci_tsm_devsec_constructor(struct pci_dev *pdev, struct pci_tsm_devsec *devsec,
			       struct tsm_dev *tsm_dev)
{
	struct pci_tsm *pci_tsm = &devsec->base_tsm;

	if (!is_devsec_tsm(tsm_dev))
		return -EINVAL;

	pci_tsm->dsm_dev = NULL;
	pci_tsm->pdev = pdev;
	pci_tsm->tsm_dev = tsm_dev;

	return 0;
}
EXPORT_SYMBOL_GPL(pci_tsm_devsec_constructor);

/**
 * pci_tsm_pf0_constructor() - common 'struct pci_tsm_pf0' (DSM) initialization
 * @pdev: Physical Function 0 PCI device (as indicated by is_pci_tsm_pf0())
 * @pf0: PF0 state to initialize
 * @tsm_dev: Platform TEE Security Manager, initiator of security operations
 */
int pci_tsm_pf0_constructor(struct pci_dev *pdev, struct pci_tsm_pf0 *pf0,
			    struct tsm_dev *tsm_dev)
{
	mutex_init(&pf0->lock);
	init_completion(&pf0->dsm_context_drain_complete);
	pf0->dsm_context_users = 0;
	pf0->removing = false;
	/* Default to ready for TSM drivers that complete setup during connect. */
	pf0->ready = true;
	/*
	 * Note, low-level TSM driver responsible for determining if it wants to
	 * proceed with a device that has no DOE mailbox. TSM may have an
	 * alternate method for coordinating TDISP.
	 */
	if (!pf0->doe_mb)
		pci_dbg(pdev, "No DOE mailbox for Component Measurement and Authentication\n");

	return pci_tsm_link_constructor(pdev, &pf0->base_tsm, tsm_dev);
}
EXPORT_SYMBOL_GPL(pci_tsm_pf0_constructor);

void pci_tsm_pf0_destructor(struct pci_tsm_pf0 *pf0)
{
	mutex_destroy(&pf0->lock);
}
EXPORT_SYMBOL_GPL(pci_tsm_pf0_destructor);

static void devsec_sysfs_enable(struct pci_dev *pdev)
{
	pci_dbg(pdev, "TEE I/O Device capability detected (TDISP)\n");

	sysfs_update_group(&pdev->dev.kobj, &pci_tsm_attr_group);
}

int pci_tsm_register(struct tsm_dev *tsm_dev)
{
	struct pci_dev *pdev = NULL;

	if (!tsm_dev)
		return -EINVAL;

	/* The TSM device must only implement one of link_ops or devsec_ops */
	if (!is_link_tsm(tsm_dev) && !is_devsec_tsm(tsm_dev))
		return -EINVAL;

	if (is_link_tsm(tsm_dev) && is_devsec_tsm(tsm_dev))
		return -EINVAL;

	if (!!tsm_dev->pci_ops->dma_enable != !!tsm_dev->pci_ops->dma_disable)
		return -EINVAL;

	guard(rwsem_write)(&pci_tsm_rwsem);

	/* On first enable, update sysfs groups */
	if (is_link_tsm(tsm_dev) && pci_tsm_link_count++ == 0) {
		for_each_pci_dev(pdev)
			if (is_pci_tsm_pf0(pdev))
				link_sysfs_enable(pdev);
	} else if (is_devsec_tsm(tsm_dev) && pci_tsm_devsec_count++ == 0) {
		for_each_pci_dev(pdev)
			if (has_tee(pdev))
				devsec_sysfs_enable(pdev);
	}

	return 0;
}

/**
 * __pci_tsm_destroy() - destroy the TSM context for @pdev
 * @pdev: device to cleanup
 * @tsm_dev: the TSM device being removed, or NULL if @pdev is being removed.
 *
 * At device removal or TSM unregistration all established context
 * with the TSM is torn down. Additionally, if there are no more TSMs
 * registered, the PCI tsm/ sysfs attributes are hidden.
 */
static void __pci_tsm_destroy(struct pci_dev *pdev, struct tsm_dev *tsm_dev)
{
	struct pci_tsm *tsm = pdev->tsm;

	lockdep_assert_held_write(&pci_tsm_rwsem);

	/*
	 * First, handle the TSM removal case to shutdown @pdev sysfs, this is
	 * skipped if the device itself is being removed since sysfs goes away
	 * naturally at that point
	 */
	if (is_link_tsm(tsm_dev) && is_pci_tsm_pf0(pdev) && !pci_tsm_link_count)
		link_sysfs_disable(pdev);

	if (is_devsec_tsm(tsm_dev) && !pci_tsm_devsec_count)
		sysfs_update_group(&pdev->dev.kobj, &pci_tsm_attr_group);

	/* Nothing else to do if this device never attached to the departing TSM */
	if (!tsm)
		return;

	/* Now lookup the tsm_dev to destroy TSM context */
	if (!tsm_dev)
		tsm_dev = tsm->tsm_dev;
	else if (tsm_dev != tsm->tsm_dev)
		return;

	/* Disconnect DSMs, unlock assigned TDIs, or clean up subfunctions. */
	if (is_link_tsm(tsm_dev)) {
		if (is_pci_tsm_pf0(pdev)) {
			if (pci_tsm_disconnect(pdev))
				pci_warn(pdev, "TSM connection is still in use\n");
		} else {
			tsm_remove(pdev->tsm);
		}
	}

	if (is_devsec_tsm(tsm_dev) && has_tee(pdev)) {
		device_lock_assert(&pdev->dev);
		pci_tsm_unlock(pdev);
	}
}

static void pci_tsm_prepare_remove(struct pci_dev *pdev)
{
	struct pci_tsm_pf0 *pf0 = to_pci_tsm_pf0(pdev->tsm);
	const struct pci_tsm_ops *ops = pdev->tsm->tsm_dev->pci_ops;

	lockdep_assert_held_write(&pci_tsm_rwsem);
	guard(mutex)(&pf0->lock);
	if (pf0->removing)
		return;

	pf0->removing = true;
	if (ops->prepare_remove)
		ops->prepare_remove(pdev);
}

void pci_tsm_destroy(struct pci_dev *pdev)
{
	struct tsm_dev *tsm_dev = NULL;
	bool registration_locked = false;

	/* Guest cleanup takes the device mutex before the PCI/TSM writer. */
	scoped_guard(device, &pdev->dev) {
		down_write(&pci_tsm_rwsem);
		if (pdev->tsm && is_devsec_tsm(pdev->tsm->tsm_dev)) {
			__pci_tsm_destroy(pdev, NULL);
			up_write(&pci_tsm_rwsem);
			return;
		}
	}

	/* Host cleanup must not retain the device mutex while waiting for users. */
	if (pdev->tsm && is_link_tsm(pdev->tsm->tsm_dev) &&
	    is_pci_tsm_pf0(pdev)) {
		struct pci_tsm_pf0 *pf0 = to_pci_tsm_pf0(pdev->tsm);

		pci_tsm_prepare_remove(pdev);

		if (pf0->dsm_context_users) {
			struct completion *drain_complete;
			const char *users;
			bool interrupted = false;
			long rc;

			tsm_dev = pdev->tsm->tsm_dev;
			/*
			 * Keep users_drain_complete alive if unregister completes while
			 * we wait without the registration lock.
			 */
			get_device(&tsm_dev->dev);
			registration_locked = tsm_trylock_registration(tsm_dev);
			if (registration_locked) {
				/* Keep PF0 alive while pci_tsm_rwsem is dropped. */
				drain_complete = &pf0->dsm_context_drain_complete;
				users = "IOMMUFD device assignment contexts";
			} else {
				/*
				 * The DSM completion is embedded in PF0.
				 * If unregister runs while pci_tsm_rwsem
				 * is dropped, it may free PF0 after the
				 * last context signals the completion but
				 * before this waiter finishes accessing
				 * it.
				 *
				 * Without the registration lock, wait on
				 * the TSM's users_drain_complete completion
				 * instead. The device reference keeps that
				 * completion alive even if unregister
				 * finishes before this waiter resumes.
				 */

				drain_complete = &tsm_dev->users_drain_complete;
				users = "virtual IOMMUs and other TSM users";
			}
			/* Context release needs the read side of pci_tsm_rwsem. */
			up_write(&pci_tsm_rwsem);
			rc = try_wait_for_completion(drain_complete);
			while (rc <= 0) {
				if (interrupted) {
					rc = wait_for_completion_timeout(drain_complete, HZ * 10);
				} else {
					rc = wait_for_completion_interruptible_timeout(
						drain_complete, HZ * 10);
					if (rc < 0) {
						interrupted = true;
						pci_warn(pdev, "Task \"%s\" (%d) removing Device Security Manager; waiting for %s\n",
							 current->comm, task_pid_nr(current),
							 users);
					}
				}
				if (!rc)
					pci_warn(pdev, "Device Security Manager removal blocked; waiting for %s\n",
						 users);
			}
			down_write(&pci_tsm_rwsem);
		}
	}
	__pci_tsm_destroy(pdev, NULL);
	up_write(&pci_tsm_rwsem);
	if (registration_locked)
		tsm_unlock_registration(tsm_dev);
	if (tsm_dev)
		put_device(&tsm_dev->dev);
}

void pci_tsm_init(struct pci_dev *pdev)
{
	down_read(&pci_tsm_rwsem);

	/*
	 * Subfunctions are either probed synchronous with connect() or later
	 * when either the SR-IOV configuration is changed, or, unlikely,
	 * connect() raced initial bus scanning.
	 */
	if (pdev->tsm)
		goto out_unlock;

	if (pci_tsm_link_count) {
		struct pci_dev *dsm = find_dsm_dev(pdev);
		struct tsm_dev *tsm_dev;

		if (!dsm)
			goto out_unlock;

		/*
		 * The only path to init a Device Security Manager capable
		 * device is via connect().
		 */
		if (!dsm->tsm)
			goto out_unlock;

		tsm_dev = dsm->tsm->tsm_dev;
		if (!tsm_trylock_registration(tsm_dev))
			goto out_unlock;

		if (is_link_tsm(dsm->tsm->tsm_dev) &&
		    to_pci_tsm_pf0(dsm->tsm)->removing)
			goto out_unlock_registration;

		probe_fn(pdev, dsm);
out_unlock_registration:
		tsm_unlock_registration(tsm_dev);
	}
out_unlock:
	up_read(&pci_tsm_rwsem);
}

/* Reject new device operations before tsm_unregister() waits for users. */
void pci_tsm_prepare_unregister(struct tsm_dev *tsm_dev)
{
	const struct pci_tsm_ops *ops = tsm_dev->pci_ops;
	struct pci_dev *pdev = NULL;

	if (is_devsec_tsm(tsm_dev)) {
		if (!ops->prepare_remove)
			return;

		for_each_pci_dev(pdev) {
			guard(device)(&pdev->dev);
			guard(rwsem_write)(&pci_tsm_rwsem);

			if (pdev->tsm && pdev->tsm->tsm_dev == tsm_dev)
				ops->prepare_remove(pdev);
		}

		return;
	}

	guard(rwsem_write)(&pci_tsm_rwsem);
	for_each_pci_dev(pdev) {
		if (!pdev->tsm || pdev->tsm->tsm_dev != tsm_dev)
			continue;

		if (is_pci_tsm_pf0(pdev))
			pci_tsm_prepare_remove(pdev);
	}
}

void pci_tsm_unregister(struct tsm_dev *tsm_dev)
{
	struct pci_dev *pdev = NULL;

	if (is_devsec_tsm(tsm_dev)) {
		scoped_guard(rwsem_write, &pci_tsm_rwsem)
			pci_tsm_devsec_count--;

		for_each_pci_dev_reverse(pdev) {
			guard(device)(&pdev->dev);
			guard(rwsem_write)(&pci_tsm_rwsem);

			__pci_tsm_destroy(pdev, tsm_dev);
		}

		return;
	}

	guard(rwsem_write)(&pci_tsm_rwsem);
	pci_tsm_link_count--;
	for_each_pci_dev_reverse(pdev)
		__pci_tsm_destroy(pdev, tsm_dev);
}

int pci_tsm_doe_transfer(struct pci_dev *pdev, u8 type, const void *req,
			 size_t req_sz, void *resp, size_t resp_sz)
{
	struct pci_tsm_pf0 *pf0;

	if (!pdev->tsm || !is_pci_tsm_pf0(pdev))
		return -ENXIO;

	pf0 = to_pci_tsm_pf0(pdev->tsm);
	if (!pf0->doe_mb)
		return -ENXIO;

	return pci_doe(pf0->doe_mb, PCI_VENDOR_ID_PCI_SIG, type, req, req_sz,
		       resp, resp_sz);
}
EXPORT_SYMBOL_GPL(pci_tsm_doe_transfer);
