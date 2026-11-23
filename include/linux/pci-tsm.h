/* SPDX-License-Identifier: GPL-2.0 */
#ifndef __PCI_TSM_H
#define __PCI_TSM_H
#include <linux/cleanup.h>
#include <linux/completion.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/rwsem.h>
#include <uapi/linux/iommufd.h>

struct iommufd_viommu_ops;
struct module;
struct pci_tsm;
struct pci_tsm_context;
struct tsm_dev;

/*
 * struct pci_tsm_ops - manage confidential links and security state
 * @link_ops: Coordinate PCIe SPDM and IDE establishment via a platform TSM.
 *	      Provide a secure session transport for TDISP state management
 *	      (typically bare metal physical function operations).
 * @devsec_ops: Lock, unlock, and interrogate the security state of the
 *		function via the platform TSM (typically virtual function
 *		operations).
 * @viommu_get_ops: Return operations for a supported TSM-owned vIOMMU type,
 *		  or NULL if unsupported
 * @owner: Module providing the vIOMMU or DMA operations, if built as a module
 * @prepare_remove: Optional, reject new device operations before TSM unregister
 *		  waits for users, or before forced PF0 removal.
 *
 * The vIOMMU owner holds a TSM user reference, a device reference and a
 * backend module reference before querying @viommu_get_ops, releasing them
 * after vIOMMU destruction. TSM unregister waits for the user reference.
 *
 * This operations are mutually exclusive either a tsm_dev instance
 * manages physical link properties or it manages function security
 * states like TDISP lock/unlock.
 *
 * @viommu_get_ops runs with the backend module pinned. The PCI/TSM
 * association is checked during acquisition under pci_tsm_rwsem.
 * @prepare_remove runs under pci_tsm_rwsem for write, with pci_tsm_pf0::lock
 * for link devices or device::mutex for device-security operations.
 */
struct pci_tsm_ops {
	struct module *owner;
	const struct iommufd_viommu_ops *(*viommu_get_ops)(
		struct device *dev, enum iommu_viommu_type type);
	void (*prepare_remove)(struct pci_dev *pdev);

	/*
	 * struct pci_tsm_link_ops - Manage physical link and the TSM/DSM session
	 * @probe: establish context with the TSM (allocate / wrap 'struct
	 *	   pci_tsm') for follow-on link operations
	 * @remove: destroy link operations context
	 * @connect: establish / validate a secure connection (e.g. IDE)
	 *	     with the device
	 * @disconnect: teardown the secure link
	 *
	 * Context: @probe, @remove, @connect, and @disconnect run under
	 * pci_tsm_rwsem held for write to sync with TSM unregistration and
	 * mutual exclusion of @connect and @disconnect. @connect and
	 * @disconnect additionally run under the DSM lock (struct
	 * pci_tsm_pf0::lock) as well as @probe and @remove of the subfunctions.
	 */
	struct_group_tagged(pci_tsm_link_ops, link_ops,
		struct pci_tsm *(*probe)(struct tsm_dev *tsm_dev,
					 struct pci_dev *pdev);
		void (*remove)(struct pci_tsm *tsm);
		int (*connect)(struct pci_dev *pdev);
		void (*disconnect)(struct pci_dev *pdev);
	);

	/*
	 * struct pci_tsm_devsec_ops - Manage the security state of the function
	 * @lock: establish context with the TSM (allocate / wrap 'struct
	 *	  pci_tsm') for follow-on security state transitions from the
	 *	  LOCKED state
	 * @unlock: destroy TSM context and return device to UNLOCKED state
	 * @dma_enable: enable DMA after PCI DMA configuration, before probe
	 * @dma_disable: disable DMA on driver detach or DMA/probe failure
	 *
	 * Context: @lock and @unlock run under pci_tsm_rwsem held for write to
	 * sync with TSM unregistration and each other. All operations run under
	 * device::mutex for mutual exclusion with driver attach and detach.
	 * @dma_enable and @dma_disable run under device::mutex with the TSM user
	 * reference held, without pci_tsm_rwsem. They must not acquire
	 * pci_tsm_rwsem or attestation_dev::lock.
	 */
	struct_group_tagged(pci_tsm_devsec_ops, devsec_ops,
		struct pci_tsm *(*lock)(struct tsm_dev *tsm_dev,
					struct pci_dev *pdev);
		void (*unlock)(struct pci_tsm *tsm);
		int (*dma_enable)(struct pci_dev *pdev);
		int (*dma_disable)(struct pci_dev *pdev);
	);
};

/**
 * struct pci_tsm - Core TSM context for a given PCIe endpoint
 * @pdev: Back ref to device function, distinguishes type of pci_tsm context
 * @dsm_dev: PCI Device Security Manager for link operations on @pdev
 * @tsm_dev: PCI TEE Security Manager device for Link Confidentiality or Device
 *	     Function Security operations
 *
 * This structure is wrapped by low level TSM driver data and returned by
 * probe()/lock(), it is freed by the corresponding remove()/unlock().
 *
 * For link operations it serves to cache the association between a Device
 * Security Manager (DSM) and the functions that manager can assign to a TVM.
 * That can be "self", for assigning function0 of a TEE I/O device, a
 * sub-function (SR-IOV virtual function, or non-function0
 * multifunction-device), or a downstream endpoint (PCIe upstream switch-port as
 * DSM).
 *
 * For devsec operations it serves to indicate that the function / TDI has been
 * locked to a given TSM.
 *
 * The common expectation is that there is only ever one TSM, but this is not
 * enforced. The implementation only enforces that a device can be "connected"
 * to a TSM instance or "locked" to a different TSM.
 */
struct pci_tsm {
	struct pci_dev *pdev;
	struct pci_dev *dsm_dev;
	struct tsm_dev *tsm_dev;
};

/**
 * struct pci_tsm_pf0 - Physical Function 0 TDISP link context
 * @base_tsm: generic core "tsm" context
 * @lock: mutual exclustion for pci_tsm_ops invocation
 * @dsm_context_users: live per-function contexts on this PF0; a nonzero count
 *	blocks link disconnect
 * @dsm_context_drain_complete: completed when the last context is released
 * @removing: reject new contexts while the DSM is being removed
 * @ready: TSM driver has completed the checks and setup needed for assignment
 * @doe_mb: PCIe Data Object Exchange mailbox
 */
struct pci_tsm_pf0 {
	struct pci_tsm base_tsm;
	struct mutex lock;
	unsigned int dsm_context_users;
	struct completion dsm_context_drain_complete;
	bool removing;
	bool ready;
	struct pci_doe_mb *doe_mb;
};

/**
 * struct pci_tsm_mmio_entry - an encrypted MMIO range
 * @res: MMIO address range (typically Guest Physical Address, GPA)
 * @tsm_offset: Host Physical Address, HPA obfuscation offset added by the TSM.
 *		Translates report addresses to GPA.
 */
struct pci_tsm_mmio_entry {
	struct resource res;
	u64 tsm_offset;
};

struct pci_tsm_mmio {
	int nr;
	struct pci_tsm_mmio_entry mmio[] __counted_by(nr);
};

static inline struct pci_tsm_mmio_entry *
pci_tsm_mmio_entry(struct pci_tsm_mmio *mmio, int idx)
{
	return &mmio->mmio[idx];
}

static inline struct resource *pci_tsm_mmio_resource(struct pci_tsm_mmio *mmio,
						     int idx)
{
	return &mmio->mmio[idx].res;
}

/**
 * struct pci_tsm_devsec - context for tracking private/accepted PCI resources
 * @base_tsm: generic core "tsm" context
 * @mmio: encrypted MMIO resources for this assigned device
 */
struct pci_tsm_devsec {
	struct pci_tsm base_tsm;
	struct pci_tsm_mmio *mmio;
};

#ifdef CONFIG_PCI_TSM
/* physical function0 and capable of 'connect' */
static inline bool is_pci_tsm_pf0(struct pci_dev *pdev)
{
	if (!pdev)
		return false;

	if (!pci_is_pcie(pdev))
		return false;

	if (pdev->is_virtfn)
		return false;

	/*
	 * Allow for a Device Security Manager (DSM) associated with function0
	 * of an Endpoint to coordinate TDISP requests for other functions
	 * (physical or virtual) of the device, or allow for an Upstream Port
	 * DSM to accept TDISP requests for the Endpoints downstream of the
	 * switch.
	 */
	switch (pci_pcie_type(pdev)) {
	case PCI_EXP_TYPE_ENDPOINT:
	case PCI_EXP_TYPE_UPSTREAM:
	case PCI_EXP_TYPE_RC_END:
		if (pdev->ide_cap || (pdev->devcap & PCI_EXP_DEVCAP_TEE))
			break;
		fallthrough;
	default:
		return false;
	}

	return PCI_FUNC(pdev->devfn) == 0;
}

int pci_tsm_dma_prepare(struct pci_dev *pdev);
int pci_tsm_dma_enable(struct pci_dev *pdev);
void pci_tsm_dma_cleanup(struct pci_dev *pdev);
struct pci_tsm *pci_tsm_trylock_association(struct pci_tsm *tsm);
void pci_tsm_unlock_association(struct pci_tsm *tsm);
void pci_tsm_set_ready(struct pci_tsm_pf0 *pf0, bool ready);
int pci_tsm_register(struct tsm_dev *tsm_dev);
void pci_tsm_unregister(struct tsm_dev *tsm_dev);
void pci_tsm_prepare_unregister(struct tsm_dev *tsm_dev);
int pci_tsm_link_constructor(struct pci_dev *pdev, struct pci_tsm *tsm,
			     struct tsm_dev *tsm_dev);
int pci_tsm_pf0_constructor(struct pci_dev *pdev, struct pci_tsm_pf0 *pf0,
			    struct tsm_dev *tsm_dev);
int pci_tsm_devsec_constructor(struct pci_dev *pdev, struct pci_tsm_devsec *devsec,
			       struct tsm_dev *tsm_dev);
void pci_tsm_pf0_destructor(struct pci_tsm_pf0 *pf0);
int pci_tsm_doe_transfer(struct pci_dev *pdev, u8 type, const void *req,
			 size_t req_sz, void *resp, size_t resp_sz);
bool pci_tsm_is_configured(struct pci_dev *pdev);
struct pci_tsm_context *pci_tsm_context_get(struct pci_dev *pdev,
					    struct tsm_dev *tsm_dev);
void pci_tsm_context_put(struct pci_tsm_context *context);
struct pci_tsm_pf0 *pci_tsm_context_pf0(struct pci_tsm_context *context);
struct pci_dev *pci_tsm_context_dsm_dev(struct pci_tsm_context *context);
bool pci_tsm_context_match_device(struct pci_tsm_context *context,
				  struct pci_dev *pdev);
struct tsm_dev *pci_tsm_get_device(struct pci_dev *pdev);
struct pci_tsm_devsec *to_pci_tsm_devsec(struct pci_tsm *tsm);
int pci_tsm_mmio_setup(struct pci_dev *pdev, struct pci_tsm_mmio *mmio);
void pci_tsm_mmio_teardown(struct pci_tsm_mmio *mmio);
struct pci_tsm_mmio *pci_tsm_mmio_alloc_report(struct pci_dev *pdev,
					    const void *report_data, size_t report_sz);
int pci_tsm_mmio_free(struct pci_dev *pdev, struct pci_tsm_mmio *mmio);
#else
static inline bool is_pci_tsm_pf0(struct pci_dev *pdev)
{
	return false;
}

static inline int pci_tsm_dma_prepare(struct pci_dev *pdev)
{
	return 0;
}

static inline int pci_tsm_dma_enable(struct pci_dev *pdev)
{
	return 0;
}

static inline void pci_tsm_dma_cleanup(struct pci_dev *pdev)
{
}

static inline struct pci_tsm *pci_tsm_trylock_association(struct pci_tsm *tsm)
{
	return ERR_PTR(-ENODEV);
}

static inline void pci_tsm_unlock_association(struct pci_tsm *tsm)
{
}

static inline void pci_tsm_set_ready(struct pci_tsm_pf0 *pf0, bool ready)
{
}

static inline int pci_tsm_register(struct tsm_dev *tsm_dev)
{
	return 0;
}
static inline void pci_tsm_unregister(struct tsm_dev *tsm_dev)
{
}

static inline void pci_tsm_prepare_unregister(struct tsm_dev *tsm_dev)
{
}

static inline bool pci_tsm_is_configured(struct pci_dev *pdev)
{
	return false;
}

static inline struct tsm_dev *pci_tsm_get_device(struct pci_dev *pdev)
{
	return NULL;
}

static inline struct pci_tsm_context *
pci_tsm_context_get(struct pci_dev *pdev, struct tsm_dev *tsm_dev)
{
	return ERR_PTR(-EOPNOTSUPP);
}

static inline void pci_tsm_context_put(struct pci_tsm_context *context)
{
}

static inline struct pci_tsm_pf0 *
pci_tsm_context_pf0(struct pci_tsm_context *context)
{
	return NULL;
}

static inline struct pci_dev *
pci_tsm_context_dsm_dev(struct pci_tsm_context *context)
{
	return NULL;
}

static inline bool
pci_tsm_context_match_device(struct pci_tsm_context *context,
			     struct pci_dev *pdev)
{
	return false;
}
#endif

DEFINE_FREE(pci_tsm_unlock, struct pci_tsm *,
	if (!IS_ERR_OR_NULL(_T))
		pci_tsm_unlock_association(_T))

extern struct rw_semaphore pci_tsm_rwsem;

#endif /*__PCI_TSM_H */
