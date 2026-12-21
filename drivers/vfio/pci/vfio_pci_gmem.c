// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 ARM Ltd.
 */
#include <linux/guest_memfd.h>
#include <linux/iommufd.h>
#include <linux/kvm.h>
#include <linux/mm.h>
#include <linux/overflow.h>
#include <linux/pci.h>
#include <linux/pm_runtime.h>
#include <linux/slab.h>
#include <linux/vfio_pci_core.h>

#include "../vfio.h"
#include "vfio_pci_priv.h"
#include "vfio_pci_gmem.h"

/**
 * vfio_gmem_resolve_bar_range() - validate and resolve a VFIO BAR interval
 * @ctx: attached VFIO provider
 * @offset: byte offset in the VFIO region namespace
 * @size: interval length in bytes
 * @bar: output BAR index
 * @bar_offset: output byte offset within that BAR
 * @pa: output starting physical address
 *
 * Return: 0 on success, -EINVAL for an ineligible interval, or the cached
 * BAR reservation or iomap error.
 */
static int vfio_gmem_resolve_bar_range(struct vfio_pci_gmem *ctx, u64 offset,
		u64 size, u32 *bar, u64 *bar_offset, phys_addr_t *pa)
{
	struct pci_dev *pdev = ctx->vdev->pdev;
	resource_size_t start, len;
	u32 index = offset >> VFIO_PCI_OFFSET_SHIFT;
	u64 off = offset & ((1ULL << VFIO_PCI_OFFSET_SHIFT) - 1);
	int ret;

	if (!size || !PAGE_ALIGNED(offset | size))
		return -EINVAL;

	if (offset >= ctx->gmem->size ||
	    size > ctx->gmem->size - offset)
		return -EINVAL;

	if (index >= PCI_STD_NUM_BARS)
		return -EINVAL;

	start = pci_resource_start(pdev, index);
	len = pci_resource_len(pdev, index);

	if (!ctx->vdev->bar_mmap_supported[index] ||
	    !(pci_resource_flags(pdev, index) & IORESOURCE_MEM) ||
	    !PAGE_ALIGNED(start))
		return -EINVAL;

	if (off >= len || size > len - off)
		return -EINVAL;

	/* The interval must not cross into the next VFIO region. */
	if (size > (1ULL << VFIO_PCI_OFFSET_SHIFT) - off)
		return -EINVAL;

	if (check_add_overflow(start, off, pa))
		return -EINVAL;

	ret = PTR_ERR_OR_ZERO(vfio_pci_core_get_iomap(ctx->vdev, index));
	if (ret)
		return ret;

	*bar = index;
	*bar_offset = off;
	return 0;
}

/**
 * vfio_gmem_has_private_mmio() - check for private BAR ranges
 * @data: attached VFIO provider context
 *
 * Return: true if the core has committed private BAR ranges.
 */
static bool vfio_gmem_has_private_mmio(void *data)
{
	struct vfio_pci_gmem *ctx = data;

	/* The caller holds mmio_lock, including before attach() returns. */
	return READ_ONCE(ctx->has_private_ranges);
}

/**
 * vfio_gmem_attach() - prepare a VFIO PCI device to supply guest_memfd memory
 * @inode: guest_memfd inode supplied by the core
 * @file: open VFIO device file supplying the BAR namespace
 * @kvm: VM that must own the IOMMUFD vDEVICE
 * @gdev: device memory context supplied by guest_memfd
 *
 * Require @file to be bound to IOMMUFD. Reject the request if VFIO BAR
 * mappings, dma-buf exports or ioeventfd handlers already exist.
 *
 * Require the device to be in D0 and retain a runtime-PM reference to
 * prevent runtime suspend. Obtain the existing IOMMUFD vDEVICE after
 * checking that it belongs to @kvm. Keep both references until
 * vfio_gmem_release().
 *
 * Generic VFIO keeps @file referenced until vfio_gmem_release() returns.
 *
 * Return: Provider context on success, or an ERR_PTR() on failure.
 */
static void *vfio_gmem_attach(struct inode *inode, struct file *file,
		struct kvm *kvm, struct guest_memfd_device *gdev)
{
	struct vfio_device_file *df = file->private_data;
	struct vfio_pci_core_device *vdev =
		container_of(df->device, struct vfio_pci_core_device, vdev);
	struct vfio_pci_gmem *ctx;
	struct iommufd_vdevice *ivdev;
	int ret;

	if (!gdev)
		return ERR_PTR(-EOPNOTSUPP);

	ctx = kzalloc_obj(*ctx);
	if (!ctx)
		return ERR_PTR(-ENOMEM);

	ctx->vdev = vdev;
	ctx->gmem = gdev;
	ctx->has_private_ranges = !(gdev->flags & GUEST_MEMFD_FLAG_INIT_SHARED);
	ctx->mapping = inode->i_mapping;

	lockdep_assert_held_write(&vdev->vdev.gmem_lock);
	lockdep_assert_held(&vdev->vdev.dev_set->lock);
	/*
	 * Require access to be granted and the file to be bound to IOMMUFD.
	 * The acquire pairs with smp_store_release() after vfio_df_open()
	 * so the device setup is visible before proceeding.
	 */
	if (!smp_load_acquire(&df->access_granted) || !df->iommufd) {
		ret = -EINVAL;
		goto fail;
	}

	/*
	 * Reject setup if dma-buf exports or ioeventfd handlers can access
	 * BARs outside guest_memfd.
	 */
	if (!list_empty_careful(&vdev->dmabufs) || vdev->ioeventfds_nr) {
		ret = -EBUSY;
		goto fail;
	}

	/*
	 * Reject setup while userspace allows the device to runtime suspend.
	 */
	if (READ_ONCE(vdev->pm_runtime_engaged)) {
		ret = -EBUSY;
		goto fail;
	}

	/*
	 * Reject the request if any VFIO BAR mapping exists
	 */
	if (atomic_read(&vdev->mmap_count)) {
		ret = -EBUSY;
		goto fail;
	}

	/* Runtime suspend must stay excluded until provider release. */
	ret = vfio_pci_core_pm_pin_d0(vdev);
	if (ret)
		goto fail;

	ivdev = iommufd_device_attach_mmio_provider(vdev->vdev.iommufd_device,
						    kvm, ctx,
						    vfio_gmem_has_private_mmio, gdev);
	if (IS_ERR(ivdev)) {
		ret = PTR_ERR(ivdev);
		goto fail_pm;
	}
	gdev->binding.vdev_id = ivdev->virt_id;
	/* Attachment pins the IOMMUFD context and freezes BAR decode. */
	gdev->dma_owner = df->iommufd;
	ctx->ivdev = ivdev;
	return ctx;
fail_pm:
	pm_runtime_put(&vdev->pdev->dev);
fail:
	kfree(ctx);
	return ERR_PTR(ret);
}

/**
 * vfio_gmem_prepare_memory_region() - validate a memslot BAR interval
 * @data: attached provider context
 * @offset: byte offset in the VFIO region namespace
 * @size: range length in bytes
 * @flags: requested KVM_MEM_LOG_DIRTY_PAGES and KVM_MEM_READONLY flags
 *
 * Check the entire interval and the BAR's existing iomap. BAR reservations
 * are released by VFIO teardown.
 *
 * Return: 0 on success or a negative error code.
 */
static int vfio_gmem_prepare_memory_region(void *data,
		u64 offset, u64 size, u32 flags)
{
	struct vfio_pci_gmem *ctx = data;
	phys_addr_t pa;
	u64 off;
	u32 bar;

	if (flags & (KVM_MEM_LOG_DIRTY_PAGES | KVM_MEM_READONLY))
		return -EINVAL;

	return vfio_gmem_resolve_bar_range(ctx, offset, size, &bar, &off, &pa);
}

/*
 * Valid BAR ranges always have PFNs; neither get_pfn() nor lookup_pfn_range()
 * needs to allocate or initialize memory. Both use this resolver for the same
 * bounds, BAR reservation and memory-decode checks.
 */
static int vfio_gmem_resolve_pfn_range(struct vfio_pci_gmem *ctx, pgoff_t index,
		unsigned long *pfn, size_t *nr_pages, u64 *pfn_attrs)
{
	struct vfio_pci_core_device *vdev = ctx->vdev;
	phys_addr_t pa;
	u64 off, len;
	u32 bar;
	int ret;

	if ((u64)index >= (ctx->gmem->size >> PAGE_SHIFT))
		return -EINVAL;

	/* Skip the remainder of an invalid region in cleanup walks. */
	off = ((u64)index << PAGE_SHIFT) & ((1ULL << VFIO_PCI_OFFSET_SHIFT) - 1);
	len = min_t(u64, (1ULL << VFIO_PCI_OFFSET_SHIFT) - off,
		    ctx->gmem->size - ((u64)index << PAGE_SHIFT));
	*nr_pages = len >> PAGE_SHIFT;

	lockdep_assert_held(&ctx->mapping->invalidate_lock);
	guard(rwsem_read)(&vdev->memory_lock);
	if (!__vfio_pci_memory_enabled(vdev))
		/* Retrying cannot change the decode state frozen at attachment. */
		return -ENXIO;

	ret = vfio_gmem_resolve_bar_range(ctx, (u64)index << PAGE_SHIFT, PAGE_SIZE,
					  &bar, &off, &pa);
	if (ret)
		return ret;

	len = min_t(u64, pci_resource_len(vdev->pdev, bar) - off,
		    (1ULL << VFIO_PCI_OFFSET_SHIFT) - off);
	len = min_t(u64, len, ctx->gmem->size - ((u64)index << PAGE_SHIFT));
	*pfn_attrs = GUEST_MEMFD_PFN_MMIO;
	*pfn = PHYS_PFN(pa);
	*nr_pages = len >> PAGE_SHIFT;
	return 0;
}

/* Get BAR PFNs; invalidate_lock stabilizes it without a page reference. */
static int vfio_gmem_get_pfn(struct inode *inode, void *data, pgoff_t index,
			     struct guest_memfd_handle *handle)
{
	size_t nr_pages;

	handle->max_order = 0;
	return vfio_gmem_resolve_pfn_range(data, index, &handle->pfn, &nr_pages,
					 &handle->pfn_attrs);
}

/**
 * vfio_gmem_lookup_pfn_range() - look up contiguous BAR PFNs
 * @inode: guest_memfd inode whose invalidate lock is held
 * @data: provider context
 * @index: page index in the VFIO region namespace
 * @pfn: receives the first BAR PFN
 * @nr_pages: receives the contiguous span, or an invalid span on error
 * @pfn_attrs: receives the MMIO memory type
 *
 * The caller holds the inode invalidate lock. Resolve the BAR physical
 * address without allocating memory or accessing its contents.
 *
 * Return: 0 on success or a negative error code.
 */
static int vfio_gmem_lookup_pfn_range(struct inode *inode, void *data,
				      pgoff_t index,
				      unsigned long *pfn, size_t *nr_pages,
				      u64 *pfn_attrs)
{
	int ret = vfio_gmem_resolve_pfn_range(data, index, pfn, nr_pages, pfn_attrs);

	/* A full-file revoke walks the gaps between BARs as well. */
	return ret == -EINVAL ? -ENOENT : ret;
}

static void vfio_gmem_update_private_ranges(void *data, bool has_private_ranges)
{
	struct vfio_pci_gmem *ctx = data;

	WRITE_ONCE(ctx->has_private_ranges, has_private_ranges);
}

/**
 * vfio_gmem_lock() - exclude TDI transitions during mapping changes
 * @context: attached provider context
 *
 * Called with the inode invalidate lock held for write. Hold the vDEVICE
 * MMIO mutex through guest invalidation, architecture conversion and
 * publication of the private-range summary. Revocation, memslot unbind and
 * final file cleanup hold the same mutex without changing attributes.
 */
static void vfio_gmem_lock(void *context)
{
	struct vfio_pci_gmem *ctx = context;

	lockdep_assert_held_write(&ctx->mapping->invalidate_lock);
	iommufd_vdevice_mmio_lock(ctx->ivdev);
}

/**
 * vfio_gmem_unlock() - release the MMIO mutex after mapping changes
 * @context: attached provider context
 */
static void vfio_gmem_unlock(void *context)
{
	struct vfio_pci_gmem *ctx = context;

	lockdep_assert_held_write(&ctx->mapping->invalidate_lock);
	lockdep_assert_held(&ctx->ivdev->mmio_lock);
	iommufd_vdevice_mmio_unlock(ctx->ivdev);
}

/**
 * vfio_gmem_release() - release a provider after successful core cleanup
 * @data: provider context to release
 *
 * Detach from the pinned vDEVICE, drop runtime PM and free the context.
 * Generic VFIO pins the source file through this call and clears attachment
 * state after release returns.
 *
 * The caller holds gmem_lock for write and dev_set->lock. Detachment takes
 * the vDEVICE MMIO lock.
 */
static void vfio_gmem_release(void *data)
{
	struct vfio_pci_gmem *ctx = data;
	struct vfio_pci_core_device *vdev = ctx->vdev;

	lockdep_assert_held_write(&vdev->vdev.gmem_lock);
	lockdep_assert_held(&vdev->vdev.dev_set->lock);
	iommufd_vdevice_detach_mmio_provider(ctx->ivdev);
	pm_runtime_put(&vdev->pdev->dev);
	kfree(ctx);
}

const struct guest_memfd_provider_operations vfio_pci_gmem_provider_ops = {
	.attach = vfio_gmem_attach,
	.prepare_memory_region = vfio_gmem_prepare_memory_region,
	.device_memory = true,
	.lock = vfio_gmem_lock,
	.unlock = vfio_gmem_unlock,
	.update_private_ranges = vfio_gmem_update_private_ranges,
	.get_pfn = vfio_gmem_get_pfn,
	.lookup_pfn_range = vfio_gmem_lookup_pfn_range,
	.release = vfio_gmem_release,
};
EXPORT_SYMBOL_GPL(vfio_pci_gmem_provider_ops);

MODULE_IMPORT_NS("IOMMUFD");
