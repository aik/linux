/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_GUEST_MEMFD_H
#define _LINUX_GUEST_MEMFD_H

#include <linux/bits.h>
#include <linux/mm_types.h>
#include <linux/types.h>

#define GUEST_MEMFD_PFN_MMIO	BIT_ULL(0)

struct file;
struct folio;
struct inode;
struct iommufd_ctx;
struct kvm_gmem_dma;
struct mempolicy;
struct kvm;

/* Binding data stays valid only while the provider is active. */
struct guest_memfd_device_binding {
	/* Architecture-specific mapping owner, e.g. an RMM vDEVICE handle. */
	unsigned long owner;
	u64 vdev_id;
};

/**
 * struct guest_memfd_device - Device memory context supplied during attach()
 * @size: File size in bytes
 * @flags: GUEST_MEMFD_FLAG_* creation flags
 * @binding: Mapping owner and device ID set by attach(), with the underlying
 *           resources pinned until release()
 * @dma_owner: Optional IOMMUFD context allowed to map the device PFNs.
 *             Set only if the context and BAR addresses remain stable until
 *             release() and the provider revokes mappings before reuse.
 * @file: Weak reference, published and cleared under the provider lock.
 *        Take a reference with get_file_active() before dropping that lock.
 * @revoke_locked: Reclaim all device PFNs with the file pinned, the mapping
 *                 invalidate lock held for write and the provider locked.
 */
struct guest_memfd_device {
	u64 size;
	u64 flags;
	struct guest_memfd_device_binding binding;
	struct iommufd_ctx *dma_owner;
	struct file *file;
	int (*revoke_locked)(struct file *file);
};

/**
 * struct guest_memfd_handle - PFN information and an optional folio reference
 * @pfn: Physical frame number
 * @pfn_attrs: GUEST_MEMFD_PFN_* memory type and permissions
 * @max_order: Largest order of a contiguous range with the same PFN attributes
 * @folio: Optional locked folio reference, managed by the core
 *
 * The core unlocks the folio before dropping its reference. Population keeps
 * the reference while its callback runs without the folio lock. A host folio
 * fault instead transfers the locked reference to the MM. PFN providers leave
 * @folio NULL and keep their PFNs stable under the inode invalidate lock.
 */
struct guest_memfd_handle {
	unsigned long pfn;
	u64 pfn_attrs;
	int max_order;
	struct folio *folio;
};

/**
 * struct guest_memfd_provider_operations - Operations for external memory providers
 * @attach: Attach to a resource file, perform filesystem-specific validation,
 *          and return an opaque provider context. Pin resources and callback
 *          code until release(). Device providers receive their core context
 *          in the device argument, which is NULL for other providers.
 *          The kvm argument identifies the VM and is valid during attach();
 *          providers must not retain it.
 * @release: Release provider context and unpin any resources. Must not access
 *           the VM here; its file reference may be gone.
 * @device_memory: Memory is device MMIO rather than RAM. The core maps its
 *                 userspace VMAs noncached and decrypted, with device flags.
 *                 Shared userspace faults are resolved through @get_pfn
 * @prepare_memory_region: Optional check of a memory range and preparation
 *                         for access. Called after common file checks and
 *                         before publishing the memslot. Offset and size are
 *                         in bytes. The flags contain only
 *                         KVM_MEM_LOG_DIRTY_PAGES and KVM_MEM_READONLY bits.
 *                         Return 0 on success or a negative error code.
 * @lock: Optional provider lock for mapping and attribute changes. Called
 *        with the inode invalidate lock held for write, before guest
 *        invalidation starts.
 * @unlock: Release the provider lock taken by lock(). Called after guest
 *          invalidation ends and any successful attribute publication, with
 *          the inode invalidate lock still held.
 * @update_private_ranges: Optional notification of whether committed private
 *                         ranges remain. Called after attribute publication,
 *                         and with false after final file cleanup, under the
 *                         inode invalidate lock and any provider lock.
 * @prepare_attributes: Optional memory validation before conversion, under
 *                      the inode invalidate lock for write, before taking
 *                      the provider lock or starting guest invalidation. Host mappings have
 *                      been removed for private conversion. Set @err_index on
 *                      failure; it initially points to the range start. NULL
 *                      selects folio validation for folio providers; for
 *                      other providers, NULL skips this validation.
 * @allocate_range: Preallocate [start, end), without architecture private
 *                  preparation. Called with the inode invalidate lock held
 *                  for read.
 * @release_range: Remove host mappings and release memory in [start, end),
 *                 after core guest invalidation, under the inode invalidate
 *                 write lock and any provider lock. Also called at final
 *                 inode cleanup, when no bindings remain. The optional pfn
 *                 identifies memory revoked by the provider. release_backing
 *                 is false for provider-initiated revocation, true otherwise.
 *                 Supplying this without allocate_range()
 *                 supports a fixed memory range and disables fallocate(),
 *                 including hole punching.
 * @mmap: Configure provider-specific VMA flags and operations after common
 *        mapping permission checks. Supply with fault(), or omit both to
 *        select folio/PFN host-mapping defaults.
 * @fault: Resolve a shared host fault under the inode invalidate read lock.
 *         Default folio helpers transfer a locked page reference to the MM
 *         and return VM_FAULT_LOCKED; default PFN helpers insert the PFN with
 *         its memory type and permissions, then release their temporary
 *         reference.
 * @alloc_folio: Allocate an uninserted folio for a given index and NUMA policy.
 *               Must return a pointer to a struct folio on success, or an
 *               ERR_PTR() error code on failure. Must never return NULL.
 * @invalidate_folio: Notify provider that a folio has been invalidated.
 * @get_pfn: Get the PFN for initialized memory at an index. Return zero on
 *           success or a negative error code. Called with the inode
 *           invalidate lock held. Fill the handle with its PFN, attributes
 *           and order. Folio helpers also return a locked folio reference in
 *           guest_memfd_handle.folio for the core to unlock and release.
 *           PFN providers leave folio NULL and keep their PFNs stable until
 *           the caller releases the inode invalidate lock.
 *           Folio providers supplying get_pfn() must also supply mmap() and
 *           fault() when host mmap is enabled. The default fault expects a
 *           locked folio reference in guest_memfd_handle.folio.
 * @lookup_pfn_range: Look up the PFN for a given index. Returns 0 on success
 *                    with the physical frame number in @pfn and the number of
 *                    contiguous pages the mapping is valid for in @nr_pages.
 *                    The provider does not need to ensure that backing memory
 *                    is present. If backing memory is not available, return
 *                    -ENOENT. Return a negative error code on other failure.
 *                    The provider must define @get_pfn when @lookup_pfn_range
 *                    is defined, or omit both to use the folio helper.
 *                    Lookup must not allocate memory or prepare it for access.
 *                    PFNs remain stable under the inode invalidate lock and
 *                    any provider lock held by conversion/reclaim callers.
 * @put_pfn_range: Release a range of PFNs previously obtained for a given
 *                 index.  The provider does not need to ensure that backing
 *                 memory is present. If backing memory is not available, the
 *                 provider should skip the unbacked range. Not called on
 *                 kvm_gmem_revoke().
 *
 * Used by filesystems and device drivers that provide memory for guest_memfd.
 */
struct guest_memfd_provider_operations {
	void *(*attach)(struct inode *gmem_inode, struct file *resource_file,
			struct kvm *kvm, struct guest_memfd_device *device);
	void (*release)(void *provider);
	int (*prepare_memory_region)(void *provider, u64 offset, u64 size,
				     u32 flags);
	void (*lock)(void *provider);
	void (*unlock)(void *provider);
	void (*update_private_ranges)(void *provider, bool has_private_ranges);
	int (*prepare_attributes)(struct inode *inode, void *provider, pgoff_t start,
			size_t nr_pages, u64 memory_attrs, pgoff_t *err_index);
	int (*allocate_range)(struct inode *inode, void *provider,
			      pgoff_t start, pgoff_t end);
	int (*release_range)(struct inode *inode, void *provider,
			pgoff_t start, pgoff_t end, const unsigned long *pfn,
			u64 pfn_attrs, bool release_backing);
	int (*mmap)(struct inode *inode, void *provider, struct vm_area_struct *vma);
	vm_fault_t (*fault)(struct inode *inode, void *provider, struct vm_fault *vmf);
	struct folio *(*alloc_folio)(void *provider, pgoff_t index,
				     struct mempolicy *mpol);
	void (*invalidate_folio)(void *provider, struct folio *folio);
	int (*get_pfn)(struct inode *inode, void *provider, pgoff_t index,
		       struct guest_memfd_handle *handle);
	int (*lookup_pfn_range)(struct inode *inode, void *provider, pgoff_t index,
				unsigned long *pfn, size_t *nr_pages,
				u64 *pfn_attrs);
	void (*put_pfn_range)(void *provider, pgoff_t index, size_t nr_pages);
	bool device_memory;
};

bool kvm_gmemfd_is_device(struct file *file);
struct kvm_gmem_dma *kvm_gmemfd_map_mmio(struct file *file, struct iommufd_ctx *ictx,
					unsigned long start, size_t length, struct phys_vec *phys,
					void (*revoke)(void *), void *data);
void kvm_gmemfd_unmap_mmio(struct kvm_gmem_dma *dma);

#ifdef CONFIG_KVM_GUEST_MEMFD
int kvm_gmem_revoke(struct inode *inode, pgoff_t start, size_t nr_pages,
		    const unsigned long *pfn, u64 pfn_attrs);
#else
static inline int kvm_gmem_revoke(struct inode *inode, pgoff_t start, size_t nr_pages,
				  const unsigned long *pfn, u64 pfn_attrs)
{
	return -EOPNOTSUPP;
}
#endif

#endif /* _LINUX_GUEST_MEMFD_H */
