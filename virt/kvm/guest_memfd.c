// SPDX-License-Identifier: GPL-2.0
#include <linux/anon_inodes.h>
#include <linux/backing-dev.h>
#include <linux/falloc.h>
#include <linux/fs.h>
#include <linux/guest_memfd.h>
#include <linux/kvm_host.h>
#include <linux/maple_tree.h>
#include <linux/mempolicy.h>
#include <linux/pseudo_fs.h>
#include <linux/pagemap.h>
#include <linux/swap.h>

#include "kvm_mm.h"
#include "guest_memfd.h"

static struct vfsmount *kvm_gmem_mnt;

/*
 * A guest_memfd instance can be associated multiple VMs, each with its own
 * "view" of the underlying physical memory.
 *
 * The gmem's inode is effectively the raw underlying physical storage, and is
 * used to track properties of the physical memory, while each gmem file is
 * effectively a single VM's view of that storage, and is used to track assets
 * specific to its associated VM, e.g. memslots=>gmem bindings.
 */
struct gmem_file {
	struct kvm *kvm;
	struct xarray bindings;
	struct list_head entry;

	/* Only the DMA registry may outlive the file, not the VM or provider. */
	refcount_t refs;
	struct mutex dma_lock;
	struct list_head dma_mappings;
};

struct kvm_gmem_dma {
	struct gmem_file *f;
	struct list_head entry;
	pgoff_t start;
	pgoff_t end;
	void (*revoke)(void *data);
	void *data;
};

struct gmem_inode {
	struct shared_policy policy;
	struct inode vfs_inode;
	struct list_head gmem_file_list;

	void *provider;
	const struct guest_memfd_provider_operations *provider_ops;
	struct guest_memfd_provider_operations provider_operations;

	struct guest_memfd_device device;

	u64 flags;
	/*
	 * Every index in this inode, whether memory is populated or
	 * not, is tracked in attributes. The entire range of indices,
	 * corresponding to the size of this inode, is represented in
	 * this maple tree.
	 */
	struct maple_tree attributes;
};

static int gmem_folio_get_pfn(struct inode *inode, void *provider, pgoff_t index,
		struct guest_memfd_handle *handle);
static int gmem_folio_lookup_pfn_range(struct inode *inode, void *provider,
		pgoff_t index, unsigned long *pfn, size_t *nr_pages, u64 *pfn_attrs);
static int gmem_folio_prepare_attributes(struct inode *inode, void *provider,
		pgoff_t start, size_t nr_pages, u64 attrs, pgoff_t *err_index);
static int gmem_folio_allocate_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end);
static int gmem_pfn_allocate_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end);
static int gmem_folio_release_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end, const unsigned long *pfn,
		u64 pfn_attrs, bool release_backing);
static int gmem_pfn_release_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end, const unsigned long *pfn,
		u64 pfn_attrs, bool release_backing);
static int gmem_folio_mmap(struct inode *inode, void *provider,
		struct vm_area_struct *vma);
static int gmem_pfn_mmap(struct inode *inode, void *provider,
		struct vm_area_struct *vma);
static vm_fault_t gmem_folio_fault(struct inode *inode, void *provider,
		struct vm_fault *vmf);
static vm_fault_t gmem_pfn_fault(struct inode *inode, void *provider,
		struct vm_fault *vmf);

static __always_inline struct gmem_inode *GMEM_I(struct inode *inode)
{
	return container_of(inode, struct gmem_inode, vfs_inode);
}

static bool gmem_provider_is_device(struct gmem_inode *gi)
{
	return gi->provider_ops && gi->provider_ops->device_memory;
}

static bool kvm_gmem_is_pfn_mode(struct gmem_inode *gi)
{
	return gi->flags & GUEST_MEMFD_FLAG_PFN_MODE;
}

static void *gmem_native_attach(struct inode *gmem_inode,
		struct file *resource_file, struct kvm *kvm,
		struct guest_memfd_device *device)
{
	return GMEM_I(gmem_inode);
}

static struct folio *gmem_native_alloc_folio(void *provider, pgoff_t index,
					     struct mempolicy *mpol)
{
	struct gmem_inode *gi = provider;
	struct folio *folio;
	gfp_t gfp;

	gfp = mapping_gfp_mask(gi->vfs_inode.i_mapping);
	folio = filemap_alloc_folio(gfp, 0, mpol);
	if (!folio)
		return ERR_PTR(-ENOMEM);

	return folio;
}

static const struct guest_memfd_provider_operations gmem_native_provider_ops = {
	.attach = gmem_native_attach,
	.alloc_folio = gmem_native_alloc_folio,
	.get_pfn = gmem_folio_get_pfn,
	.lookup_pfn_range = gmem_folio_lookup_pfn_range,
	.prepare_attributes = gmem_folio_prepare_attributes,
	.allocate_range = gmem_folio_allocate_range,
	.release_range = gmem_folio_release_range,
	.mmap = gmem_folio_mmap,
	.fault = gmem_folio_fault,
};

static bool gmem_provider_ops_valid(struct kvm *kvm, struct gmem_inode *gi,
				     const struct guest_memfd_provider_operations *ops)
{
	if (!ops || !ops->attach)
		return false;

	if (!!ops->lock != !!ops->unlock)
		return false;

	if (ops == &gmem_native_provider_ops)
		return !kvm_gmem_is_pfn_mode(gi);

	/* get_pfn() and lookup_pfn_range() must describe the same memory. */
	if (!!ops->get_pfn != !!ops->lookup_pfn_range)
		return false;

	if (ops->invalidate_folio && !ops->alloc_folio)
		return false;

	/* A fixed memory range may support release without supporting allocation. */
	if (ops->allocate_range && !ops->release_range)
		return false;

	if (!!ops->mmap != !!ops->fault)
		return false;

	/* The default host fault expects a locked folio in guest_memfd_handle.folio. */
	if (ops->alloc_folio && ops->get_pfn && !ops->fault &&
	    (gi->flags & GUEST_MEMFD_FLAG_MMAP))
		return false;

	if (ops->device_memory) {
		if (!kvm_gmem_is_pfn_mode(gi) ||
		    !(gi->flags & GUEST_MEMFD_FLAG_INIT_SHARED) ||
		    !kvm_arch_gmem_device_supported(kvm) ||
		    !ops->release || ops->alloc_folio || ops->invalidate_folio)
			return false;
	}

	if (kvm_gmem_is_pfn_mode(gi))
		return ops->get_pfn && ops->lookup_pfn_range;

	return ops->alloc_folio != NULL;
}

/*
 * Complete external folio providers here so built-in shmem does not reference
 * helpers in a potentially modular KVM. Native operations are declared statically.
 */
static void gmem_provider_init_ops(struct gmem_inode *gi,
		const struct guest_memfd_provider_operations *ops)
{
	gi->provider_operations = *ops;
	if (ops->alloc_folio) {
		if (!ops->get_pfn) {
			gi->provider_operations.get_pfn = gmem_folio_get_pfn;
			gi->provider_operations.lookup_pfn_range = gmem_folio_lookup_pfn_range;
		}
		if (!ops->prepare_attributes)
			gi->provider_operations.prepare_attributes = gmem_folio_prepare_attributes;
		if (!ops->release_range) {
			gi->provider_operations.allocate_range = gmem_folio_allocate_range;
			gi->provider_operations.release_range = gmem_folio_release_range;
		}
		if (!ops->mmap) {
			gi->provider_operations.mmap = gmem_folio_mmap;
			gi->provider_operations.fault = gmem_folio_fault;
		}
	} else {
		if (!ops->release_range) {
			if (!ops->device_memory)
				gi->provider_operations.allocate_range = gmem_pfn_allocate_range;
			gi->provider_operations.release_range = gmem_pfn_release_range;
		}
		if (!ops->mmap) {
			gi->provider_operations.mmap = gmem_pfn_mmap;
			gi->provider_operations.fault = gmem_pfn_fault;
		}
	}
	gi->provider_ops = &gi->provider_operations;
}

#define GMEM_RESOURCE_FD_NATIVE (-1)

static int kvm_gmem_attach_resource(struct kvm *kvm,
		struct file *file, int resource_fd)
{
	struct inode *inode = file_inode(file);
	struct gmem_inode *gi = GMEM_I(inode);
	const struct guest_memfd_provider_operations *ops = NULL;
	void *provider = ERR_PTR(-EOPNOTSUPP);
	struct file *resource_file = NULL;

	if (resource_fd == GMEM_RESOURCE_FD_NATIVE) {
		ops = &gmem_native_provider_ops;
	} else {
		resource_file = fget_raw(resource_fd);
		if (!resource_file)
			return -EBADF;

		if (resource_file->f_op)
			ops = resource_file->f_op->gmem_provider_ops;
	}

	if (gmem_provider_ops_valid(kvm, gi, ops)) {
		if (ops->device_memory) {
			gi->device.size = i_size_read(inode);
			gi->device.flags = gi->flags;
		}
		provider = ops->attach(inode, resource_file, kvm,
				       ops->device_memory ? &gi->device : NULL);
	}

	if (resource_file)
		fput(resource_file);

	if (IS_ERR(provider))
		return PTR_ERR(provider);

	gi->provider = provider;
	if (ops == &gmem_native_provider_ops)
		gi->provider_ops = ops;
	else
		gmem_provider_init_ops(gi, ops);

	return 0;
}

static struct folio *gmem_provider_alloc_folio(struct gmem_inode *gi,
					       pgoff_t index,
					       struct mempolicy *mpol)
{
	if (gi->provider_ops && gi->provider_ops->alloc_folio)
		return gi->provider_ops->alloc_folio(gi->provider, index, mpol);

	return ERR_PTR(-EOPNOTSUPP);
}

/**
 * gmem_provider_get_pfn - Get a handle for a file index
 * @gi: guest_memfd inode containing the attached provider
 * @index: Page index within the file
 * @handle: Receives PFN information and an optional locked folio reference
 *
 * Folio helpers return a locked folio with a reference. After success, call
 * gmem_unlock_handle(), then gmem_put_handle(). On failure, the provider
 * releases any folio lock or reference taken before the error.
 *
 * A host folio fault instead passes the locked reference to the MM, which
 * handles unlocking and releasing it. Do not call the cleanup helpers then.
 *
 * PFN providers leave handle->folio NULL and keep their PFNs stable while
 * the caller holds the inode invalidate lock. They must not leave per-lookup
 * locks or references requiring provider cleanup.
 *
 * Return: Zero on success, or a negative error code on failure.
 */
static int gmem_provider_get_pfn(struct gmem_inode *gi, pgoff_t index,
		struct guest_memfd_handle *handle)
{
	int ret;

	*handle = (struct guest_memfd_handle){};
	ret = gi->provider_ops->get_pfn(&gi->vfs_inode, gi->provider, index, handle);
	return ret;
}

/**
 * gmem_unlock_handle - Unlock the folio returned in a handle
 * @handle: Result returned by gmem_provider_get_pfn()
 *
 * Keep the folio reference until gmem_put_handle(). PFN providers return no
 * folio, so there is nothing to unlock.
 */
static void gmem_unlock_handle(struct guest_memfd_handle *handle)
{
	if (handle->folio)
		folio_unlock(handle->folio);
}

/**
 * gmem_put_handle - Release the folio reference returned in a handle
 * @handle: Result already passed to gmem_unlock_handle()
 *
 * PFN providers return no folio, so there is no temporary reference to drop.
 */
static void gmem_put_handle(struct guest_memfd_handle *handle)
{
	if (handle->folio)
		folio_put(handle->folio);
}

static int gmem_provider_lookup_pfn_range(struct gmem_inode *gi, pgoff_t index,
		kvm_pfn_t *pfn, size_t *nr_pages, u64 *pfn_attrs)
{
	unsigned long raw_pfn;
	int r;

	/* Initialize the length in case an error leaves it unset by the provider. */
	*nr_pages = 0;
	r = gi->provider_ops->lookup_pfn_range(&gi->vfs_inode, gi->provider, index, &raw_pfn,
					       nr_pages, pfn_attrs);
	if (r)
		return r;

	/* *nr_pages must be > 0 if there is no error. */
	if (WARN_ON_ONCE(!*nr_pages))
		return -EINVAL;

	*pfn = raw_pfn;
	return 0;
}

static void gmem_provider_invalidate_folio(struct gmem_inode *gi,
					   struct folio *folio)
{
	if (gi->provider_ops && gi->provider_ops->invalidate_folio)
		gi->provider_ops->invalidate_folio(gi->provider, folio);
}

static void gmem_provider_put_pfn_range(struct gmem_inode *gi, pgoff_t index,
					size_t nr_pages)
{
	if (gi->provider_ops && gi->provider_ops->put_pfn_range)
		gi->provider_ops->put_pfn_range(gi->provider, index, nr_pages);
}

/**
 * gmem_provider_lock_updates - Take the provider lock for memory updates
 * @gi: guest_memfd inode containing the attached provider
 *
 * Prevent providers from moving or reassigning memory during guest
 * invalidation, attribute conversion/publication, revocation, unbinding and
 * final cleanup. Pair with gmem_provider_unlock_updates(). Providers
 * requiring no additional locking may omit both lock() and unlock().
 *
 * This is separate from locking inside get_pfn(); it neither acquires a PFN
 * reference nor pairs with gmem_unlock_handle().
 *
 * Caller holds the inode invalidate lock for write through
 * gmem_provider_unlock_updates().
 */
static void gmem_provider_lock_updates(struct gmem_inode *gi)
{
	if (gi->provider_ops && gi->provider_ops->lock)
		gi->provider_ops->lock(gi->provider);
}

/**
 * gmem_provider_unlock_updates - Release the provider lock for memory updates
 * @gi: guest_memfd inode passed to gmem_provider_lock_updates()
 *
 * Release the provider lock after guest invalidation and any attribute
 * publication are complete. This does not unlock or put an individual PFN reference.
 *
 * Caller holds the inode invalidate lock for write.
 */
static void gmem_provider_unlock_updates(struct gmem_inode *gi)
{
	if (gi->provider_ops && gi->provider_ops->unlock)
		gi->provider_ops->unlock(gi->provider);
}

static void gmem_provider_release(struct gmem_inode *gi)
{
	if (gi->provider_ops && gi->provider_ops->release)
		gi->provider_ops->release(gi->provider);
}

#define kvm_gmem_for_each_file(f, inode) \
	list_for_each_entry(f, &GMEM_I(inode)->gmem_file_list, entry)

/**
 * folio_file_pfn - like folio_file_page, but return a pfn.
 * @folio: The folio which contains this index.
 * @index: The index we want to look up.
 *
 * Return: The pfn for this index.
 */
static inline kvm_pfn_t folio_file_pfn(struct folio *folio, pgoff_t index)
{
	return folio_pfn(folio) + (index & (folio_nr_pages(folio) - 1));
}

static pgoff_t kvm_gmem_get_index(struct kvm_memory_slot *slot, gfn_t gfn)
{
	return gfn - slot->base_gfn + slot->gmem.pgoff;
}

static u64 kvm_gmem_get_default_attributes(struct inode *inode)
{
	bool init_shared = GMEM_I(inode)->flags & GUEST_MEMFD_FLAG_INIT_SHARED;

	return init_shared ? 0 : KVM_MEMORY_ATTRIBUTE_PRIVATE;
}

static u64 kvm_gmem_get_attributes(struct inode *inode, void *entry)
{
	if (WARN_ON_ONCE(!entry))
		return kvm_gmem_get_default_attributes(inode);

	return xa_to_value(entry);
}

static bool kvm_gmem_is_private_mem(struct inode *inode, pgoff_t index)
{
	struct maple_tree *mt = &GMEM_I(inode)->attributes;
	void *entry = mtree_load(mt, index);

	return kvm_gmem_get_attributes(inode, entry) &
	       KVM_MEMORY_ATTRIBUTE_PRIVATE;
}

static bool kvm_gmem_is_shared_mem(struct inode *inode, pgoff_t index)
{
	return !kvm_gmem_is_private_mem(inode, index);
}

static bool kvm_gmem_range_has_attributes(struct inode *inode,
					  pgoff_t index, size_t nr_pages,
					  u64 attributes)
{
	struct maple_tree *mt = &GMEM_I(inode)->attributes;
	pgoff_t end = index + nr_pages - 1;
	void *entry;

	lockdep_assert(mt_lock_is_held(mt));

	mt_for_each(mt, entry, index, end) {
		if (kvm_gmem_get_attributes(inode, entry) != attributes)
			return false;
	}

	return true;
}

/*
 * Returns a locked folio on success.  The caller is responsible for
 * setting the up-to-date flag before the memory is mapped into the guest.
 * There is no backing storage for the memory, so the folio will remain
 * up-to-date until it's removed.
 *
 * Ignore accessed, referenced, and dirty flags.  The memory is
 * unevictable and there is no storage to write back to.
 */
static struct folio *kvm_gmem_get_folio(struct inode *inode, pgoff_t index)
{
	/* TODO: Support huge pages. */
	struct mempolicy *policy;
	struct folio *folio;
	int r;

retry:
	/*
	 * Fast-path: See if folio is already present in mapping to avoid
	 * policy_lookup.
	 */
	folio = filemap_lock_folio(inode->i_mapping, index);
	if (!IS_ERR(folio))
		return folio;

	policy = mpol_shared_policy_lookup(&GMEM_I(inode)->policy, index);
	folio = gmem_provider_alloc_folio(GMEM_I(inode), index, policy);
	mpol_cond_put(policy);
	if (IS_ERR(folio))
		return folio;

	r = filemap_add_folio(inode->i_mapping, folio, index, GFP_KERNEL);
	if (r) {
		gmem_provider_invalidate_folio(GMEM_I(inode), folio);
		folio_put(folio);
		if (r == -EEXIST)
			goto retry;
		return ERR_PTR(r);
	}

	/*
	 * External interfaces like kvm_gmem_get_pfn() support dealing
	 * with hugepages to a degree, but internally, guest_memfd currently
	 * assumes that all folios are order-0 and handling would need
	 * to be updated for anything otherwise (e.g. page-clearing
	 * operations).
	 */
	WARN_ON_ONCE(folio_order(folio));

	return folio;
}

/* Conversion holds invalidate_lock for write, excluding truncation/allocation. */
static int gmem_folio_lookup_pfn_range(struct inode *inode, void *provider,
		pgoff_t index, unsigned long *pfn, size_t *nr_pages, u64 *pfn_attrs)
{
	struct folio *folio;

	lockdep_assert_held_write(&inode->i_mapping->invalidate_lock);
	folio = filemap_get_folio(inode->i_mapping, index);
	if (IS_ERR(folio)) {
		struct folio_batch fbatch;
		pgoff_t end = i_size_read(inode) >> PAGE_SHIFT;
		pgoff_t next = index;

		if (PTR_ERR(folio) != -ENOENT)
			return PTR_ERR(folio);

		folio_batch_init(&fbatch);
		if (filemap_get_folios(inode->i_mapping, &next, end - 1, &fbatch)) {
			end = fbatch.folios[0]->index;
			folio_batch_release(&fbatch);
		}
		*nr_pages = end - index;
		return -ENOENT;
	}

	*pfn = folio_file_pfn(folio, index);
	*nr_pages = folio_next_index(folio) - index;
	*pfn_attrs = 0;
	folio_put(folio);
	return 0;
}

/*
 * Select the mapping types that should be covered by generic guest_memfd
 * invalidation. Device memory can have both shared and private mappings. For
 * RAM, this depends on the file's initial attributes and whether in-place
 * conversion allows the same file to back both shared and private mappings.
 */
static enum kvm_gfn_range_filter kvm_gmem_get_all_gfns_filter(struct inode *inode)
{
	if (gmem_provider_is_device(GMEM_I(inode)) || gmem_in_place_conversion)
		return KVM_FILTER_SHARED | KVM_FILTER_PRIVATE;

	if (GMEM_I(inode)->flags & GUEST_MEMFD_FLAG_INIT_SHARED)
		return KVM_FILTER_SHARED;

	return KVM_FILTER_PRIVATE;
}

static void __kvm_gmem_invalidate_start(struct gmem_file *f, pgoff_t start,
					pgoff_t end,
					enum kvm_gfn_range_filter attr_filter)
{
	bool flush = false, found_memslot = false;
	struct kvm_memory_slot *slot;
	struct kvm *kvm = f->kvm;
	unsigned long index;

	xa_for_each_range(&f->bindings, index, slot, start, end - 1) {
		pgoff_t pgoff = slot->gmem.pgoff;

		struct kvm_gfn_range gfn_range = {
			.start = slot->base_gfn + max(pgoff, start) - pgoff,
			.end = slot->base_gfn + min(pgoff + slot->npages, end) - pgoff,
			.slot = slot,
			.may_block = true,
			.attr_filter = attr_filter,
		};

		if (!found_memslot) {
			found_memslot = true;

			KVM_MMU_LOCK(kvm);
			kvm_mmu_invalidate_start(kvm);
		}

		flush |= kvm_mmu_unmap_gfn_range(kvm, &gfn_range);

#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_INVALIDATE
		kvm_arch_gmem_invalidate_range(kvm, &gfn_range);
#endif
	}

	if (flush)
		kvm_flush_remote_tlbs(kvm);

	if (found_memslot)
		KVM_MMU_UNLOCK(kvm);
}

static void kvm_gmem_invalidate_start(struct inode *inode, pgoff_t start,
				      pgoff_t end,
				      enum kvm_gfn_range_filter filter)
{
	struct gmem_file *f;

	kvm_gmem_for_each_file(f, inode)
		__kvm_gmem_invalidate_start(f, start, end, filter);
}

static void __kvm_gmem_invalidate_end(struct gmem_file *f, pgoff_t start,
				      pgoff_t end)
{
	struct kvm *kvm = f->kvm;

	if (xa_find(&f->bindings, &start, end - 1, XA_PRESENT)) {
		KVM_MMU_LOCK(kvm);
		kvm_mmu_invalidate_end(kvm);
		KVM_MMU_UNLOCK(kvm);
	}
}

static void kvm_gmem_invalidate_end(struct inode *inode, pgoff_t start,
				    pgoff_t end)
{
	struct gmem_file *f;

	kvm_gmem_for_each_file(f, inode)
		__kvm_gmem_invalidate_end(f, start, end);
}

#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_RECLAIM
static int kvm_gmem_pfn_reclaim(struct gmem_inode *gi, pgoff_t start, pgoff_t end)
{
	int err = 0;
	pgoff_t index;

	for (index = start; index < end; ) {
		size_t step = 1;
		size_t nr_pages;
		kvm_pfn_t pfn;
		u64 pfn_attrs;
		int ret;

		ret = gmem_provider_lookup_pfn_range(gi, index, &pfn, &nr_pages,
						     &pfn_attrs);
		step = min_t(size_t, max_t(size_t, nr_pages, 1), end - index);
		if (!ret && (pfn_attrs & GUEST_MEMFD_PFN_MMIO))
			ret = kvm_arch_gmem_reclaim_mmio(pfn, step);
		else if (!ret)
			kvm_arch_gmem_reclaim(pfn, step);
		else if (ret == -ENOENT || !gmem_provider_is_device(gi))
			ret = 0;

		if (ret && !err)
			err = ret;

		index += step;
		cond_resched();
	}
	return err;
}
#endif

/*
 * Folios are managed by the page cache. Truncation removes them, and the MM
 * invokes ->free_folio(), which calls kvm_arch_gmem_reclaim(). Keep that
 * cleanup in ->free_folio() instead of duplicating it in the release path.
 */
static int gmem_folio_release_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end, const unsigned long *pfn,
		u64 pfn_attrs, bool release_backing)
{
	loff_t offset = (loff_t)start << PAGE_SHIFT;
	loff_t len = (loff_t)(end - start) << PAGE_SHIFT;

	truncate_inode_pages_range(inode->i_mapping, offset, offset + len - 1);
	return 0;
}

static int gmem_provider_reclaim(struct gmem_inode *gi, pgoff_t start,
				 pgoff_t end, const unsigned long *pfn,
				 u64 pfn_attrs)
{
#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_RECLAIM
	if (!pfn)
		return kvm_gmem_pfn_reclaim(gi, start, end);
	if (pfn_attrs & GUEST_MEMFD_PFN_MMIO)
		return kvm_arch_gmem_reclaim_mmio(*pfn, end - start);
	kvm_arch_gmem_reclaim(*pfn, end - start);
#endif
	return 0;
}

static int gmem_pfn_release_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end, const unsigned long *pfn,
		u64 pfn_attrs, bool release_backing)
{
	struct gmem_inode *gi = GMEM_I(inode);
	int ret;

	unmap_mapping_pages(inode->i_mapping, start, end - start, true);
	ret = gmem_provider_reclaim(gi, start, end, pfn, pfn_attrs);
	if (ret)
		return ret;

	if (release_backing)
		gmem_provider_put_pfn_range(gi, start, end - start);

	return 0;
}

/* An IOAS mapping is revoked as a unit, including copies in other domains. */
static void gmem_revoke_dma(struct gmem_file *f, pgoff_t start, pgoff_t end)
{
	struct kvm_gmem_dma *dma, *next;

	guard(mutex)(&f->dma_lock);
	list_for_each_entry_safe(dma, next, &f->dma_mappings, entry) {
		if (dma->start >= end || dma->end <= start)
			continue;
		dma->revoke(dma->data);
		list_del_init(&dma->entry);
	}
}

/* Called with the invalidate lock and the provider lock held, in that order. */
static int kvm_gmem_revoke_locked(struct inode *inode, pgoff_t start, pgoff_t end,
				  const unsigned long *pfn, u64 pfn_attrs, bool release_backing)
{
	struct gmem_inode *gi = GMEM_I(inode);
	struct gmem_file *f;
	int ret;

	lockdep_assert_held_write(&inode->i_mapping->invalidate_lock);
	if (gi->device.dma_owner) {
		kvm_gmem_for_each_file(f, inode)
			gmem_revoke_dma(f, start, end);
	}
	kvm_gmem_invalidate_start(inode, start, end, kvm_gmem_get_all_gfns_filter(inode));
	ret = gi->provider_ops->release_range(inode, gi->provider, start, end,
					      pfn, pfn_attrs, release_backing);
	kvm_gmem_invalidate_end(inode, start, end);
	return ret;
}

static int kvm_gmem_revoke_device_locked(struct file *file)
{
	struct inode *inode = file_inode(file);

	return kvm_gmem_revoke_locked(inode, 0, i_size_read(inode) >> PAGE_SHIFT,
				      NULL, 0, false);
}

static int __kvm_gmem_revoke(struct inode *inode, pgoff_t start,
			      size_t nr_pages, const unsigned long *pfn,
			      u64 pfn_attrs, bool release_backing)
{
	pgoff_t max_pages = i_size_read(inode) >> PAGE_SHIFT;
	struct gmem_inode *gi = GMEM_I(inode);
	const struct guest_memfd_provider_operations *ops = gi->provider_ops;
	pgoff_t end;
	int r;

	if (!ops->release_range)
		return -EOPNOTSUPP;

	if (start >= max_pages)
		return 0;

	nr_pages = min_t(size_t, nr_pages, max_pages - start);
	if (!nr_pages)
		return 0;

	end = start + nr_pages;

	/*
	 * Bindings must be stable across invalidation to ensure the start+end
	 * are balanced.
	 */
	filemap_invalidate_lock(inode->i_mapping);
	gmem_provider_lock_updates(gi);
	r = kvm_gmem_revoke_locked(inode, start, end, pfn, pfn_attrs, release_backing);
	gmem_provider_unlock_updates(gi);
	filemap_invalidate_unlock(inode->i_mapping);

	return r;
}

static long kvm_gmem_punch_hole(struct inode *inode, loff_t offset, loff_t len)
{
	return __kvm_gmem_revoke(inode, offset >> PAGE_SHIFT, len >> PAGE_SHIFT,
				 NULL, 0, true);
}

/**
 * kvm_gmem_revoke - Revoke and reclaim a range of memory in guest_memfd.
 * @inode:    The guest_memfd inode.
 * @start:    Starting page index within the file.
 * @nr_pages: Number of pages to revoke.
 * @pfn:      The physical address / frame number being revoked. Directly
 *            reclaims this physical range without querying the provider's
 *            .lookup_pfn_range().
 * @pfn_attrs: GUEST_MEMFD_PFN_* attributes of the supplied PFNs.
 *
 * guest_memfd will do everything to make sure the range revoked is no longer in
 * use across guest and host mappings, as well as reclaim any confidential
 * architecture state.
 *
 * Must be called before accessing memory contents. Keeping the mapping from
 * @start to @pfn constant is the responsibility of the caller.
 * .put_pfn_range() will not be called.
 *
 * Return: 0 on success, or a negative error code on failure.
 */
int kvm_gmem_revoke(struct inode *inode, pgoff_t start, size_t nr_pages,
		    const unsigned long *pfn, u64 pfn_attrs)
{
	return __kvm_gmem_revoke(inode, start, nr_pages, pfn, pfn_attrs, false);
}
EXPORT_SYMBOL_GPL(kvm_gmem_revoke);

static int gmem_folio_allocate_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end)
{
	pgoff_t index;
	int r = 0;

	for (index = start; index < end; ) {
		struct folio *folio;

		if (signal_pending(current)) {
			r = -EINTR;
			break;
		}

		folio = kvm_gmem_get_folio(inode, index);
		if (IS_ERR(folio)) {
			r = PTR_ERR(folio);
			break;
		}

		index = folio_next_index(folio);

		folio_unlock(folio);
		folio_put(folio);

		/* 64-bit only, wrapping the index should be impossible. */
		if (WARN_ON_ONCE(!index))
			break;

		cond_resched();
	}

	return r;
}

static int gmem_pfn_allocate_range(struct inode *inode, void *provider,
		pgoff_t start, pgoff_t end)
{
	struct gmem_inode *gi = GMEM_I(inode);
	pgoff_t index;
	int r = 0;

	for (index = start; index < end; ) {
		pgoff_t next_boundary;
		pgoff_t max_nr_pages;
		struct guest_memfd_handle handle;

		if (signal_pending(current)) {
			r = -EINTR;
			break;
		}

		r = gmem_provider_get_pfn(gi, index, &handle);
		if (r)
			break;

		max_nr_pages = 1UL << handle.max_order;
		gmem_unlock_handle(&handle);
		gmem_put_handle(&handle);
		next_boundary = ALIGN_DOWN(index + max_nr_pages, max_nr_pages);
		index += min_t(size_t, next_boundary - index, end - index);
		cond_resched();
	}

	return r;
}

static long kvm_gmem_allocate(struct inode *inode, loff_t offset, loff_t len)
{
	struct address_space *mapping = inode->i_mapping;
	struct gmem_inode *gi = GMEM_I(inode);
	const struct guest_memfd_provider_operations *ops = gi->provider_ops;
	pgoff_t start, end;
	int r;

	if (!ops->allocate_range)
		return -EOPNOTSUPP;

	/* Dedicated guest is immutable by default. */
	if (offset + len > i_size_read(inode))
		return -EINVAL;

	filemap_invalidate_lock_shared(mapping);

	start = offset >> PAGE_SHIFT;
	end = (offset + len) >> PAGE_SHIFT;
	r = ops->allocate_range(inode, gi->provider, start, end);

	filemap_invalidate_unlock_shared(mapping);

	return r;
}

static long kvm_gmem_fallocate(struct file *file, int mode, loff_t offset,
			       loff_t len)
{
	int ret;

	/* Providers without allocation support cannot be hole punched either. */
	if (!GMEM_I(file_inode(file))->provider_ops->allocate_range)
		return -EOPNOTSUPP;

	if (!(mode & FALLOC_FL_KEEP_SIZE))
		return -EOPNOTSUPP;

	if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE))
		return -EOPNOTSUPP;

	if (!PAGE_ALIGNED(offset) || !PAGE_ALIGNED(len))
		return -EINVAL;

	if (mode & FALLOC_FL_PUNCH_HOLE)
		ret = kvm_gmem_punch_hole(file_inode(file), offset, len);
	else
		ret = kvm_gmem_allocate(file_inode(file), offset, len);

	if (!ret)
		file_modified(file);
	return ret;
}

/* No file users remain, so private attributes cannot create new mappings. */
static void gmem_provider_release_views(struct inode *inode)
{
	struct gmem_inode *gi = GMEM_I(inode);

	/* File release also runs after a failed provider attachment. */
	if (!gi->provider_ops)
		return;

	if (gi->provider_ops->update_private_ranges &&
	    list_is_singular(&gi->gmem_file_list))
		gi->provider_ops->update_private_ranges(gi->provider, false);
}

static void gmem_file_put(struct gmem_file *f)
{
	if (refcount_dec_and_test(&f->refs)) {
		mutex_destroy(&f->dma_lock);
		kfree(f);
	}
}

static int kvm_gmem_release(struct inode *inode, struct file *file)
{
	struct gmem_file *f = file->private_data;
	struct gmem_inode *gi = GMEM_I(inode);
	struct kvm_memory_slot *slot;
	struct kvm *kvm = f->kvm;
	unsigned long index;
	enum kvm_gfn_range_filter filter = kvm_gmem_get_all_gfns_filter(inode);

	/*
	 * Prevent concurrent attempts to *unbind* a memslot.  This is the last
	 * reference to the file and thus no new bindings can be created, but
	 * dereferencing the slot for existing bindings needs to be protected
	 * against memslot updates, specifically so that unbind doesn't race
	 * and free the memslot (kvm_gmem_get_file() will return NULL).
	 */
	mutex_lock(&kvm->slots_lock);

	filemap_invalidate_lock(inode->i_mapping);

	gmem_provider_lock_updates(gi);

	/*
	 * Note!  synchronize_srcu() is _not_ needed after nullifying memslot
	 * bindings as slot->gmem.file cannot be set back to a non-null value
	 * without the memslot first being deleted.  I.e. this relies on the
	 * synchronize_srcu_expedited() in kvm_swap_active_memslots() to ensure
	 * kvm_gmem_get_pfn() (which runs with kvm->srcu held for read) can't
	 * grab a reference to slot->gmem.file even if the struct file object
	 * is reallocated (for use as a different file).
	 *
	 * file_ref_put() provides a full barrier, and __get_file_rcu() the
	 * matching acquire barrier, to ensure that kvm_gmem_get_file() (via
	 * __get_file_rcu()) sees refcount==0 or fails the "file reloaded"
	 * check (file != NULL due to nullifying the file pointer here).
	 *
	 * Unlike most other users of get_file_rcu(), where callers don't care
	 * if they race with a write, only that they have a reference to _a_
	 * live file, kvm_gmem_get_pfn() needs to get the exact file that is
	 * associated with the memslot.  Without the aforementioned SRCU
	 * synchronization, the following could happen:
	 *
	 *  CPU0				CPU1
	 *  kvm_gmem_get_pfn()
	 *    slot->gmem.file == A
	 *					kvm_gmem_release())
	 *					  slot->gmem.file = NULL
	 *
	 *					kvm_set_memory_region()
	 *					  slot deleted
	 *
	 *					kvm_set_memory_region()
	 *					  slot created
	 *					  slot->gmem.file = B (alloc the same object)
	 *
	 *  get_file_active()
	 *    file = B
	 *    file_reloaded = B
	 *
	 * <KVM does weird things with an old memslot + new file>
	 *
	 * Obviously KVM would be broken in many places if the synchronization
	 * were omitted, but it's important to note that get_file_active() does
	 * NOT guarantee a reference to the "original" file was obtained, only
	 * that it grabbed a reference for the returned file, i.e. didn't grab
	 * a reference for file A, but then returned a pointer to file B.
	 */
	xa_for_each(&f->bindings, index, slot)
		WRITE_ONCE(slot->gmem.file, NULL);

	/*
	 * All in-flight operations are gone and new bindings can be created.
	 * Zap all SPTEs pointed at by this file.  Do not free the backing
	 * memory, as its lifetime is associated with the inode, not the file.
	 */
	__kvm_gmem_invalidate_start(f, 0, -1ul, filter);
	__kvm_gmem_invalidate_end(f, 0, -1ul);
	if (gi->device.file == file) {
		gmem_revoke_dma(f, 0, ULONG_MAX);
		WRITE_ONCE(gi->device.file, NULL);
	}
	gmem_provider_release_views(inode);
	gmem_provider_unlock_updates(gi);

	list_del(&f->entry);

	filemap_invalidate_unlock(inode->i_mapping);

	mutex_unlock(&kvm->slots_lock);

	xa_destroy(&f->bindings);
	gmem_file_put(f);

	kvm_put_kvm(kvm);

	return 0;
}

static inline struct file *kvm_gmem_get_file(struct kvm_memory_slot *slot)
{
	/*
	 * Do not return slot->gmem.file if it has already been closed;
	 * there might be some time between the last fput() and when
	 * kvm_gmem_release() clears slot->gmem.file.
	 */
	return get_file_active(&slot->gmem.file);
}

DEFINE_CLASS(gmem_get_file, struct file *, if (_T) fput(_T),
	     kvm_gmem_get_file(slot), struct kvm_memory_slot *slot);

static bool kvm_gmem_supports_mmap(struct inode *inode)
{
	return GMEM_I(inode)->flags & GUEST_MEMFD_FLAG_MMAP;
}

static vm_fault_t gmem_fault_error(int ret)
{
	return ret == -EAGAIN ? VM_FAULT_RETRY : vmf_error(ret);
}

static vm_fault_t gmem_folio_fault(struct inode *inode, void *provider,
		struct vm_fault *vmf)
{
	struct gmem_inode *gi = GMEM_I(inode);
	struct guest_memfd_handle handle;
	struct folio *folio;
	int ret;

	ret = gmem_provider_get_pfn(gi, vmf->pgoff, &handle);
	if (ret)
		return gmem_fault_error(ret);

	folio = handle.folio;
	if (WARN_ON_ONCE(folio_test_large(folio))) {
		gmem_unlock_handle(&handle);
		gmem_put_handle(&handle);
		return VM_FAULT_SIGBUS;
	}

	/* Pass the locked folio reference to the MM fault handler. */
	vmf->page = folio_file_page(folio, vmf->pgoff);
	return VM_FAULT_LOCKED;
}

static vm_fault_t gmem_pfn_fault(struct inode *inode, void *provider,
		struct vm_fault *vmf)
{
	struct gmem_inode *gi = GMEM_I(inode);
	pgprot_t prot = vmf->vma->vm_page_prot;
	struct guest_memfd_handle handle;
	vm_fault_t ret;
	int r;

	r = gmem_provider_get_pfn(gi, vmf->pgoff, &handle);
	if (r)
		return gmem_fault_error(r);

	if (gmem_provider_is_device(gi))
		prot = pgprot_decrypted(pgprot_noncached(prot));
	ret = vmf_insert_pfn_prot(vmf->vma, vmf->address, handle.pfn, prot);
	gmem_unlock_handle(&handle);
	gmem_put_handle(&handle);
	return ret;
}

static vm_fault_t kvm_gmem_fault_user_mapping(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	struct gmem_inode *gi = GMEM_I(inode);
	vm_fault_t ret;

	if (((loff_t)vmf->pgoff << PAGE_SHIFT) >= i_size_read(inode))
		return VM_FAULT_SIGBUS;

	filemap_invalidate_lock_shared(inode->i_mapping);
	if (!kvm_gmem_is_shared_mem(inode, vmf->pgoff))
		ret = VM_FAULT_SIGBUS;
	else
		ret = gi->provider_ops->fault(inode, gi->provider, vmf);
	filemap_invalidate_unlock_shared(inode->i_mapping);
	return ret;
}

#ifdef CONFIG_NUMA
static int kvm_gmem_set_policy(struct vm_area_struct *vma, struct mempolicy *mpol)
{
	struct inode *inode = file_inode(vma->vm_file);

	return mpol_set_shared_policy(&GMEM_I(inode)->policy, vma, mpol);
}

static struct mempolicy *kvm_gmem_get_policy(struct vm_area_struct *vma,
					     unsigned long addr, pgoff_t *ilx)
{
	pgoff_t pgoff = linear_page_index(vma, addr);
	struct inode *inode = file_inode(vma->vm_file);

	*ilx = inode->i_ino;

	/*
	 * Return the memory policy for this index, or NULL if none is set.
	 *
	 * Returning NULL, e.g. instead of the current task's memory policy, is
	 * important for the .get_policy kernel ABI: it indicates that no
	 * explicit policy has been set via mbind() for this memory. The caller
	 * can then replace NULL with the default memory policy instead of the
	 * current task's memory policy.
	 */
	return mpol_shared_policy_lookup(&GMEM_I(inode)->policy, pgoff);
}
#endif /* CONFIG_NUMA */

static const struct vm_operations_struct kvm_gmem_vm_ops = {
	.fault		= kvm_gmem_fault_user_mapping,
#ifdef CONFIG_NUMA
	.get_policy	= kvm_gmem_get_policy,
	.set_policy	= kvm_gmem_set_policy,
#endif
};

/* Device PFNs have fixed addresses and do not use NUMA allocation policy. */
static const struct vm_operations_struct kvm_gmem_device_vm_ops = {
	.fault = kvm_gmem_fault_user_mapping,
};

static int gmem_folio_mmap(struct inode *inode, void *provider,
		struct vm_area_struct *vma)
{
	vma->vm_ops = &kvm_gmem_vm_ops;
	return 0;
}

static int gmem_pfn_mmap(struct inode *inode, void *provider,
		struct vm_area_struct *vma)
{
	struct gmem_inode *gi = GMEM_I(inode);

	/* Keep device memory protections in the VMA for mprotect(). */
	if (gmem_provider_is_device(gi))
		vma->vm_page_prot = pgprot_decrypted(pgprot_noncached(vma->vm_page_prot));

	vm_flags_set(vma, VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = gmem_provider_is_device(gi) ? &kvm_gmem_device_vm_ops :
						 &kvm_gmem_vm_ops;
	return 0;
}

static int kvm_gmem_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct inode *inode = file_inode(file);
	struct gmem_inode *gi = GMEM_I(inode);

	if (!kvm_gmem_supports_mmap(inode))
		return -ENODEV;

	if ((vma->vm_flags & (VM_SHARED | VM_MAYSHARE)) !=
	    (VM_SHARED | VM_MAYSHARE)) {
		return -EINVAL;
	}

	return gi->provider_ops->mmap(inode, gi->provider, vma);
}

bool kvm_gmem_is_private_gfn(struct kvm *kvm, gfn_t gfn)
{
	struct kvm_memory_slot *slot = gfn_to_memslot(kvm, gfn);
	struct inode *inode;

	if (!slot)
		return 0;

	CLASS(gmem_get_file, file)(slot);
	if (!file)
		return 0;

	inode = file_inode(file);

	/*
	 * Rely on the maple tree's internal RCU lock to ensure a stable result.
	 * This result can become stale as soon as the lock is dropped, so the
	 * caller _must_ protect consumption of private vs. shared either by
	 * holding guest_memfd's invalidate lock for the entire duration, or by
	 * checking mmu_invalidate_retry_gfn() under mmu_lock to serialize
	 * against concurrent attribute updates.
	 */
	return kvm_gmem_is_private_mem(inode, kvm_gmem_get_index(slot, gfn));
}
EXPORT_SYMBOL_FOR_KVM_INTERNAL(kvm_gmem_is_private_gfn);

/*
 * Preallocate memory for attributes to be stored on a maple tree, pointed to
 * by mas.  Adjacent ranges with attributes identical to the new attributes
 * will be merged.  Also sets mas's bounds up for storing attributes.
 *
 * This maintains the invariant that ranges with the same attributes will
 * always be merged.
 */
static int kvm_gmem_mas_preallocate(struct ma_state *mas, u64 attributes,
				    pgoff_t start, size_t nr_pages)
{
	pgoff_t end = start + nr_pages;
	pgoff_t last = end - 1;
	void *entry;

	/* Try extending range. entry is NULL on overflow/wrap-around. */
	mas_set(mas, end);
	entry = mas_find(mas, end);
	if (entry && xa_to_value(entry) == attributes)
		last = mas->last;

	if (start > 0) {
		mas_set(mas, start - 1);
		entry = mas_find(mas, start - 1);
		if (entry && xa_to_value(entry) == attributes)
			start = mas->index;
	}

	mas_set_range(mas, start, last);
	return mas_preallocate(mas, xa_mk_value(attributes), GFP_KERNEL);
}

static bool __folio_has_outstanding_references(struct folio *folio,
					       enum lru_cache_drained *drained)
{
	if (folio_maybe_dma_pinned(folio) || folio_mapped(folio))
		return true;

	/* 1 reference held by filemap_get_folios() in the folio batch. */
	lru_cache_drain_for_folio(folio, 1, drained);

	/*
	 * Outstanding references are anything other than those from the page
	 * cache, plus 1 temporary reference held by filemap_get_folios() in the
	 * folio batch.
	 */
	return folio_ref_count(folio) != folio_nr_pages(folio) + 1;
}

static bool kvm_gmem_has_outstanding_references(struct inode *inode,
						pgoff_t start, size_t nr_pages,
						pgoff_t *err_index)
{
	enum lru_cache_drained drained = LRU_CACHE_NOT_DRAINED;
	struct address_space *mapping = inode->i_mapping;
	pgoff_t last = start + nr_pages - 1;
	struct folio_batch fbatch;
	pgoff_t next;
	int i;

	folio_batch_init(&fbatch);

	next = start;
	while (filemap_get_folios(mapping, &next, last, &fbatch)) {
		for (i = 0; i < folio_batch_count(&fbatch); ++i) {
			struct folio *folio = fbatch.folios[i];

			if (__folio_has_outstanding_references(folio, &drained)) {
				*err_index = max(start, folio->index);
				folio_batch_release(&fbatch);
				return true;
			}
		}

		folio_batch_release(&fbatch);
		cond_resched();
	}

	return false;
}

static int gmem_folio_prepare_attributes(struct inode *inode, void *provider,
		pgoff_t start, size_t nr_pages, u64 attrs, pgoff_t *err_index)
{
	if ((attrs & KVM_MEMORY_ATTRIBUTE_PRIVATE) &&
	    kvm_gmem_has_outstanding_references(inode, start, nr_pages, err_index))
		return -EAGAIN;

	return 0;
}

static int gmem_provider_make_shared(struct inode *inode, pgoff_t start,
		pgoff_t end)
{
#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_CONVERT
	struct gmem_inode *gi = GMEM_I(inode);
	void *entry;

	MA_STATE(mas, &gi->attributes, start, start);

	if (!kvm_arch_has_gmem_convert())
		return 0;

	mas_for_each(&mas, entry, end - 1) {
		pgoff_t first = max(start, mas.index);
		pgoff_t last = min(end, mas.last + 1);

		if (!(kvm_gmem_get_attributes(inode, entry) & KVM_MEMORY_ATTRIBUTE_PRIVATE))
			continue;

		while (first < last) {
			size_t nr_pages;
			u64 pfn_attrs;
			kvm_pfn_t pfn;
			int ret;

			ret = gmem_provider_lookup_pfn_range(gi, first, &pfn, &nr_pages,
							     &pfn_attrs);
			if (ret == -ENOENT) {
				/*
				 * Skip the reported hole, advancing at least one page
				 * even if nr_pages is zero, but stop at the end of this
				 * attribute range.
				 */
				first += min_t(size_t, max_t(size_t, nr_pages, 1),
					       last - first);
				cond_resched();
				continue;
			}
			if (ret)
				return ret;

			nr_pages = min_t(size_t, nr_pages, last - first);
			kvm_arch_gmem_make_shared(pfn, nr_pages);
			ret = 0;
			if (ret)
				return ret;

			first += nr_pages;
			cond_resched();
		}
	}
#endif
	return 0;
}

static void gmem_provider_update_attributes(struct inode *inode)
{
	struct gmem_inode *gi = GMEM_I(inode);
	void *entry;
	bool private = false;

	MA_STATE(mas, &gi->attributes, 0, 0);

	if (!gi->provider_ops->update_private_ranges)
		return;

	mas_for_each(&mas, entry, ULONG_MAX) {
		if (kvm_gmem_get_attributes(&gi->vfs_inode, entry) &
		    KVM_MEMORY_ATTRIBUTE_PRIVATE) {
			private = true;
			break;
		}
	}
	gi->provider_ops->update_private_ranges(gi->provider, private);
}

static int __kvm_gmem_set_attributes(struct inode *inode, pgoff_t start,
		size_t nr_pages, u64 attrs, pgoff_t *err_index)
{
	bool to_private = attrs & KVM_MEMORY_ATTRIBUTE_PRIVATE;
	struct address_space *mapping = inode->i_mapping;
	struct gmem_inode *gi = GMEM_I(inode);
	enum kvm_gfn_range_filter filter;
	pgoff_t end = start + nr_pages;
	struct ma_state mas;
	int r = 0;

	*err_index = start;
	filemap_invalidate_lock(mapping);

	if (kvm_gmem_range_has_attributes(inode, start, nr_pages, attrs))
		goto out;

	mas_init(&mas, &gi->attributes, start);
	r = kvm_gmem_mas_preallocate(&mas, attrs, start, nr_pages);
	if (r)
		goto out;

	/*
	 * Before private conversion, forcefully unmap the pages from all userspace
	 * page tables. The folio provider then checks for outstanding references,
	 * e.g. from GUP, and returns -EAGAIN so userspace can retry after those
	 * references are released.
	 */
	if (to_private)
		unmap_mapping_pages(mapping, start, nr_pages, false);

	if (gi->provider_ops->prepare_attributes) {
		r = gi->provider_ops->prepare_attributes(inode, gi->provider, start,
							nr_pages, attrs, err_index);
		if (r)
			goto destroy;
	}

	gmem_provider_lock_updates(gi);

	filter = to_private ? KVM_FILTER_SHARED : KVM_FILTER_PRIVATE;
	kvm_gmem_invalidate_start(inode, start, end, filter);

	/*
	 * Make existing pages host-accessible before publishing shared attributes.
	 * Host faults map shared pages without performing architecture conversion.
	 * Private conversion revokes host mappings here, but can defer making
	 * pages private until a guest fault or prefault.
	 */
	if (!to_private)
		r = gmem_provider_make_shared(inode, start, end);

	if (!r) {
		mas_store_prealloc(&mas, xa_mk_value(attrs));
		gmem_provider_update_attributes(inode);
	}

	if (r)
		mas_destroy(&mas);
	kvm_gmem_invalidate_end(inode, start, end);
	gmem_provider_unlock_updates(gi);
	goto out;

destroy:
	mas_destroy(&mas);
out:
	filemap_invalidate_unlock(mapping);
	return r;
}

static long kvm_gmem_set_attributes(struct file *file, void __user *argp)
{
	struct gmem_file *f = file->private_data;
	struct inode *inode = file_inode(file);
	struct kvm_memory_attributes2 attrs;
	pgoff_t err_index;
	size_t nr_pages;
	pgoff_t index;
	int i, r;

	if (copy_from_user(&attrs, argp, sizeof(attrs)))
		return -EFAULT;

	if (attrs.flags)
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(attrs.reserved); i++) {
		if (attrs.reserved[i])
			return -EINVAL;
	}
	if (!kvm_arch_has_private_mem(f->kvm))
		return -EINVAL;
	if (attrs.attributes & ~KVM_MEMORY_ATTRIBUTE_PRIVATE)
		return -EINVAL;
	if (attrs.size == 0 || attrs.offset + attrs.size < attrs.offset)
		return -EINVAL;
	if (!PAGE_ALIGNED(attrs.offset) || !PAGE_ALIGNED(attrs.size))
		return -EINVAL;

	if (attrs.offset >= i_size_read(inode) ||
	    attrs.offset + attrs.size > i_size_read(inode))
		return -EINVAL;

	nr_pages = attrs.size >> PAGE_SHIFT;
	index = attrs.offset >> PAGE_SHIFT;
	r = __kvm_gmem_set_attributes(inode, index, nr_pages, attrs.attributes,
				      &err_index);
	if (r) {
		attrs.error_offset = ((uint64_t)err_index) << PAGE_SHIFT;

		if (copy_to_user(argp, &attrs, sizeof(attrs)))
			return -EFAULT;
	}

	return r;
}

static long kvm_gmem_ioctl(struct file *file, unsigned int ioctl,
			   unsigned long arg)
{
	switch (ioctl) {
	case KVM_SET_MEMORY_ATTRIBUTES2:
		if (!gmem_in_place_conversion)
			return -ENOTTY;

		return kvm_gmem_set_attributes(file, (void __user *)arg);
	default:
		return -ENOTTY;
	}
}

static struct file_operations kvm_gmem_fops = {
	.mmap		= kvm_gmem_mmap,
	.open		= generic_file_open,
	.release	= kvm_gmem_release,
	.fallocate	= kvm_gmem_fallocate,
	.unlocked_ioctl	= kvm_gmem_ioctl,
};

static int kvm_gmem_migrate_folio(struct address_space *mapping,
				  struct folio *dst, struct folio *src,
				  enum migrate_mode mode)
{
	WARN_ON_ONCE(1);
	return -EINVAL;
}

/*
 * TODO: Support memory failure notification for PFN mode. In PFN mode, memory
 * is not backed by page cache folios, so ->error_remove_folio() will not be
 * invoked by the core memory failure handler.
 */
static int kvm_gmem_error_folio(struct address_space *mapping, struct folio *folio)
{
	struct inode *inode = mapping->host;
	enum kvm_gfn_range_filter filter;
	pgoff_t start, end;

	/*
	 * memory_failure() invokes ->error_remove_folio() while holding the
	 * poisoned folio lock.  Do not block on mapping->invalidate_lock, as
	 * a writer that already holds the invalidate lock can be waiting for
	 * the same folio, e.g. truncation from MADV_REMOVE/FALLOC_FL_PUNCH_HOLE.
	 *
	 * If the invalidate lock is contended, fail the recovery instead of
	 * risking a deadlock in the memory-failure path.
	 */
	if (!filemap_invalidate_trylock_shared(mapping))
		return -EBUSY;

	start = folio->index;
	end = start + folio_nr_pages(folio);

	filter = kvm_gmem_get_all_gfns_filter(inode);
	kvm_gmem_invalidate_start(inode, start, end, filter);

	/*
	 * Do not truncate the range, what action is taken in response to the
	 * error is userspace's decision (assuming the architecture supports
	 * gracefully handling memory errors).  If/when the guest attempts to
	 * access a poisoned page, kvm_gmem_get_pfn() will return -EHWPOISON,
	 * at which point KVM can either terminate the VM or propagate the
	 * error to userspace.
	 */

	kvm_gmem_invalidate_end(mapping->host, start, end);

	filemap_invalidate_unlock_shared(mapping);

	return MF_DELAYED;
}

#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_RECLAIM
static void kvm_gmem_free_folio(struct folio *folio)
{
	kvm_arch_gmem_reclaim(folio_file_pfn(folio, 0), folio_nr_pages(folio));
}
#endif

static void kvm_gmem_invalidate_folio(struct folio *folio, size_t offset,
				      size_t len)
{
	struct inode *inode = folio->mapping->host;
	struct gmem_inode *gi = GMEM_I(inode);

	/* guest_memfd only allows truncating full folios. */
	if (WARN_ON_ONCE(offset != 0 || len != folio_size(folio)))
		return;

	gmem_provider_invalidate_folio(gi, folio);
}

static const struct address_space_operations kvm_gmem_aops = {
	.dirty_folio = noop_dirty_folio,
	.migrate_folio	= kvm_gmem_migrate_folio,
	.error_remove_folio = kvm_gmem_error_folio,
	.invalidate_folio = kvm_gmem_invalidate_folio,
#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_RECLAIM
	.free_folio = kvm_gmem_free_folio,
#endif
};

static int kvm_gmem_setattr(const struct mnt_idmap *idmap, struct dentry *dentry,
			    struct iattr *attr)
{
	return -EINVAL;
}
static const struct inode_operations kvm_gmem_iops = {
	.setattr	= kvm_gmem_setattr,
};

bool __weak kvm_arch_supports_gmem_init_shared(struct kvm *kvm)
{
	return true;
}

static int kvm_gmem_init_inode(struct inode *inode, loff_t size, u64 flags)
{
	struct gmem_inode *gi = GMEM_I(inode);
	MA_STATE(mas, &gi->attributes, 0, (size >> PAGE_SHIFT) - 1);
	u64 attrs;
	int r;

	inode->i_op = &kvm_gmem_iops;
	inode->i_mapping->a_ops = &kvm_gmem_aops;
	inode->i_mode |= S_IFREG;
	inode->i_size = size;
	mapping_set_gfp_mask(inode->i_mapping, GFP_HIGHUSER);

	/*
	 * guest_memfd memory is neither migratable nor swappable: set
	 * inaccessible to gate off both.
	 */
	mapping_set_inaccessible(inode->i_mapping);
	WARN_ON_ONCE(!mapping_unevictable(inode->i_mapping));
	mapping_set_release_always(inode->i_mapping);

	gi->flags = flags;

	mt_set_external_lock(&gi->attributes,
			     &inode->i_mapping->invalidate_lock);

	/*
	 * Store default attributes for the entire gmem instance. Ensuring every
	 * index is represented in the maple tree at all times simplifies the
	 * conversion and merging logic.
	 */
	attrs = kvm_gmem_get_default_attributes(inode);

	/*
	 * Acquire the invalidation lock purely to make lockdep happy.  The
	 * maple tree library expects all stores to be protected via the lock,
	 * and the library can't know when the tree is reachable only by the
	 * caller, as is the case here.
	 */
	filemap_invalidate_lock(inode->i_mapping);
	r = mas_store_gfp(&mas, xa_mk_value(attrs), GFP_KERNEL);
	filemap_invalidate_unlock(inode->i_mapping);

	return r;
}

bool __weak kvm_arch_gmem_device_supported(struct kvm *kvm)
{
	return false;
}

void __weak kvm_arch_gmem_device_bind(struct kvm_memory_slot *slot,
		const struct guest_memfd_device_binding *binding)
{
}

static int __kvm_gmem_create(struct kvm *kvm, loff_t size, u64 flags, int resource_fd)
{
	static const char *name = "[kvm-gmem]";
	struct gmem_file *f;
	struct inode *inode;
	struct file *file;
	int fd, err;

	fd = get_unused_fd_flags(0);
	if (fd < 0)
		return fd;

	f = kzalloc_obj(*f);
	if (!f) {
		err = -ENOMEM;
		goto err_fd;
	}

	/* __fput() will take care of fops_put(). */
	if (!fops_get(&kvm_gmem_fops)) {
		err = -ENOENT;
		goto err_gmem;
	}

	inode = anon_inode_make_secure_inode(kvm_gmem_mnt->mnt_sb, name, NULL);
	if (IS_ERR(inode)) {
		err = PTR_ERR(inode);
		goto err_fops;
	}

	err = kvm_gmem_init_inode(inode, size, flags);
	if (err)
		goto err_inode;

	file = alloc_file_pseudo(inode, kvm_gmem_mnt, name, O_RDWR, &kvm_gmem_fops);
	if (IS_ERR(file)) {
		err = PTR_ERR(file);
		goto err_inode;
	}

	file->f_flags |= O_LARGEFILE;
	file->private_data = f;

	kvm_get_kvm(kvm);
	f->kvm = kvm;
	refcount_set(&f->refs, 1);
	mutex_init(&f->dma_lock);
	INIT_LIST_HEAD(&f->dma_mappings);
	xa_init(&f->bindings);
	list_add(&f->entry, &GMEM_I(inode)->gmem_file_list);

	/*
	 * Ensure all inode and file initialization (such as gmem_file_list and
	 * bindings) is globally visible before exposing the inode to the
	 * provider in ->attach().
	 */
	smp_wmb();

	err = kvm_gmem_attach_resource(kvm, file, resource_fd);
	if (err) {
		fput(file);
		put_unused_fd(fd);
		return err;
	}

	/* Publish only after attach has installed all provider callbacks. */
	if (gmem_provider_is_device(GMEM_I(inode))) {
		struct gmem_inode *gi = GMEM_I(inode);

		filemap_invalidate_lock(inode->i_mapping);
		gmem_provider_lock_updates(gi);
		gi->device.revoke_locked = kvm_gmem_revoke_device_locked;
		WRITE_ONCE(gi->device.file, file);
		gmem_provider_unlock_updates(gi);
		filemap_invalidate_unlock(inode->i_mapping);
	}

	fd_install(fd, file);
	return fd;

err_inode:
	iput(inode);
err_fops:
	fops_put(&kvm_gmem_fops);
err_gmem:
	kfree(f);
err_fd:
	put_unused_fd(fd);
	return err;
}

int kvm_gmem_create(struct kvm *kvm, struct kvm_create_guest_memfd *args)
{
	int resource_fd = GMEM_RESOURCE_FD_NATIVE;
	loff_t size = args->size;
	u64 flags = args->flags;

	if (flags & ~kvm_gmem_get_supported_flags(kvm))
		return -EINVAL;

	if (size <= 0 || !PAGE_ALIGNED(size))
		return -EINVAL;

	if (flags & GUEST_MEMFD_FLAG_PFN_MODE &&
	    !(flags & GUEST_MEMFD_FLAG_USE_RESOURCE))
		return -EINVAL;

	if (flags & GUEST_MEMFD_FLAG_USE_RESOURCE) {
		if (args->resource_fd < 0)
			return -EBADF;
		resource_fd = args->resource_fd;
	} else if (args->resource_fd) {
		return -EINVAL;
	}

	return __kvm_gmem_create(kvm, size, flags, resource_fd);
}

int kvm_gmem_prepare_memory_region(struct kvm *kvm, struct kvm_memory_slot *slot,
				   unsigned int fd, uoff_t offset)
{
	uoff_t size = slot->npages << PAGE_SHIFT;
	struct gmem_inode *gi;
	struct gmem_file *f;
	struct inode *inode;
	struct file *file;
	int ret;


	BUILD_BUG_ON(sizeof(gpa_t) != sizeof(offset));
	BUILD_BUG_ON(sizeof(gfn_t) != sizeof(slot->gmem.pgoff));

	if (WARN_ON_ONCE(slot->flags & KVM_MEMSLOT_GMEM_ONLY))
		return -EINVAL;

	file = fget(fd);
	if (!file)
		return -EBADF;

	if (file->f_op != &kvm_gmem_fops)
		goto err;

	f = file->private_data;
	if (f->kvm != kvm)
		goto err;

	inode = file_inode(file);
	gi = GMEM_I(inode);

	if (!PAGE_ALIGNED(offset) || offset + size > i_size_read(inode))
		goto err;

	if (gi->provider_ops->prepare_memory_region) {
		u32 flags = slot->flags & (KVM_MEM_LOG_DIRTY_PAGES | KVM_MEM_READONLY);

		ret = gi->provider_ops->prepare_memory_region(gi->provider, offset,
							      size, flags);
		if (ret) {
			fput(file);
			return ret;
		}
	}

	/*
	 * Device slots resolve both shared and private faults through guest_memfd.
	 * Identify them as device memory and pass the provider's binding to the
	 * architecture so it can associate mappings with the protected device.
	 */
	if (gmem_provider_is_device(gi)) {
		slot->flags |= KVM_MEMSLOT_GMEM_ONLY | KVM_MEMSLOT_GMEM_DEVICE;
		kvm_arch_gmem_device_bind(slot, &gi->device.binding);
	}

	/*
	 * memslots of flag KVM_MEM_GUEST_MEMFD are immutable to change, so
	 * kvm_gmem_bind() must occur on a new memslot.  Because the memslot
	 * is not visible yet, kvm_gmem_get_pfn() is guaranteed to see the file.
	 */
	slot->gmem.file = file;
	slot->gmem.pgoff = offset >> PAGE_SHIFT;
	if (gmem_in_place_conversion || kvm_gmem_supports_mmap(inode))
		slot->flags |= KVM_MEMSLOT_GMEM_ONLY;

	/*
	 * Gift the caller a reference to the file.  The reference will be
	 * dropped after bindings are established, or if installing the new
	 * memslot ultimately fails.
	 */
	return 0;

err:
	fput(file);
	return -EINVAL;
}

int kvm_gmem_commit_memory_region(struct kvm *kvm, struct kvm_memory_slot *slot)
{
	struct gmem_file *f = slot->gmem.file->private_data;
	struct inode *inode = file_inode(slot->gmem.file);
	unsigned long start, end;
	int r;

	if (WARN_ON_ONCE(slot->gmem.file->f_op != &kvm_gmem_fops))
		return -EIO;

	filemap_invalidate_lock(inode->i_mapping);

	start = slot->gmem.pgoff;
	end = start + slot->npages;

	if (!xa_empty(&f->bindings) &&
	    xa_find(&f->bindings, &start, end - 1, XA_PRESENT)) {
		filemap_invalidate_unlock(inode->i_mapping);
		return -EEXIST;
	}

	r = xa_err(xa_store_range(&f->bindings, start, end - 1, slot, GFP_KERNEL));
	if (r)
		xa_store_range(&f->bindings, start, end - 1, NULL, GFP_KERNEL);

	filemap_invalidate_unlock(inode->i_mapping);

	return r;
}

void kvm_gmem_unbind(struct kvm_memory_slot *slot)
{
	struct file *file = slot->gmem.file;
	unsigned long start = slot->gmem.pgoff;
	unsigned long end = start + slot->npages;
	struct gmem_file *f;
	struct gmem_inode *gi;
	enum kvm_gfn_range_filter filter;

	/*
	 * Nothing to do if the underlying file was _already_ closed, as
	 * kvm_gmem_release() invalidates and nullifies all bindings.
	 */
	if (!file)
		return;

	/*
	 * However, if the file is _being_ closed, then the bindings need to be
	 * removed as kvm_gmem_release() might not run until after the memslot
	 * is freed.  Modifying the bindings is safe even if the file is dying
	 * as kvm_gmem_release() nullifies slot->gmem.file under slots_lock,
	 * and only puts its reference to KVM after destroying all bindings.
	 * I.e. reaching this point means kvm_gmem_release() hasn't destroyed
	 * the bindings or freed the gmem_file and can't do so until the caller
	 * drops slots_lock, so there's no need to verify the file is live.
	 */
	f = file->private_data;
	gi = GMEM_I(file_inode(file));
	filter = kvm_gmem_get_all_gfns_filter(file_inode(file));

	filemap_invalidate_lock(file->f_mapping);
	gmem_provider_lock_updates(gi);
	__kvm_gmem_invalidate_start(f, start, end, filter);
	__kvm_gmem_invalidate_end(f, start, end);
	xa_store_range(&f->bindings, start, end - 1, NULL, GFP_KERNEL);

	/*
	 * Note, the caller is responsible for ensuring the slot is unreachable
	 * before unbinding, e.g. by synchronizing SRCU after deleting the slot,
	 * to guarantee kvm_gmem_get_pfn() can't see the slot+file.
	 */
	WRITE_ONCE(slot->gmem.file, NULL);
	gmem_provider_unlock_updates(gi);
	filemap_invalidate_unlock(file->f_mapping);
}

/* Return a locked folio reference for the core to manage. */
static int gmem_folio_get_pfn(struct inode *inode, void *provider, pgoff_t index,
		struct guest_memfd_handle *handle)
{
	struct folio *folio;

	folio = kvm_gmem_get_folio(inode, index);
	if (IS_ERR(folio))
		return PTR_ERR(folio);

	if (folio_test_hwpoison(folio)) {
		folio_unlock(folio);
		folio_put(folio);
		return -EHWPOISON;
	}

	if (!folio_test_uptodate(folio)) {
		clear_highpage(folio_page(folio, 0));
		folio_mark_uptodate(folio);
	}

	handle->pfn = folio_file_pfn(folio, index);
	handle->max_order = 0;

	handle->folio = folio;
	return 0;
}

static int kvm_gmem_resolve_pfn(struct file *file, struct kvm_memory_slot *slot,
		pgoff_t index, struct guest_memfd_handle *handle)
{
	struct file *slot_file = READ_ONCE(slot->gmem.file);
	struct gmem_inode *gi = GMEM_I(file_inode(file));
	struct gmem_file *f = file->private_data;

	if (file != slot_file) {
		WARN_ON_ONCE(slot_file);
		return -EFAULT;
	}

	if (xa_load(&f->bindings, index) != slot) {
		WARN_ON_ONCE(xa_load(&f->bindings, index));
		return -EIO;
	}

	return gmem_provider_get_pfn(gi, index, handle);
}

int kvm_gmem_get_pfn(struct kvm *kvm, struct kvm_memory_slot *slot,
		     gfn_t gfn, kvm_pfn_t *pfn, int *max_order)
{
	pgoff_t index = kvm_gmem_get_index(slot, gfn);
	struct guest_memfd_handle handle;
	struct inode *inode;
	int ret;

	CLASS(gmem_get_file, file)(slot);
	if (!file)
		return -EFAULT;

	inode = file_inode(file);
	filemap_invalidate_lock_shared(inode->i_mapping);

	ret = kvm_gmem_resolve_pfn(file, slot, index, &handle);
	if (ret)
		goto out;

	/*
	 * MMIO PFNs are not RAM: their RMP entries are managed by the
	 * architecture's secure MMIO flow (e.g. SEV-TIO MMIO_VALIDATE), do not
	 * turn them into private RAM pages here.
	 */
	if (!(handle.pfn_attrs & GUEST_MEMFD_PFN_MMIO) &&
	    kvm_gmem_is_private_mem(inode, index) && kvm_arch_has_gmem_convert())
		ret = kvm_arch_gmem_make_private(kvm, gfn, handle.pfn,
						 (kvm_pfn_t)1 << handle.max_order);

	*pfn = handle.pfn;
	if (max_order)
		*max_order = handle.max_order;
	gmem_unlock_handle(&handle);
	gmem_put_handle(&handle);
out:
	filemap_invalidate_unlock_shared(inode->i_mapping);
	return ret;
}
EXPORT_SYMBOL_FOR_KVM_INTERNAL(kvm_gmem_get_pfn);

/**
 * kvm_gmem_get_mmio_pfn - Look up the PFN of a guest_memfd MMIO page
 * @slot: memslot bound to a guest_memfd with device memory
 * @gfn: guest frame to look up
 * @pfn: Receives the MMIO PFN
 *
 * Unlike kvm_gmem_get_pfn() this does not convert the page to private, it is
 * meant for architecture code which sets up secure MMIO (RMP entries) itself.
 *
 * Return: The pinned file with the invalidate lock held for read, or ERR_PTR.
 * Call kvm_gmem_put_mmio_pfn() after updating the RMP so that a concurrent
 * revoke cannot reclaim the page between PFN lookup and RMPUPDATE.
 */
struct file *kvm_gmem_get_mmio_pfn(struct kvm_memory_slot *slot, gfn_t gfn,
				    kvm_pfn_t *pfn)
{
	pgoff_t index = kvm_gmem_get_index(slot, gfn);
	struct guest_memfd_handle handle;
	struct file *file = kvm_gmem_get_file(slot);
	int ret;

	if (!file)
		return ERR_PTR(-ENODEV);

	filemap_invalidate_lock_shared(file->f_mapping);
	ret = kvm_gmem_resolve_pfn(file, slot, index, &handle);
	if (ret)
		goto out;

	if (handle.pfn_attrs & GUEST_MEMFD_PFN_MMIO)
		*pfn = handle.pfn;
	else
		ret = -ENODEV;

	gmem_unlock_handle(&handle);
	gmem_put_handle(&handle);
out:
	if (ret) {
		kvm_gmem_put_mmio_pfn(file);
		return ERR_PTR(ret);
	}
	return file;
}
EXPORT_SYMBOL_FOR_KVM_INTERNAL(kvm_gmem_get_mmio_pfn);

void kvm_gmem_put_mmio_pfn(struct file *file)
{
	filemap_invalidate_unlock_shared(file->f_mapping);
	fput(file);
}
EXPORT_SYMBOL_FOR_KVM_INTERNAL(kvm_gmem_put_mmio_pfn);

#ifdef CONFIG_HAVE_KVM_ARCH_GMEM_POPULATE

static long __kvm_gmem_populate(struct kvm *kvm, struct kvm_memory_slot *slot,
				struct file *file, gfn_t gfn, struct page *src_page,
				kvm_gmem_populate_cb post_populate, void *opaque)
{
	pgoff_t index = kvm_gmem_get_index(slot, gfn);
	struct guest_memfd_handle handle;
	int ret;

	filemap_invalidate_lock(file->f_mapping);
	ret = kvm_gmem_resolve_pfn(file, slot, index, &handle);
	if (ret)
		goto out_unlock;

	gmem_unlock_handle(&handle);
	if (!kvm_is_private_gfn(kvm, gfn)) {
		ret = -EINVAL;
		goto out_put;
	}

	ret = post_populate(kvm, gfn, handle.pfn, src_page, opaque);
out_put:
	gmem_put_handle(&handle);
out_unlock:
	filemap_invalidate_unlock(file->f_mapping);
	return ret;
}

long kvm_gmem_populate(struct kvm *kvm, gfn_t start_gfn, void __user *src,
		       long npages, bool may_writeback_src,
		       kvm_gmem_populate_cb post_populate, void *opaque)
{
	struct kvm_memory_slot *slot;
	int ret = 0;
	long i;

	lockdep_assert_held(&kvm->slots_lock);

	if (WARN_ON_ONCE(npages <= 0))
		return -EINVAL;

	if (WARN_ON_ONCE(!PAGE_ALIGNED(src)))
		return -EINVAL;

	slot = gfn_to_memslot(kvm, start_gfn);
	if (!kvm_slot_has_gmem(slot))
		return -EINVAL;

	CLASS(gmem_get_file, file)(slot);
	if (!file)
		return -EFAULT;

	npages = min_t(ulong, slot->npages - (start_gfn - slot->base_gfn), npages);
	for (i = 0; i < npages; i++) {
		struct page *src_page = NULL;

		if (signal_pending(current)) {
			ret = -EINTR;
			break;
		}

		if (src) {
			unsigned long uaddr = (unsigned long)src + i * PAGE_SIZE;
			unsigned int flags = may_writeback_src ? FOLL_WRITE : 0;

			ret = get_user_pages_fast(uaddr, 1, flags, &src_page);
			if (ret < 0)
				break;
			if (ret != 1) {
				ret = -ENOMEM;
				break;
			}
		}

		ret = __kvm_gmem_populate(kvm, slot, file, start_gfn + i, src_page,
					  post_populate, opaque);

		if (src_page)
			put_page(src_page);

		if (ret)
			break;
	}

	return ret && !i ? ret : i;
}
EXPORT_SYMBOL_FOR_KVM_INTERNAL(kvm_gmem_populate);
#endif

static struct kmem_cache *kvm_gmem_inode_cachep;

static void kvm_gmem_init_inode_once(void *__gi)
{
	struct gmem_inode *gi = __gi;

	/*
	 * Note!  Don't initialize the inode with anything specific to the
	 * guest_memfd instance, or that might be specific to how the inode is
	 * used (from the VFS-layer's perspective).  This hook is called only
	 * during the initial slab allocation, i.e. only fields/state that are
	 * idempotent across _all_ use of the inode _object_ can be initialized
	 * at this time!
	 */
	inode_init_once(&gi->vfs_inode);
}

static struct inode *kvm_gmem_alloc_inode(struct super_block *sb)
{
	struct gmem_inode *gi;

	gi = alloc_inode_sb(sb, kvm_gmem_inode_cachep, GFP_KERNEL);
	if (!gi)
		return NULL;

	mpol_shared_policy_init(&gi->policy, NULL);

	/*
	 * Memory attributes are protected by the filemap invalidation lock, but
	 * the lock structure isn't available at this time.  Immediately mark
	 * maple tree as using external locking so that accessing the tree
	 * before it's fully initialized results in NULL pointer dereferences
	 * and not more subtle bugs.
	 */
	mt_init_flags(&gi->attributes, MT_FLAGS_LOCK_EXTERN | MT_FLAGS_USE_RCU);

	gi->flags = 0;
	gi->provider = NULL;
	gi->provider_ops = NULL;
	memset(&gi->device, 0, sizeof(gi->device));
	INIT_LIST_HEAD(&gi->gmem_file_list);
	return &gi->vfs_inode;
}

static void kvm_gmem_destroy_inode(struct inode *inode)
{
	struct gmem_inode *gi = GMEM_I(inode);

	/* Provider setup may have failed before this inode was published. */
	if (gi->provider_ops) {
		pgoff_t nr_pages = i_size_read(inode) >> PAGE_SHIFT;
		int ret = 0;

		filemap_invalidate_lock(inode->i_mapping);
		gmem_provider_lock_updates(gi);
		if (nr_pages)
			ret = gi->provider_ops->release_range(inode, gi->provider, 0,
							       nr_pages, NULL, 0, true);
		gmem_provider_unlock_updates(gi);
		filemap_invalidate_unlock(inode->i_mapping);
		if (ret && gmem_provider_is_device(gi))
			pr_err("KVM: guest_memfd final MMIO reclaim failed: %d\n", ret);
	}

	gmem_provider_release(gi);

	mpol_free_shared_policy(&gi->policy);

	/*
	 * Note!  Checking for an empty tree is functionally necessary
	 * to avoid explosions if the tree hasn't been fully
	 * initialized, i.e. if the inode is being destroyed before
	 * guest_memfd can set the external lock, lockdep would find
	 * that the tree's internal ma_lock was not held.
	 */
	if (!mtree_empty(&gi->attributes)) {
		/*
		 * Acquire the invalidation lock purely to make lockdep happy,
		 * the inode is unreachable at this point.
		 */
		filemap_invalidate_lock(inode->i_mapping);
		__mt_destroy(&gi->attributes);
		filemap_invalidate_unlock(inode->i_mapping);
	}
}

static void kvm_gmem_free_inode(struct inode *inode)
{
	kmem_cache_free(kvm_gmem_inode_cachep, GMEM_I(inode));
}

static const struct super_operations kvm_gmem_super_operations = {
	.statfs		= simple_statfs,
	.alloc_inode	= kvm_gmem_alloc_inode,
	.destroy_inode	= kvm_gmem_destroy_inode,
	.free_inode	= kvm_gmem_free_inode,
};

static int kvm_gmem_init_fs_context(struct fs_context *fc)
{
	struct pseudo_fs_context *ctx;

	if (!init_pseudo(fc, GUEST_MEMFD_MAGIC))
		return -ENOMEM;

	ctx = fc->fs_private;
	ctx->ops = &kvm_gmem_super_operations;

	return 0;
}

static struct file_system_type kvm_gmem_fs = {
	.name		 = "guest_memfd",
	.init_fs_context = kvm_gmem_init_fs_context,
	.kill_sb	 = kill_anon_super,
};

static int kvm_gmem_init_mount(void)
{
	kvm_gmem_mnt = kern_mount(&kvm_gmem_fs);

	if (IS_ERR(kvm_gmem_mnt))
		return PTR_ERR(kvm_gmem_mnt);

	kvm_gmem_mnt->mnt_flags |= MNT_NOEXEC;
	return 0;
}

int kvm_gmem_init(struct module *module)
{
	struct kmem_cache_args args = {
		.align = 0,
		.ctor = kvm_gmem_init_inode_once,
	};
	int ret;

	kvm_gmem_fops.owner = module;
	kvm_gmem_inode_cachep = kmem_cache_create("kvm_gmem_inode_cache",
						  sizeof(struct gmem_inode),
						  &args, SLAB_ACCOUNT);
	if (!kvm_gmem_inode_cachep)
		return -ENOMEM;

	ret = kvm_gmem_init_mount();
	if (ret) {
		kmem_cache_destroy(kvm_gmem_inode_cachep);
		return ret;
	}
	return 0;
}

void kvm_gmem_exit(void)
{
	kern_unmount(kvm_gmem_mnt);
	kvm_gmem_mnt = NULL;
	rcu_barrier();
	kmem_cache_destroy(kvm_gmem_inode_cachep);
}

bool kvm_is_gmemfd(struct file *file)
{
	if (!file)
		return false;

	if (file->f_op != &kvm_gmem_fops)
		return false;

	return true;
}
EXPORT_SYMBOL_FOR_MODULES(kvm_is_gmemfd, "iommufd");

bool kvm_gmemfd_is_device(struct file *file)
{
	return kvm_is_gmemfd(file) && gmem_provider_is_device(GMEM_I(file_inode(file)));
}
EXPORT_SYMBOL_FOR_MODULES(kvm_gmemfd_is_device, "iommufd");

/*
 * Resolve one contiguous BAR interval and register its revocation before
 * dropping invalidate_lock. Holding a file reference from the IOAS would
 * create a cycle through VFIO's reference to the IOMMUFD context.
 *
 * The caller must be ready for revoke(data) as soon as the lock is dropped.
 * kvm_gmemfd_unmap_mmio() waits for an in-flight callback before returning.
 */
struct kvm_gmem_dma *kvm_gmemfd_map_mmio(struct file *file, struct iommufd_ctx *ictx,
					unsigned long start, size_t length, struct phys_vec *phys,
					void (*revoke)(void *), void *data)
{
	struct gmem_file *f = file->private_data;
	pgoff_t index = start >> PAGE_SHIFT;
	struct kvm_gmem_dma *dma;
	struct gmem_inode *gi;
	size_t nr_pages;
	kvm_pfn_t pfn;
	u64 attrs;
	int ret;

	if (!kvm_gmemfd_is_device(file))
		return ERR_PTR(-EOPNOTSUPP);
	gi = GMEM_I(file_inode(file));
	if (!gi->device.dma_owner || gi->device.dma_owner != ictx)
		return ERR_PTR(-EACCES);
	if (!length || !PAGE_ALIGNED(start | length) ||
	    start >= gi->device.size || length > gi->device.size - start)
		return ERR_PTR(-EINVAL);

	filemap_invalidate_lock_shared(file->f_mapping);
	ret = gmem_provider_lookup_pfn_range(gi, index, &pfn, &nr_pages, &attrs);
	if (ret)
		goto out;
	if (attrs != GUEST_MEMFD_PFN_MMIO || (length >> PAGE_SHIFT) > nr_pages) {
		ret = -EINVAL;
		goto out;
	}

	dma = kzalloc_obj(*dma, GFP_KERNEL_ACCOUNT);
	if (!dma) {
		ret = -ENOMEM;
		goto out;
	}
	phys->paddr = PFN_PHYS(pfn);
	phys->len = length;
	dma->start = index;
	dma->end = index + (length >> PAGE_SHIFT);
	dma->revoke = revoke;
	dma->data = data;
	dma->f = f;
	refcount_inc(&f->refs);
	scoped_guard(mutex, &f->dma_lock)
		list_add(&dma->entry, &f->dma_mappings);
out:
	filemap_invalidate_unlock_shared(file->f_mapping);
	return ret ? ERR_PTR(ret) : dma;
}
EXPORT_SYMBOL_FOR_MODULES(kvm_gmemfd_map_mmio, "iommufd");

void kvm_gmemfd_unmap_mmio(struct kvm_gmem_dma *dma)
{
	struct gmem_file *f = dma->f;

	scoped_guard(mutex, &f->dma_lock)
		list_del(&dma->entry);
	gmem_file_put(f);
	kfree(dma);
}
EXPORT_SYMBOL_FOR_MODULES(kvm_gmemfd_unmap_mmio, "iommufd");

struct folio *kvm_gmemfd_get_pfn(struct file *file, unsigned long index,
				 unsigned long *pfn, int *max_order)
{
	struct inode *inode = file_inode(file);
	struct folio *folio;

	if (!inode || !kvm_is_gmemfd(file))
		return ERR_PTR(-EINVAL);

	/*
	 * An error pointer, not NULL: a provider without folios (such as VFIO MMIO) fails
	 * with -EOPNOTSUPP and the caller must not touch that.
	 */
	folio = kvm_gmem_get_folio(inode, index);
	if (IS_ERR(folio))
		return folio;

	*pfn = folio_pfn(folio) + (index & (folio_nr_pages(folio) - 1));
	*max_order = folio_order(folio);

	folio_unlock(folio);
	folio_put(folio);

	return folio;
}
EXPORT_SYMBOL_FOR_MODULES(kvm_gmemfd_get_pfn, "iommufd");
