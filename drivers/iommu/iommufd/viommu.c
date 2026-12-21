// SPDX-License-Identifier: GPL-2.0-only
/* Copyright (c) 2024, NVIDIA CORPORATION & AFFILIATES
 */
#include <linux/bits.h>
#include <linux/file.h>
#include <linux/guest_memfd.h>
#include <linux/cleanup.h>
#include <linux/string.h>
#include <linux/tsm.h>
#include <linux/uaccess.h>

#include "iommufd_private.h"

void iommufd_viommu_destroy(struct iommufd_object *obj)
{
	struct iommufd_viommu *viommu =
		container_of(obj, struct iommufd_viommu, obj);

	if (viommu->ops && viommu->ops->destroy)
		viommu->ops->destroy(viommu);

	if (viommu->backing == IOMMUFD_VIOMMU_BACKING_TSM)
		tsm_put_device(viommu->tsm_dev);

	if (viommu->hwpt)
		refcount_dec(&viommu->hwpt->common.obj.users);

	if (viommu->kvm_file)
		fput(viommu->kvm_file);
	xa_destroy(&viommu->vdevs);
}

int iommufd_viommu_alloc_ioctl(struct iommufd_ucmd *ucmd)
{
	struct iommu_viommu_alloc *cmd = ucmd->cmd;
	const struct iommu_user_data user_data = {
		.type = cmd->type,
		.uptr = u64_to_user_ptr(cmd->data_uptr),
		.len = cmd->data_len,
	};
	struct iommufd_hwpt_paging *hwpt_paging = NULL;
	struct iommu_domain *parent_domain = NULL;
	struct iommufd_viommu *viommu;
	struct iommufd_device *idev;
	struct iommu_device *iommu_dev = NULL;
	const struct iommufd_viommu_ops *ops;
	size_t viommu_size;
	int rc;

	if (cmd->flags || cmd->type == IOMMU_VIOMMU_TYPE_DEFAULT)
		return -EOPNOTSUPP;

	idev = iommufd_get_device(ucmd, cmd->dev_id);
	if (IS_ERR(idev))
		return PTR_ERR(idev);

	struct tsm_dev *tsm_dev __free(tsm_put_device) = tsm_get_device(idev->dev);
	if (IS_ERR(tsm_dev)) {
		rc = PTR_ERR(tsm_dev);
		goto out_put_idev;
	}

	if (tsm_dev)
		ops = tsm_viommu_get_ops(tsm_dev, idev->dev, cmd->type);
	else
		ops = NULL;

	if (IS_ERR(ops)) {
		rc = PTR_ERR(ops);
		goto out_put_idev;
	}

	if (!ops) {
		tsm_put_device(no_free_ptr(tsm_dev));

		iommu_dev = iommufd_device_get_iommu_dev(idev);
		if (!iommu_dev || !iommu_dev->ops->get_viommu_ops) {
			rc = -EOPNOTSUPP;
			goto out_put_idev;
		}

		ops = iommu_dev->ops->get_viommu_ops(idev->dev, cmd->type);
		if (!ops) {
			rc = -EOPNOTSUPP;
			goto out_put_idev;
		}
	} else {
		iommu_dev = iommufd_device_get_iommu_dev(idev);
		if (!iommu_dev) {
			rc = -EOPNOTSUPP;
			goto out_put_idev;
		}
	}

	/*
	 * It is a driver bug to omit the required operations or provide a size
	 * smaller than the core vIOMMU structure.
	 */
	if (WARN_ON_ONCE(!ops->get_viommu_size || !ops->viommu_init)) {
		rc = -EOPNOTSUPP;
		goto out_put_idev;
	}

	viommu_size = ops->get_viommu_size(idev->dev, cmd->type);
	if (!viommu_size || WARN_ON_ONCE(viommu_size < sizeof(*viommu))) {
		rc = -EOPNOTSUPP;
		goto out_put_idev;
	}

	if (ops->flags & IOMMUFD_VIOMMU_NO_HWPT) {
		if (cmd->hwpt_id) {
			rc = -EINVAL;
			goto out_put_idev;
		}
	} else {
		hwpt_paging = iommufd_get_hwpt_paging(ucmd, cmd->hwpt_id);
		if (IS_ERR(hwpt_paging)) {
			rc = PTR_ERR(hwpt_paging);
			goto out_put_idev;
		}

		/*
		 * A parent HWPT requires physical IOMMU backing. The parent must
		 * support nesting and belong to that IOMMU's driver.
		 */
		if (!hwpt_paging->nest_parent || !iommu_dev ||
		    hwpt_paging->common.domain->owner != iommu_dev->ops) {
			rc = -EINVAL;
			goto out_put_hwpt;
		}
	}

	viommu = (struct iommufd_viommu *)_iommufd_object_alloc_ucmd(
		ucmd, viommu_size, IOMMUFD_OBJ_VIOMMU);
	if (IS_ERR(viommu)) {
		rc = PTR_ERR(viommu);
		goto out_put_hwpt;
	}

	xa_init(&viommu->vdevs);
	if (idev->kvm_file)
		viommu->kvm_file = get_file(idev->kvm_file);
	viommu->type = cmd->type;
	viommu->ictx = ucmd->ictx;
	viommu->hwpt = hwpt_paging;
	if (viommu->hwpt)
		refcount_inc(&viommu->hwpt->common.obj.users);

	INIT_LIST_HEAD(&viommu->veventqs);
	init_rwsem(&viommu->veventqs_rwsem);

	if (tsm_dev) {
		viommu->backing = IOMMUFD_VIOMMU_BACKING_TSM;
		viommu->tsm_dev = no_free_ptr(tsm_dev);
	} else {
		/*
		 * It is the most likely case that a physical IOMMU is unpluggable.
		 * A pluggable IOMMU instance (if exists) is responsible for
		 * refcounting on its own.
		 */
		viommu->backing = IOMMUFD_VIOMMU_BACKING_IOMMU;
		viommu->iommu_dev = iommu_dev;
	}

	if (hwpt_paging)
		parent_domain = hwpt_paging->common.domain;

	rc = ops->viommu_init(viommu, idev->dev, parent_domain,
			      user_data.len ? &user_data : NULL);
	if (rc)
		goto out_put_hwpt;

	viommu->ops = ops;

	cmd->out_viommu_id = viommu->obj.id;
	rc = iommufd_ucmd_respond(ucmd, sizeof(*cmd));

out_put_hwpt:
	if (hwpt_paging)
		iommufd_put_object(ucmd->ictx, &hwpt_paging->common.obj);
out_put_idev:
	iommufd_put_object(ucmd->ictx, &idev->obj);
	return rc;
}

static int iommufd_vdevice_set_tdisp_state(struct iommufd_vdevice *vdev,
					   struct iommufd_ucmd *ucmd)
{
	struct iommu_vdevice_op *cmd = ucmd->cmd;
	struct iommu_vdevice_op_set_tdisp_state_resp resp = {};
	struct iommu_vdevice_op_set_tdisp_state state;
	int ret;

	if (!vdev->ops || !vdev->ops->set_tdisp_state)
		return -EOPNOTSUPP;

	/* The response is optional but must be complete if requested */
	if (!cmd->resp_len != !cmd->resp_uptr ||
	    (cmd->resp_len && cmd->resp_len < sizeof(resp)))
		return -EINVAL;

	if (cmd->req_len < sizeof(state))
		return -EINVAL;

	ret = copy_struct_from_user(&state, sizeof(state),
				    u64_to_user_ptr(cmd->req_uptr), cmd->req_len);
	if (ret)
		return ret;

	if (state.reserved)
		return -EINVAL;

	switch (state.target_state) {
	case IOMMU_VDEVICE_TDISP_STATE_UNLOCKED:
	case IOMMU_VDEVICE_TDISP_STATE_LOCKED:
	case IOMMU_VDEVICE_TDISP_STATE_RUN:
		break;
	default:
		return -EOPNOTSUPP;
	}

	ret = vdev->ops->set_tdisp_state(vdev, state.target_state, &resp.tdi_id);
	if (ret || !cmd->resp_len)
		return ret;

	if (copy_to_user(u64_to_user_ptr(cmd->resp_uptr), &resp, sizeof(resp)))
		return -EFAULT;

	cmd->resp_len = sizeof(resp);
	return iommufd_ucmd_respond(ucmd, sizeof(*cmd));
}

static int iommufd_vdevice_attestation_fd(struct iommufd_vdevice *vdev,
					  struct iommufd_ucmd *ucmd)
{
	struct iommu_vdevice_op *cmd = ucmd->cmd;
	struct iommu_vdevice_attestation_fd response = {};
	struct file *file;
	int fd, ret;

	if (!vdev->ops || !vdev->ops->attestation_file)
		return -EOPNOTSUPP;

	if (cmd->req_len || cmd->req_uptr || cmd->resp_len < sizeof(response))
		return -EINVAL;

	fd = get_unused_fd_flags(O_CLOEXEC);
	if (fd < 0)
		return fd;

	file = vdev->ops->attestation_file(vdev);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto out_fd;
	}

	response.fd = fd;
	if (copy_to_user(u64_to_user_ptr(cmd->resp_uptr), &response, sizeof(response))) {
		ret = -EFAULT;
		goto out_file;
	}

	cmd->resp_len = sizeof(response);
	ret = iommufd_ucmd_respond(ucmd, sizeof(*cmd));
	if (ret)
		goto out_file;

	fd_install(fd, file);
	return 0;
out_file:
	fput(file);
out_fd:
	put_unused_fd(fd);
	return ret;
}

static int iommufd_vdevice_guest_request(struct iommufd_vdevice *vdev,
					 struct iommufd_ucmd *ucmd)
{
	struct iommu_vdevice_op *cmd = ucmd->cmd;
	struct iommu_vdevice_guest_response hdr = {};
	void __user *resp = u64_to_user_ptr(cmd->resp_uptr);
	size_t rsp_cap, rsp_len = 0;
	void *req, *rsp = NULL;
	int ret;

	if (!vdev->ops || !vdev->ops->guest_request)
		return -EOPNOTSUPP;

	if (!cmd->req_len || cmd->req_len > IOMMU_VDEVICE_GUEST_REQUEST_MAX_LEN ||
	    cmd->resp_len < sizeof(hdr))
		return -EINVAL;

	rsp_cap = min_t(size_t, cmd->resp_len - sizeof(hdr),
			IOMMU_VDEVICE_GUEST_REQUEST_MAX_LEN);

	req = memdup_user(u64_to_user_ptr(cmd->req_uptr), cmd->req_len);
	if (IS_ERR(req))
		return PTR_ERR(req);

	if (rsp_cap) {
		rsp = kzalloc(rsp_cap, GFP_KERNEL);
		if (!rsp) {
			ret = -ENOMEM;
			goto out_free_req;
		}
	}

	ret = vdev->ops->guest_request(vdev, req, cmd->req_len, rsp, rsp_cap, &rsp_len,
				       &hdr.fw_err);
	if (ret)
		rsp_len = 0;
	if (WARN_ON_ONCE(rsp_len > rsp_cap))
		rsp_len = 0;

	/* The header tells the firmware error even if the request failed */
	hdr.rsp_len = rsp_len;
	if (copy_to_user(resp, &hdr, sizeof(hdr)) ||
	    (rsp_len && copy_to_user(resp + sizeof(hdr), rsp, rsp_len))) {
		ret = ret ?: -EFAULT;
		goto out_free;
	}

	if (ret)
		goto out_free;

	cmd->resp_len = sizeof(hdr) + rsp_len;
	ret = iommufd_ucmd_respond(ucmd, sizeof(*cmd));
out_free:
	kfree_sensitive(rsp);
out_free_req:
	kfree_sensitive(req);
	return ret;
}

int iommufd_vdevice_op_ioctl(struct iommufd_ucmd *ucmd)
{
	struct iommu_vdevice_op *cmd = ucmd->cmd;
	struct iommufd_object *obj;
	struct iommufd_vdevice *vdev;
	int ret;

	if (cmd->__reserved)
		return -EOPNOTSUPP;

	obj = iommufd_get_object(ucmd->ictx, cmd->vdevice_id,
				 IOMMUFD_OBJ_VDEVICE);
	if (IS_ERR(obj))
		return PTR_ERR(obj);

	vdev = container_of(obj, struct iommufd_vdevice, obj);

	if (cmd->op >= BITS_PER_TYPE(vdev->supported_ops) ||
	    !(vdev->supported_ops & BIT_ULL(cmd->op))) {
		ret = -EOPNOTSUPP;
		goto out_put_object;
	}

	switch (cmd->op) {
	case IOMMU_VDEVICE_OP_GET_ATTESTATION_FD:
		ret = iommufd_vdevice_attestation_fd(vdev, ucmd);
		break;
	case IOMMU_VDEVICE_OP_SET_TDISP_STATE:
		ret = iommufd_vdevice_set_tdisp_state(vdev, ucmd);
		break;
	case IOMMU_VDEVICE_OP_GUEST_REQUEST:
		ret = iommufd_vdevice_guest_request(vdev, ucmd);
		break;
	default:
		ret = -EOPNOTSUPP;
	}

out_put_object:
	iommufd_put_object(ucmd->ictx, obj);
	return ret;
}

void iommufd_vdevice_abort(struct iommufd_object *obj)
{
	struct iommufd_vdevice *vdev =
		container_of(obj, struct iommufd_vdevice, obj);
	struct iommufd_viommu *viommu = vdev->viommu;
	struct iommufd_device *idev = vdev->idev;

	lockdep_assert_held(&idev->igroup->lock);

	if (vdev->destroy)
		vdev->destroy(vdev);
	/* xa_cmpxchg is okay to fail if alloc failed xa_cmpxchg previously */
	xa_cmpxchg(&viommu->vdevs, vdev->virt_id, vdev, NULL, GFP_KERNEL);
	refcount_dec(&viommu->obj.users);
	idev->vdev = NULL;
}

void iommufd_vdevice_destroy(struct iommufd_object *obj)
{
	struct iommufd_vdevice *vdev =
		container_of(obj, struct iommufd_vdevice, obj);
	struct iommufd_device *idev = vdev->idev;
	struct iommufd_ctx *ictx = idev->ictx;

	mutex_lock(&idev->igroup->lock);
	iommufd_vdevice_abort(obj);
	mutex_unlock(&idev->igroup->lock);
	iommufd_put_object(ictx, &idev->obj);
}

int iommufd_vdevice_alloc_ioctl(struct iommufd_ucmd *ucmd)
{
	struct iommu_vdevice_alloc *cmd = ucmd->cmd;
	struct iommufd_vdevice *vdev;
	size_t vdev_size = sizeof(*vdev);
	struct iommufd_viommu *viommu;
	struct iommu_device *iommu_dev;
	struct iommufd_device *idev;
	u64 virt_id = cmd->virt_id;
	int rc = 0;

	/* virt_id indexes an xarray */
	if (virt_id > ULONG_MAX)
		return -EINVAL;

	viommu = iommufd_get_viommu(ucmd, cmd->viommu_id);
	if (IS_ERR(viommu))
		return PTR_ERR(viommu);

	idev = iommufd_get_device(ucmd, cmd->dev_id);
	if (IS_ERR(idev)) {
		rc = PTR_ERR(idev);
		goto out_put_viommu;
	}

	if (idev->kvm_file != viommu->kvm_file) {
		rc = -EINVAL;
		goto out_put_idev;
	}

	if (viommu->backing == IOMMUFD_VIOMMU_BACKING_IOMMU) {
		iommu_dev = iommufd_device_get_iommu_dev(idev);
		if (!iommu_dev || viommu->iommu_dev != iommu_dev) {
			rc = -EINVAL;
			goto out_put_idev;
		}
	}

	mutex_lock(&idev->igroup->lock);
	if (idev->destroying) {
		rc = -ENOENT;
		goto out_unlock_igroup;
	}

	if (idev->vdev) {
		rc = -EEXIST;
		goto out_unlock_igroup;
	}

	if (viommu->ops && viommu->ops->vdevice_size) {
		/*
		 * It is a driver bug for:
		 * - ops->vdevice_size smaller than the core structure size
		 * - not implementing a pairing ops->vdevice_init op
		 */
		if (WARN_ON_ONCE(viommu->ops->vdevice_size < vdev_size ||
				 !viommu->ops->vdevice_init)) {
			rc = -EOPNOTSUPP;
			goto out_unlock_igroup;
		}
		vdev_size = viommu->ops->vdevice_size;
	}

	vdev = (struct iommufd_vdevice *)_iommufd_object_alloc(
		ucmd->ictx, vdev_size, IOMMUFD_OBJ_VDEVICE);
	if (IS_ERR(vdev)) {
		rc = PTR_ERR(vdev);
		goto out_unlock_igroup;
	}

	mutex_init(&vdev->mmio_lock);
	vdev->virt_id = virt_id;
	vdev->viommu = viommu;
	refcount_inc(&viommu->obj.users);
	/*
	 * A wait_cnt reference is held on the idev so long as we have the
	 * pointer. iommufd_device_pre_destroy() will revoke it before the
	 * idev real destruction.
	 */
	vdev->idev = idev;

	/*
	 * iommufd_device_destroy() delays until idev->vdev is NULL before
	 * freeing the idev, which only happens once the vdev is finished
	 * destruction.
	 */
	idev->vdev = vdev;

	/*
	 * Reserve the slot with a zero entry (reads back as NULL) until the
	 * vdevice_init() op accepts the vDEVICE. Only the xa_* helpers hide a
	 * reserved entry, so never use a raw xas_* iterator on this xarray.
	 */
	rc = xa_insert(&viommu->vdevs, virt_id, NULL, GFP_KERNEL);
	if (rc) {
		if (rc == -EBUSY)
			rc = -EEXIST;
		goto out_abort;
	}

	if (viommu->ops && viommu->ops->vdevice_init) {
		rc = viommu->ops->vdevice_init(vdev);
		if (rc) {
			xa_release(&viommu->vdevs, virt_id);
			goto out_abort;
		}
	}

	xa_store(&viommu->vdevs, virt_id, vdev, GFP_KERNEL);

	cmd->out_vdevice_id = vdev->obj.id;
	rc = iommufd_ucmd_respond(ucmd, sizeof(*cmd));
	if (rc)
		goto out_abort;
	iommufd_object_finalize(ucmd->ictx, &vdev->obj);
	goto out_unlock_igroup;

out_abort:
	iommufd_object_abort_and_destroy(ucmd->ictx, &vdev->obj);
out_unlock_igroup:
	mutex_unlock(&idev->igroup->lock);
out_put_idev:
	if (rc)
		iommufd_put_object(ucmd->ictx, &idev->obj);
out_put_viommu:
	iommufd_put_object(ucmd->ictx, &viommu->obj);
	return rc;
}

static void iommufd_hw_queue_destroy_access(struct iommufd_ctx *ictx,
					    struct iommufd_access *access,
					    u64 base_iova, size_t length)
{
	u64 aligned_iova = PAGE_ALIGN_DOWN(base_iova);
	u64 offset = base_iova - aligned_iova;

	iommufd_access_unpin_pages(access, aligned_iova,
				   PAGE_ALIGN(length + offset));
	iommufd_access_detach_internal(access);
	iommufd_access_destroy_internal(ictx, access);
}

void iommufd_hw_queue_destroy(struct iommufd_object *obj)
{
	struct iommufd_hw_queue *hw_queue =
		container_of(obj, struct iommufd_hw_queue, obj);

	if (hw_queue->destroy)
		hw_queue->destroy(hw_queue);
	if (hw_queue->access)
		iommufd_hw_queue_destroy_access(hw_queue->viommu->ictx,
						hw_queue->access,
						hw_queue->base_addr,
						hw_queue->length);
	if (hw_queue->viommu)
		refcount_dec(&hw_queue->viommu->obj.users);
}

/*
 * When the HW accesses the guest queue via physical addresses, the underlying
 * physical pages of the guest queue must be contiguous. Also, for the security
 * concern that IOMMUFD_CMD_IOAS_UNMAP could potentially remove the mappings of
 * the guest queue from the nesting parent iopt while the HW is still accessing
 * the guest queue memory physically, such a HW queue must require an access to
 * pin the underlying pages and prevent that from happening.
 */
static struct iommufd_access *
iommufd_hw_queue_alloc_phys(struct iommu_hw_queue_alloc *cmd,
			    struct iommufd_viommu *viommu, phys_addr_t *base_pa)
{
	u64 aligned_iova = PAGE_ALIGN_DOWN(cmd->nesting_parent_iova);
	u64 offset = cmd->nesting_parent_iova - aligned_iova;
	struct iommufd_access *access;
	struct page **pages;
	size_t max_npages;
	size_t length;
	size_t i;
	int rc;

	/* max_npages = DIV_ROUND_UP(offset + cmd->length, PAGE_SIZE) */
	if (check_add_overflow(offset, cmd->length, &length))
		return ERR_PTR(-ERANGE);
	if (check_add_overflow(length, PAGE_SIZE - 1, &length))
		return ERR_PTR(-ERANGE);
	max_npages = length / PAGE_SIZE;
	/* length needs to be page aligned too */
	length = max_npages * PAGE_SIZE;

	/*
	 * Use kvcalloc() to avoid memory fragmentation for a large page array.
	 * Set __GFP_NOWARN to avoid syzkaller blowups
	 */
	pages = kvzalloc_objs(*pages, max_npages, GFP_KERNEL | __GFP_NOWARN);
	if (!pages)
		return ERR_PTR(-ENOMEM);

	access = iommufd_access_create_internal(viommu->ictx);
	if (IS_ERR(access)) {
		rc = PTR_ERR(access);
		goto out_free;
	}

	rc = iommufd_access_attach_internal(access, viommu->hwpt->ioas);
	if (rc)
		goto out_destroy;

	rc = iommufd_access_pin_pages(access, aligned_iova, length, pages, 0);
	if (rc)
		goto out_detach;

	/* Validate if the underlying physical pages are contiguous */
	for (i = 1; i < max_npages; i++) {
		if (page_to_pfn(pages[i]) == page_to_pfn(pages[i - 1]) + 1)
			continue;
		rc = -EFAULT;
		goto out_unpin;
	}

	*base_pa = (page_to_pfn(pages[0]) << PAGE_SHIFT) + offset;
	kvfree(pages);
	return access;

out_unpin:
	iommufd_access_unpin_pages(access, aligned_iova, length);
out_detach:
	iommufd_access_detach_internal(access);
out_destroy:
	iommufd_access_destroy_internal(viommu->ictx, access);
out_free:
	kvfree(pages);
	return ERR_PTR(rc);
}

int iommufd_hw_queue_alloc_ioctl(struct iommufd_ucmd *ucmd)
{
	struct iommu_hw_queue_alloc *cmd = ucmd->cmd;
	struct iommufd_hw_queue *hw_queue;
	struct iommufd_viommu *viommu;
	struct iommufd_access *access;
	size_t hw_queue_size;
	phys_addr_t base_pa;
	u64 last;
	int rc;

	if (cmd->flags || cmd->type == IOMMU_HW_QUEUE_TYPE_DEFAULT)
		return -EOPNOTSUPP;
	if (!cmd->length)
		return -EINVAL;
	if (check_add_overflow(cmd->nesting_parent_iova, cmd->length - 1,
			       &last))
		return -EOVERFLOW;

	viommu = iommufd_get_viommu(ucmd, cmd->viommu_id);
	if (IS_ERR(viommu))
		return PTR_ERR(viommu);

	if (!viommu->hwpt || !viommu->ops || !viommu->ops->get_hw_queue_size ||
	    !viommu->ops->hw_queue_init_phys) {
		rc = -EOPNOTSUPP;
		goto out_put_viommu;
	}

	hw_queue_size = viommu->ops->get_hw_queue_size(viommu, cmd->type);
	if (!hw_queue_size) {
		rc = -EOPNOTSUPP;
		goto out_put_viommu;
	}

	/*
	 * It is a driver bug for providing a hw_queue_size smaller than the
	 * core HW queue structure size
	 */
	if (WARN_ON_ONCE(hw_queue_size < sizeof(*hw_queue))) {
		rc = -EOPNOTSUPP;
		goto out_put_viommu;
	}

	hw_queue = (struct iommufd_hw_queue *)_iommufd_object_alloc_ucmd(
		ucmd, hw_queue_size, IOMMUFD_OBJ_HW_QUEUE);
	if (IS_ERR(hw_queue)) {
		rc = PTR_ERR(hw_queue);
		goto out_put_viommu;
	}

	access = iommufd_hw_queue_alloc_phys(cmd, viommu, &base_pa);
	if (IS_ERR(access)) {
		rc = PTR_ERR(access);
		goto out_put_viommu;
	}

	hw_queue->viommu = viommu;
	refcount_inc(&viommu->obj.users);
	hw_queue->access = access;
	hw_queue->type = cmd->type;
	hw_queue->length = cmd->length;
	hw_queue->base_addr = cmd->nesting_parent_iova;

	rc = viommu->ops->hw_queue_init_phys(hw_queue, cmd->index, base_pa);
	if (rc)
		goto out_put_viommu;

	cmd->out_hw_queue_id = hw_queue->obj.id;
	rc = iommufd_ucmd_respond(ucmd, sizeof(*cmd));

out_put_viommu:
	iommufd_put_object(ucmd->ictx, &viommu->obj);
	return rc;
}

struct iommufd_vdevice *
iommufd_device_attach_mmio_provider(struct iommufd_device *idev,
		struct kvm *kvm, void *data,
		bool (*has_private_mmio)(void *),
		struct guest_memfd_device *gmem)
{
	struct iommufd_vdevice *vdev;
	int ret;

	if (!idev)
		return ERR_PTR(-ENODEV);

	guard(mutex)(&idev->igroup->lock);
	if (idev->destroying)
		return ERR_PTR(-EOPNOTSUPP);

	vdev = idev->vdev;
	if (!vdev)
		return ERR_PTR(-EOPNOTSUPP);

	if (!vdev->viommu->ops ||
	    !vdev->viommu->ops->vdevice_get_mmio_owner)
		return ERR_PTR(-EOPNOTSUPP);

	guard(mutex)(&vdev->mmio_lock);
	if (vdev->mmio_provider_data)
		return ERR_PTR(-EBUSY);

	ret = vdev->viommu->ops->vdevice_get_mmio_owner(vdev, kvm, &gmem->binding.owner);
	if (ret)
		return ERR_PTR(ret);

	/* IOMMU_DESTROY must wait for the attached gmem provider to detach. */
	ret = iommufd_try_inc_users(idev->ictx, &vdev->obj);
	if (ret)
		return ERR_PTR(ret);

	iommufd_ctx_get(idev->ictx);
	vdev->mmio_provider_data = data;
	vdev->mmio_gmem = gmem;
	vdev->has_private_mmio = has_private_mmio;
	return vdev;
}
EXPORT_SYMBOL_NS_GPL(iommufd_device_attach_mmio_provider, "IOMMUFD");

void iommufd_vdevice_detach_mmio_provider(struct iommufd_vdevice *vdev)
{
	struct iommufd_ctx *ictx = vdev->viommu->ictx;

	scoped_guard(mutex, &vdev->mmio_lock) {
		WARN_ON(iommufd_vdevice_has_private_mmio(vdev));
		vdev->mmio_provider_data = NULL;
		vdev->mmio_gmem = NULL;
		vdev->has_private_mmio = NULL;
	}
	refcount_dec(&vdev->obj.users);
	iommufd_ctx_put(ictx);
}
EXPORT_SYMBOL_NS_GPL(iommufd_vdevice_detach_mmio_provider, "IOMMUFD");

void iommufd_vdevice_reclaim_mmio_end(struct iommufd_vdevice *vdev, struct file *file)
{
	mutex_unlock(&vdev->mmio_lock);
	if (file) {
		filemap_invalidate_unlock(file->f_mapping);
		fput(file);
	}
}
EXPORT_SYMBOL_NS_GPL(iommufd_vdevice_reclaim_mmio_end, "IOMMUFD");

/**
 * iommufd_vdevice_reclaim_mmio_begin() - revoke MMIO before a TDI transition
 * @vdev: vDEVICE owning the MMIO
 *
 * Return: A pinned guest_memfd, NULL if no provider is attached, or ERR_PTR.
 * On success, including NULL, pair with iommufd_vdevice_reclaim_mmio_end()
 * after the transition to allow new mappings and provider attachments.
 */
struct file *iommufd_vdevice_reclaim_mmio_begin(struct iommufd_vdevice *vdev)
{
	struct guest_memfd_device *gmem;
	struct file *file;
	int ret;

	mutex_lock(&vdev->mmio_lock);
	gmem = vdev->mmio_gmem;
	if (!gmem)
		return NULL;

	/* Pin the provider before dropping mmio_lock to take the locks in order. */
	file = get_file_active(&gmem->file);
	mutex_unlock(&vdev->mmio_lock);
	if (!file)
		return ERR_PTR(-EAGAIN);

	filemap_invalidate_lock(file->f_mapping);
	mutex_lock(&vdev->mmio_lock);
	ret = gmem->revoke_locked(file);
	if (ret) {
		iommufd_vdevice_reclaim_mmio_end(vdev, file);
		return ERR_PTR(ret);
	}
	return file;
}
EXPORT_SYMBOL_NS_GPL(iommufd_vdevice_reclaim_mmio_begin, "IOMMUFD");

void iommufd_vdevice_mmio_lock(struct iommufd_vdevice *vdev)
{
	mutex_lock(&vdev->mmio_lock);
}
EXPORT_SYMBOL_NS_GPL(iommufd_vdevice_mmio_lock, "IOMMUFD");

void iommufd_vdevice_mmio_unlock(struct iommufd_vdevice *vdev)
{
	mutex_unlock(&vdev->mmio_lock);
}
EXPORT_SYMBOL_NS_GPL(iommufd_vdevice_mmio_unlock, "IOMMUFD");

/**
 * iommufd_vdevice_has_private_mmio() - check for private MMIO ranges
 * @vdev: vDEVICE whose private MMIO state is being checked
 *
 * Return: true if the attached provider has committed private ranges.
 */
bool iommufd_vdevice_has_private_mmio(struct iommufd_vdevice *vdev)
{
	lockdep_assert_held(&vdev->mmio_lock);
	if (!vdev->has_private_mmio)
		return false;
	return vdev->has_private_mmio(vdev->mmio_provider_data);
}
EXPORT_SYMBOL_NS_GPL(iommufd_vdevice_has_private_mmio, "IOMMUFD");
