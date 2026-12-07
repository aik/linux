// SPDX-License-Identifier: GPL-2.0-only

#include <linux/bitops.h>
#include <linux/dma-mapping.h>
#include <linux/minmax.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/psp-sev.h>
#include <linux/sev-tio-evidence.h>
#include <linux/sev-tio-guest.h>
#include <linux/slab.h>
#include <linux/tsm.h>
#include <linux/pci-tsm.h>
#include <crypto/gcm.h>
#include <uapi/linux/sev-guest.h>

#include <asm/svm.h>
#include <asm/sev.h>

#include "sev-guest.h"

static ulong tsm_vtom = (2ULL << 40);
module_param(tsm_vtom, ulong, 0644);
MODULE_PARM_DESC(tsm_vtom, "SEV TIO vTOM value");

/*
 * Per sev-guest device context. @ops is passed to tsm_register() so the
 * context can be found from a struct tsm_dev.
 */
struct sev_tio_guest {
	struct pci_tsm_ops ops;
	struct device *dev;
	struct snp_msg_desc *mdesc;
};

#define tsm_dev_to_tio(t)	container_of((t)->pci_ops, struct sev_tio_guest, ops)
#define pdev_to_tdi(p)		container_of((p)->tsm, struct tio_guest_tdi, ds.base_tsm)

#define TIO_DATA_PAGES	(SZ_32K >> PAGE_SHIFT)

static void sev_free_shared_pages(struct device *dev, void *buf,
				  unsigned long npages, dma_addr_t dma_handle)
{
	dma_free_coherent(dev, npages << PAGE_SHIFT, buf, dma_handle);
}

static void *sev_alloc_shared_pages(struct device *dev, unsigned long npages,
				    dma_addr_t *dma_handle)
{
	return dma_alloc_coherent(dev, npages << PAGE_SHIFT, dma_handle, GFP_KERNEL);
}

static int tio_blob_assign(struct tio_blob *obj, const void *src, size_t len)
{
	void *copy;

	tio_blob_clear(obj);
	if (!len || !src)
		return 0;

	copy = kmemdup(src, len, GFP_KERNEL);
	if (!copy)
		return -ENOMEM;

	obj->data = copy;
	obj->len = len;
	return 0;
}

struct tio_msg_tdi_info_req {
	u64 tdi_id;
	u8 reserved[8];
} __packed;

static int handle_tio_guest_request(struct sev_tio_guest *tio, u8 type,
				    void *req_buf, size_t req_sz, void *resp_buf, u32 resp_sz,
				    void *pt, u64 *npages, u64 *bdfn, u64 *param, u64 *fw_err)
{
	struct snp_msg_desc *mdesc = tio->mdesc;
	struct snp_guest_req req = {
		.msg_version = 2,
		.msg_type = type,
		.vmpck_id = mdesc->vmpck_id,
		.req_buf = kmemdup(req_buf, req_sz, GFP_KERNEL),
		.req_sz = req_sz,
		.resp_buf = kmalloc(resp_sz, GFP_KERNEL),
		.resp_sz = resp_sz,
		.exit_code = SVM_VMGEXIT_SEV_TIO_GR,
		.input.guest_rid = 0,
		.input.param = 0,
	};
	int ret;

	if (!req.req_buf || !req.resp_buf) {
		ret = -ENOMEM;
		goto error_exit;
	}

	if (pt && npages) {
		req.certs_data = pt;
		req.input.data_npages = *npages;
	}
	if (bdfn) {
		req.input.guest_rid = *bdfn & 0xFFFFFFFF;
		req.input.npages = *bdfn >> 32;
	}
	req.input.param = *param;

	ret = snp_send_guest_request(mdesc, &req);

	memcpy(resp_buf, req.resp_buf, resp_sz);
	*param = req.input.param;
	*fw_err = req.exitinfo2;

error_exit:
	kfree(req.resp_buf);
	kfree(req.req_buf);

	return ret;
}

/*
 * Sends TIO_MSG_TDI_INFO_REQ asking for the blobs in @flags
 * (SVM_VMGEXIT_SEV_TIO_GR_INFO_xxx). @nonce is the SPDM measurements nonce, it
 * is passed to the host in the first bytes of the data buffer.
 */
static int guest_request_tio_data(struct sev_tio_guest *tio, u64 tdi_id, u64 bdfn, u64 flags,
				  const u8 *nonce, struct tio_info *info, u64 *fw_err)
{
	size_t resp_len = sizeof(struct tio_msg_tdi_info_rsp) + AUTHTAG_LEN;
	struct tio_msg_tdi_info_rsp *rsp __free(kfree_sensitive) = kzalloc(resp_len, GFP_KERNEL);
	struct tio_msg_tdi_info_req req = {
		.tdi_id = tdi_id,
	};
	u64 npages = TIO_DATA_PAGES, param = flags;
	struct tio_blob_table_entry *pt;
	dma_addr_t dh = 0;
	int rc;

	if (!rsp)
		return -ENOMEM;

	pt = sev_alloc_shared_pages(tio->dev, npages, &dh);
	if (!pt)
		return -ENOMEM;

	if (nonce && (flags & SVM_VMGEXIT_SEV_TIO_GR_INFO_MEAS))
		memcpy(pt, nonce, SPDM_MEASUREMENTS_NONCE_LEN);

	rc = handle_tio_guest_request(tio, TIO_MSG_TDI_INFO_REQ, &req, sizeof(req), rsp, resp_len,
				      pt, &npages, &bdfn, &param, fw_err);
	if (npages > TIO_DATA_PAGES) {
		sev_free_shared_pages(tio->dev, pt, TIO_DATA_PAGES, dh);
		pt = sev_alloc_shared_pages(tio->dev, npages, &dh);
		if (!pt)
			return -ENOMEM;

		if (nonce && (flags & SVM_VMGEXIT_SEV_TIO_GR_INFO_MEAS))
			memcpy(pt, nonce, SPDM_MEASUREMENTS_NONCE_LEN);

		rc = handle_tio_guest_request(tio, TIO_MSG_TDI_INFO_REQ, &req, sizeof(req),
					      rsp, resp_len, pt, &npages, &bdfn, &param,
					      fw_err);
	}
	if (rc)
		goto out_free_pt;

	tio_info_clear(info);
	info->rsp = *rsp;

	for (unsigned int i = 0; i < 3; ++i) {
		size_t len = pt[i].length;
		struct tio_blob *blob = NULL;

		if (guid_is_null(&pt[i].guid))
			break;

		if (!len)
			continue;

		/* The table is written by the host, do not trust it */
		if (pt[i].offset > (npages << PAGE_SHIFT) ||
		    len > (npages << PAGE_SHIFT) - pt[i].offset) {
			rc = -EPROTO;
			goto out_clear_blobs;
		}

		if (guid_equal(&pt[i].guid, &TIO_GUID_REPORT) &&
		    (flags & SVM_VMGEXIT_SEV_TIO_GR_INFO_REPORT))
			blob = &info->report;
		else if (guid_equal(&pt[i].guid, &TIO_GUID_MEASUREMENTS) &&
			 (flags & SVM_VMGEXIT_SEV_TIO_GR_INFO_MEAS))
			blob = &info->meas;
		else if (guid_equal(&pt[i].guid, &TIO_GUID_CERTIFICATES) &&
			 (flags & SVM_VMGEXIT_SEV_TIO_GR_INFO_CERTS))
			blob = &info->certs;
		else
			continue;

		rc = tio_blob_assign(blob, (u8 *)pt + pt[i].offset, len);
		if (rc)
			goto out_clear_blobs;
	}
	sev_free_shared_pages(tio->dev, pt, npages, dh);

	return 0;

out_clear_blobs:
	tio_info_clear(info);
out_free_pt:
	sev_free_shared_pages(tio->dev, pt, npages, dh);
	return rc;
}

static int tio_tdi_status(struct pci_dev *pdev, struct sev_tio_guest *tio,
			  uint64_t tdi_id, struct tio_blob *report)
{
	struct tio_info info = {};
	u64 fw_err = 0;
	int rc;

	pci_notice(pdev, "TDI info");
	rc = guest_request_tio_data(tio, tdi_id, ghcb_tio_sbdfn(pdev),
				    SVM_VMGEXIT_SEV_TIO_GR_INFO_REPORT, NULL, &info, &fw_err);
	if (!rc) {
		swap(*report, info.report);
		tio_info_clear(&info);
	}

	return rc;
}

struct tio_msg_mmio_validate_req {
	u64 tdi_id;
	u8 reserved2[8];
	u64 subrange_base;
	u32 subrange_page_count;
	u32 range_offset;

	u16 validated:1; /* Desired value to set RMP.Validated for the range */
	/*
	 * Force validated:
	 * 0: If subrange does not have RMP.Validated set uniformly, fail.
	 * 1: If subrange does not have RMP.Validated set uniformly, force
	 *    to requested value
	 */
	u16 force_validated:1;
	u16 reserved3:14;

	u16 range_id;
	u8 reserved4[12];
} __packed;

/* Status codes from TIO_MSG_MMIO_VALIDATE_REQ */
enum mmio_validate_status {
	MMIO_VALIDATE_SUCCESS = 0,
	MMIO_VALIDATE_INVALID_TDI = 1,
	MMIO_VALIDATE_TDI_UNBOUND = 2,
	MMIO_VALIDATE_NOT_ASSIGNED = 3, /* At least one page is not assigned to the guest */
	MMIO_VALIDATE_NOT_IO = 4,	/* At least one page is not an I/O page */
	MMIO_VALIDATE_NOT_UNIFORM = 5,  /* Validated bit is not uniformly set for range */
	MMIO_VALIDATE_NOT_IMMUTABLE = 6,/* >=1 page does not have immutable bit set */
	MMIO_VALIDATE_NOT_MAPPED = 7,   /* At least one page is not mapped to the expected GPA */
	MMIO_VALIDATE_NOT_REPORTED = 8, /* Range ID is not reported in TDI report */
	MMIO_VALIDATE_OUT_OF_RANGE = 9, /* Subrange is out the MMIO range in TDI report */
	MMIO_VALIDATE_NOT_4K = 10,	/* >=1 page is not 4K page size */
};

struct tio_msg_mmio_validate_rsp {
	u64 tdi_id;
	u16 status; /* MMIO_VALIDATE_xxx */
	u8 reserved1[6];
	u64 subrange_base;
	u32 subrange_page_count;
	u32 range_offset;

	u16 changed:1; /* Validated bit has changed due to this operation */
	u16 reserved2:15;

	u16 range_id;
	u8 reserved3[12];
} __packed;

static int mmio_validate_range(struct sev_tio_guest *tio, struct pci_dev *pdev,
			       uint64_t tdi_id, unsigned int range_id,
			       resource_size_t start, resource_size_t size,
			       bool invalidate, u64 *fw_err, u16 *status)
{
	size_t resp_len = sizeof(struct tio_msg_mmio_validate_rsp) + AUTHTAG_LEN;
	struct tio_msg_mmio_validate_rsp *rsp __free(kfree_sensitive) =
			kzalloc(resp_len, GFP_KERNEL);
	struct tio_msg_mmio_validate_req req = {
		.tdi_id = tdi_id,
		.subrange_base = start,
		.subrange_page_count = size >> 12,
		.range_offset = 0,
		.validated = !invalidate, /* Desired value to set RMP.Validated for the range */
		.force_validated = 0,
		.range_id = range_id,
	};
	u64 num_bdfn = SVM_VMGEXIT_SEV_TIO_GR_MMIO_MK_NUM_BDFN(size >> 12, ghcb_tio_sbdfn(pdev));
	u64 mmio_val = SVM_VMGEXIT_SEV_TIO_GR_MMIO_MK_VALIDATE(start, !invalidate);
	int rc;

	if (!rsp)
		return -ENOMEM;

	rc = handle_tio_guest_request(tio, TIO_MSG_MMIO_VALIDATE_REQ,
				      &req, sizeof(req), rsp, resp_len,
				      NULL, NULL, &num_bdfn, &mmio_val, fw_err);
	if (rc || *fw_err || rsp->status != MMIO_VALIDATE_SUCCESS) {
		pci_err(pdev, "MMIO validate failed with rc=%d, fwerr=0x%llx, status=%x\n",
			rc, *fw_err, rsp->status);
		if (!rc)
			return -EFAULT;
		return rc;
	}

	*status = rsp->status;

	return 0;
}

/* Makes the PSP drop the validation of the ranges of @mmio */
static void tio_mmio_invalidate_ranges(struct pci_dev *pdev, struct sev_tio_guest *tio,
				       uint64_t tdi_id, struct pci_tsm_mmio *mmio)
{
	u16 mmio_status;
	u64 fw_err = 0;
	int i = 0, rc = 0;

	pci_notice(pdev, "MMIO invalidate");

	for (i = 0; i < mmio->nr; ++i) {
		struct pci_tsm_mmio_entry *entry = pci_tsm_mmio_entry(mmio, i);
		struct resource *res = &entry->res;
		unsigned int range_id = entry->range_id;

		if (range_id >= PCI_NUM_RESOURCES ||
		    !resource_contains(pci_resource_n(pdev, range_id), res)) {
			pci_info(pdev, "Skipping MMIO [%d] %pr: no BAR %u window\n",
				 i, res, range_id);
			continue;
		}

		mmio_status = 0;
		rc = mmio_validate_range(tio, pdev, tdi_id, range_id,
					 res->start, resource_size(res), true, &fw_err,
					 &mmio_status);
		if (rc || fw_err != SEV_RET_SUCCESS || mmio_status != MMIO_VALIDATE_SUCCESS) {
			pci_err(pdev, "MMIO #%d %llx..%llx validation failed 0x%llx %d\n",
				range_id, res->start, res->end, fw_err, mmio_status);
			continue;
		}

		pci_notice(pdev, "MMIO #%d %llx..%llx invalidated\n",
			   range_id, res->start, res->end);
	}
}

static void tio_tdi_mmio_invalidate(struct pci_dev *pdev, struct sev_tio_guest *tio,
				    uint64_t tdi_id)
{
	struct pci_tsm *tsm = pdev->tsm;
	struct pci_tsm_devsec *devsec_tsm = to_pci_tsm_devsec(tsm);
	struct pci_tsm_mmio *mmio = devsec_tsm->mmio;

	if (!mmio)
		return;

	tio_mmio_invalidate_ranges(pdev, tio, tdi_id, mmio);

	pci_tsm_mmio_teardown(devsec_tsm->mmio);
	kfree(devsec_tsm->mmio);
	devsec_tsm->mmio = NULL;
}

static int tio_tdi_mmio_validate(struct pci_dev *pdev, struct sev_tio_guest *tio,
				 uint64_t tdi_id)
{
	struct tio_guest_tdi *gtdi = pdev_to_tdi(pdev);
	struct pci_tsm *tsm = pdev->tsm;
	u16 mmio_status;
	u64 fw_err = 0;
	int i, n = 0, rc = 0;
	struct pci_tsm_mmio *mmio __free(kfree) =
		pci_tsm_mmio_alloc_report(pdev, gtdi->report.data, gtdi->report.len);

	if (!mmio)
		return -ENOMEM;

	pci_notice(pdev, "MMIO validate");

	/*
	 * A range the PSP does not validate stays shared, it is not an error: the host has
	 * no PFNs for MSI-X and the size of it cannot be told for sure (the device interface
	 * report may not flag it), so let the PSP decide. Only the validated ranges stay in
	 * @mmio, compacted at the front.
	 */
	for (i = 0; i < mmio->nr; ++i) {
		struct pci_tsm_mmio_entry *entry = pci_tsm_mmio_entry(mmio, i);
		struct resource *res = &entry->res;
		unsigned int range_id = entry->range_id;

		if (range_id >= PCI_NUM_RESOURCES ||
		    !resource_contains(pci_resource_n(pdev, range_id), res)) {
			pci_info(pdev,
				 "Skipping MMIO [%d] %pr: no BAR %u window\n",
				 i, res, range_id);
			continue;
		}

		mmio_status = 0;
		fw_err = 0;
		rc = mmio_validate_range(tio, pdev, tdi_id, range_id, res->start,
					 resource_size(res), false, &fw_err, &mmio_status);
		if (rc || fw_err != SEV_RET_SUCCESS || mmio_status != MMIO_VALIDATE_SUCCESS) {
			pci_err(pdev, "MMIO #%d %llx..%llx validation failed 0x%llx %d, left shared\n",
				range_id, res->start, res->end, fw_err, mmio_status);
			rc = 0;
			continue;
		}

		pci_notice(pdev, "MMIO #%d %llx..%llx validated\n", range_id, res->start, res->end);
		if (n != i)
			mmio->mmio[n] = mmio->mmio[i];
		++n;
	}
	mmio->nr = n;

	if (!rc && !n) {
		pci_err(pdev, "No MMIO range to validate\n");
		rc = -EBADR;
	}

	if (rc) {
		/* Not set up as encrypted yet, only the PSP side is to be undone */
		tio_mmio_invalidate_ranges(pdev, tio, tdi_id, mmio);
		return rc;
	}

	rc = pci_tsm_mmio_setup(pdev, mmio);
	if (rc) {
		tio_mmio_invalidate_ranges(pdev, tio, tdi_id, mmio);
		return rc;
	}

	struct pci_tsm_devsec *devsec_tsm = to_pci_tsm_devsec(tsm);

	devsec_tsm->mmio = no_free_ptr(mmio);

	return 0;
}

struct sdte {
	u64 v                  : 1;
	u64 reserved           : 3;
	u64 cxlio              : 3;
	u64 reserved1          : 45;
	u64 ppr                : 1;
	u64 reserved2          : 1;
	u64 giov               : 1;
	u64 gv                 : 1;
	u64 glx                : 2;
	u64 gcr3_tbl_rp0       : 3;
	u64 ir                 : 1;
	u64 iw                 : 1;
	u64 reserved3          : 1;
	u16 domain_id;
	u16 gcr3_tbl_rp1;
	u32 interrupt          : 1;
	u32 reserved4          : 5;
	u32 ex                 : 1;
	u32 sd                 : 1;
	u32 reserved5          : 2;
	u32 sats               : 1;
	u32 gcr3_tbl_rp2       : 21;
	u64 giv                : 1;
	u64 gint_tbl_len       : 4;
	u64 reserved6          : 1;
	u64 gint_tbl           : 46;
	u64 reserved7          : 2;
	u64 gpm                : 2;
	u64 reserved8          : 3;
	u64 hpt_mode           : 1;
	u64 reserved9          : 4;
	u32 asid               : 12;
	u32 reserved10         : 3;
	u32 viommu_en          : 1;
	u32 guest_device_id    : 16;
	u32 guest_id           : 15;
	u32 guest_id_mbo       : 1;
	u32 reserved11         : 1;
	u32 vmpl               : 2;
	u32 reserved12         : 3;
	u32 attrv              : 1;
	u32 reserved13         : 1;
	u32 sa                 : 8;
	u8 ide_stream_id[8];
	u32 vtom_en            : 1;
	u32 vtom               : 31;
	u32 rp_id              : 5;
	u32 reserved14         : 27;
	u8  reserved15[0x40-0x30];
} __packed;

struct tio_msg_sdte_write_req {
	u64 tdi_id;
	u8 reserved[8];
	struct sdte sdte;
} __packed;

/*
 * Status codes from TIO_MSG_SDTE_WRITE_REQ
 */
enum sdte_write_status {
	SDTE_WRITE_SUCCESS = 0,
	SDTE_WRITE_INVALID_TDI = 1,
	SDTE_WRITE_TDI_NOT_BOUND = 2,
	SDTE_WRITE_RESERVED = 3,
};

struct tio_msg_sdte_write_rsp {
	u64 tdi_id;
	u16 status; /* SDTE_WRITE_xxx */
	u8 reserved[6];
} __packed;

static int tio_tdi_sdte_write(struct pci_dev *pdev, struct sev_tio_guest *tio,
			      uint64_t tdi_id, u64 vtom, bool invalidate)
{
	size_t resp_len = sizeof(struct tio_msg_sdte_write_rsp) + AUTHTAG_LEN;
	struct tio_msg_sdte_write_rsp *rsp __free(kfree_sensitive) = kzalloc(resp_len, GFP_KERNEL);
	struct tio_msg_sdte_write_req req;
	u64 flags = vtom | (invalidate ? 0 : SVM_VMGEXIT_SEV_TIO_GR_SDTE_VALIDATE);
	u64 bdfn = ghcb_tio_sbdfn(pdev);
	u64 fw_err = 0;
	int rc;

	BUILD_BUG_ON(sizeof(struct sdte) * 8 != 512);

	pci_notice(pdev, "SDTE write vTOM=%llx", flags);

	if (!invalidate)
		req = (struct tio_msg_sdte_write_req) {
			.tdi_id = tdi_id,
			.sdte.vmpl = 0,
			.sdte.vtom = vtom >> 21,
			.sdte.vtom_en = 1,
			.sdte.iw = 1,
			.sdte.ir = 1,
			.sdte.v = 1,
		};
	else
		req = (struct tio_msg_sdte_write_req) {
			.tdi_id = tdi_id,
		};

	if (!rsp)
		return -ENOMEM;

	rc = handle_tio_guest_request(tio, TIO_MSG_SDTE_WRITE_REQ,
				      &req, sizeof(req), rsp, resp_len,
				      NULL, NULL, &bdfn, &flags, &fw_err);
	if (rc || fw_err || rsp->status != SDTE_WRITE_SUCCESS) {
		pci_err(pdev, "SDTE write failed with rc=%d, fwerr=0x%llx, status=%x\n",
			rc, fw_err, rsp->status);
		if (!rc)
			return -EFAULT;
		return rc;
	}

	pdev->dev.archdata.cc_shared_dma_offset = invalidate ? 0 : vtom;

	return 0;
}

static const struct tio_guest_ops tio_guest_ops;

static struct pci_tsm *sev_guest_lock(struct tsm_dev *tsmdev, struct pci_dev *pdev)
{
	struct tio_guest_tdi *gtdi __free(kfree) = kzalloc(sizeof(*gtdi), GFP_KERNEL);
	u64 fw_err = 0, tdi_id = 0;
	int rc;

	if (!gtdi)
		return ERR_PTR(-ENOMEM);

	/* Enabling device tells the HV to register MMIO as memory slots */
	rc = pci_enable_device_mem(pdev);
	if (rc)
		return ERR_PTR(rc);

	rc = pci_tsm_devsec_constructor(pdev, &gtdi->ds, tsmdev);
	if (rc)
		return ERR_PTR(rc);

	gtdi->tio = tsm_dev_to_tio(tsmdev);
	gtdi->ops = &tio_guest_ops;

	rc = sev_tio_op(ghcb_tio_sbdfn(pdev), SVM_VMGEXIT_SEV_TIO_OP_BIND, &fw_err, &tdi_id);
	if (rc) {
		pci_err(pdev, "TDI bind CONFIG_LOCKED failed rc=%d fw=0x%llx\n",
			rc, fw_err);
		return ERR_PTR(rc);
	}
	pci_dbg(pdev, "New TDI ID=%llx\n", tdi_id);

	rc = tio_tdi_status(pdev, gtdi->tio, tdi_id, &gtdi->report);
	if (rc)
		return ERR_PTR(rc);

	if (!gtdi->report.data)
		return ERR_PTR(-ENODEV);

	gtdi->tdi_id = tdi_id;

	/* Evidence is available to the userspace from now on */
	rc = tio_att_register(gtdi);
	if (rc) {
		tio_blob_clear(&gtdi->report);
		sev_tio_op(ghcb_tio_sbdfn(pdev), SVM_VMGEXIT_SEV_TIO_OP_UNBIND, &fw_err, NULL);
		return ERR_PTR(rc);
	}

	return &no_free_ptr(gtdi)->ds.base_tsm;
}

static void sev_guest_unlock(struct pci_tsm *tsm)
{
	struct pci_dev *pdev = tsm->pdev;
	struct tio_guest_tdi *gtdi = pdev_to_tdi(pdev);
	struct sev_tio_guest *tio = gtdi->tio;
	u64 fw_err = 0;

	/* No evidence collection or acceptance past this point */
	tio_att_unregister(gtdi);

	tio_tdi_mmio_invalidate(pdev, tio, gtdi->tdi_id);

	/* Quiesce DMA */
	sev_tio_op(ghcb_tio_sbdfn(pdev), SVM_VMGEXIT_SEV_TIO_OP_STOP, &fw_err, NULL);

	/*
	 * Up until now the VMM has been blocking clearing of BME and the device may
	 * not be able to recover without BME going via 0, do it now.
	 * Note that the device reset is still needed, leave to the userspace to
	 * decide on that.
	 */
	pci_disable_device(pdev);

	sev_tio_op(ghcb_tio_sbdfn(pdev), SVM_VMGEXIT_SEV_TIO_OP_UNBIND, &fw_err, NULL);

	tio_blob_clear(&gtdi->report);
	kvfree(tsm);
}

static int tio_guest_accept(struct pci_dev *pdev)
{
	struct tio_guest_tdi *gtdi = pdev_to_tdi(pdev);
	struct sev_tio_guest *tio = gtdi->tio;
	u64 fw_err = 0;

	if (!gtdi->report.data) {
		pci_warn_once(pdev, "Cannot accept without the report");
		return -ENODEV;
	}

	/*
	 * RUN first: the PSP refuses TDI_BIND (the one moving the TDI to RUN) with
	 * SEV_RET_IN_USE if the SDTE is valid already.
	 */
	int ret = sev_tio_op(ghcb_tio_sbdfn(pdev), SVM_VMGEXIT_SEV_TIO_OP_RUN, &fw_err, NULL);
	if (ret)
		return ret;

	ret = tio_tdi_sdte_write(pdev, tio, gtdi->tdi_id, 0, false); // Mark everything "shared"
	if (ret)
		goto stop_tdi;

	ret = tio_tdi_mmio_validate(pdev, tio, gtdi->tdi_id);
	if (ret)
		goto stop_tdi;

	/*
	 * Accept the device: from now on it can DMA to private memory, pci_tsm_dma_prepare()
	 * checks the flag. It must not change while the device is in use by a driver.
	 */
	device_lock_assert(&pdev->dev);
	if (pdev->dev.driver) {
		tio_tdi_mmio_invalidate(pdev, tio, gtdi->tdi_id);
		ret = -EBUSY;
		goto stop_tdi;
	}

	dma_set_cc_private(&pdev->dev, true);

	return 0;

stop_tdi:
	sev_tio_op(ghcb_tio_sbdfn(pdev), SVM_VMGEXIT_SEV_TIO_OP_STOP, &fw_err, NULL);
	return ret;
}

static const struct tio_guest_ops tio_guest_ops = {
	.tdi_info = guest_request_tio_data,
	.accept = tio_guest_accept,
};

static int sev_guest_enable_dma(struct pci_dev *pdev)
{
	struct tio_guest_tdi *gtdi = pdev_to_tdi(pdev);
	struct sev_tio_guest *tio = gtdi->tio;
	int ret;

	ret = tio_tdi_sdte_write(pdev, tio, gtdi->tdi_id, tsm_vtom, false);

	return ret;
}

static int sev_guest_disable_dma(struct pci_dev *pdev)
{
	struct tio_guest_tdi *gtdi = pdev_to_tdi(pdev);
	struct sev_tio_guest *tio = gtdi->tio;
	int rc;

	rc = tio_tdi_sdte_write(pdev, tio, gtdi->tdi_id, tsm_vtom, true);
	if (rc)
		pr_err("SDTE_WRITE failed, ret=%d\n", rc);

	return rc;
}

struct tsm_dev *sev_tio_guest_register(struct device *dev, struct snp_msg_desc *mdesc)
{
	struct sev_tio_guest *tio = kzalloc(sizeof(*tio), GFP_KERNEL);
	struct tsm_dev *tsmdev;

	if (!tio)
		return ERR_PTR(-ENOMEM);

	tio->dev = dev;
	tio->mdesc = mdesc;
	tio->ops = (struct pci_tsm_ops) {
		.owner = THIS_MODULE,
		.lock = sev_guest_lock,
		.unlock = sev_guest_unlock,
		.dma_enable = sev_guest_enable_dma,
		.dma_disable = sev_guest_disable_dma,
	};

	tsmdev = tsm_register(dev, &tio->ops);
	if (IS_ERR_OR_NULL(tsmdev))
		kfree(tio);

	return tsmdev;
}
EXPORT_SYMBOL_GPL(sev_tio_guest_register);

void sev_tio_guest_unregister(struct tsm_dev *tsmdev)
{
	struct sev_tio_guest *tio = tsm_dev_to_tio(tsmdev);

	tsm_unregister(tsmdev);
	kfree(tio);
}
EXPORT_SYMBOL_GPL(sev_tio_guest_unregister);

MODULE_DESCRIPTION("AMD SEV-TIO guest TSM driver");
MODULE_LICENSE("GPL");
