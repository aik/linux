// SPDX-License-Identifier: GPL-2.0-only

// Interface to CCP/SEV-TIO for generic PCIe TDISP module

#include <linux/attestation-spdm.h>
#include <linux/pci.h>
#include <linux/sev-tio-evidence.h>
#include <linux/device.h>
#include <linux/amd-iommu.h>
#include <linux/iommufd.h>
#include <linux/kvm_host.h>
#include <linux/tsm.h>
#include <linux/pci-doe.h>
#include <linux/bitfield.h>
#include <linux/delay.h>
#include <linux/module.h>

#include <linux/psp.h>
#include <linux/psp-sev.h>
#include <uapi/ctlv/ctlv_attestation_spdm_gen.h>

#include <asm/sev-common.h>
#include <asm/sev.h>
#include <asm/sev-kvm.h>

#include "sev-dev-tio.h"

MODULE_IMPORT_NS("PCI_IDE");
MODULE_IMPORT_NS("ATTESTATION");
MODULE_IMPORT_NS("CTLV");
MODULE_IMPORT_NS("IOMMUFD");

#define pdev_to_tio_dsm(pdev)	(container_of((pdev)->tsm, struct tio_dsm, tsm.base_tsm))

/* The TDISP state of a function: PF0 keeps its own in the DSM, others in their struct tio_vf */
static struct tio_fn *pdev_to_tio_fn(struct pci_dev *pdev)
{
	if (!pdev->tsm)
		return NULL;

	if (is_pci_tsm_pf0(pdev))
		return &pdev_to_tio_dsm(pdev)->fn;

	return &container_of(pdev->tsm, struct tio_vf, tsm)->fn;
}

static int sev_tio_spdm_cmd(struct tio_dsm *dsm, int ret)
{
	struct tsm_dsm_tio *dev_data = &dsm->data;
	struct tsm_spdm *spdm = &dev_data->spdm;

	/* Check the main command handler response before entering the loop */
	if (ret == 0 && dev_data->psp_ret != SEV_RET_SUCCESS)
		return -EINVAL;

	if (ret <= 0)
		return ret;

	/* ret > 0 means "SPDM requested" */
	while (ret == PCI_DOE_FEATURE_CMA || ret == PCI_DOE_FEATURE_SSESSION) {
		ret = pci_tsm_doe_transfer(dsm->tsm.base_tsm.pdev, ret,
					   spdm->req, spdm->req_len,
					   spdm->rsp, spdm->rsp_len);
		if (ret < 0)
			break;

		WARN_ON_ONCE(ret == 0); /* The response should never be empty */
		spdm->rsp_len = ret;
		ret = sev_tio_continue(dev_data);
	}

	return ret;
}

/*
 * 6.1-1.0-PUB — PCI Express® Base Specification Revision 6.1:
 * "It is permitted, but strongly not recommended, to Set the Enable bit in
 * the IDE Extended Capability entry for a Stream prior to the completion
 * of key programming for that Stream".
 */
static bool ide_do_not_recommended(struct pci_dev *pdev)
{
	if (pdev->vendor == 0x10ee && pdev->device == 0x50a4)
		return true;

	return false;
}

static int stream_enable(struct pci_ide *ide)
{
	struct pci_dev *rp = pcie_find_root_port(ide->pdev);
	int ret;

	ret = pci_ide_stream_enable(ide->pdev, ide);
	if (ret && ret != -ENXIO)
		return ret;

	ret = pci_ide_stream_enable(rp, ide);
	if (ret && ret != -ENXIO)
		pci_ide_stream_disable(ide->pdev, ide);

	return ret;
}

static int streams_enable(struct pci_ide **ide)
{
	int ret = 0;

	for (int i = 0; i < TIO_IDE_MAX_TC; ++i) {
		if (ide[i]) {
			ret = stream_enable(ide[i]);
			if (ret)
				break;
		}
	}

	return ret;
}

static void stream_disable(struct pci_ide *ide)
{
	pci_ide_stream_disable(ide->pdev, ide);
	pci_ide_stream_disable(pcie_find_root_port(ide->pdev), ide);
}

static void streams_disable(struct pci_ide **ide)
{
	for (int i = 0; i < TIO_IDE_MAX_TC; ++i)
		if (ide[i])
			stream_disable(ide[i]);
}

static void stream_setup(struct pci_ide *ide)
{
	struct pci_dev *rp = pcie_find_root_port(ide->pdev);

	ide->partner[PCI_IDE_EP].rid_start = pci_dev_id(rp);
	ide->partner[PCI_IDE_EP].rid_end = 0xffff;
	ide->partner[PCI_IDE_RP].rid_start = pci_dev_id(ide->pdev);
	ide->partner[PCI_IDE_RP].rid_end = 0xffff;

	ide->pdev->ide_cfg = 0;
	ide->pdev->ide_tee_limit = 1;
	rp->ide_cfg = 1;
	rp->ide_tee_limit = 0;

	pci_warn(ide->pdev, "Forcing CFG/TEE for %s", pci_name(rp));
	pci_ide_stream_setup(ide->pdev, ide);
	pci_ide_stream_setup(rp, ide);
}

static u8 streams_setup(struct pci_ide **ide, u8 *ids)
{
	bool def = false;
	u8 tc_mask = 0;
	int i;

	for (i = 0; i < TIO_IDE_MAX_TC; ++i) {
		if (!ide[i]) {
			ids[i] = 0xFF;
			continue;
		}

		tc_mask |= BIT(i);
		ids[i] = ide[i]->stream_id;

		if (!def) {
			struct pci_ide_partner *settings;

			settings = pci_ide_to_settings(ide[i]->pdev, ide[i]);
			settings->default_stream = 1;
			def = true;
		}

		stream_setup(ide[i]);
	}

	return tc_mask;
}

/*
 * A registered stream has a name. Both functions can be called any number of times: streams
 * are registered when connecting (or when accepting if that did not happen) and unregistered
 * with whatever teardown path, a stream left registered keeps its Stream ID reserved.
 */
static int streams_register(struct pci_ide **ide)
{
	int ret = 0, i;

	for (i = 0; i < TIO_IDE_MAX_TC; ++i) {
		if (ide[i] && !ide[i]->name) {
			ret = pci_ide_stream_register(ide[i]);
			if (ret)
				break;
		}
	}

	if (ret) {
		/* Unwind what this call has registered */
		while (--i >= 0)
			if (ide[i] && ide[i]->name)
				pci_ide_stream_unregister(ide[i]);
	}

	return ret;
}

static void streams_unregister(struct pci_ide **ide)
{
	for (int i = 0; i < TIO_IDE_MAX_TC; ++i)
		if (ide[i] && ide[i]->name)
			pci_ide_stream_unregister(ide[i]);
}

static void stream_teardown(struct pci_ide *ide)
{
	pci_ide_stream_teardown(ide->pdev, ide);
	pci_ide_stream_teardown(pcie_find_root_port(ide->pdev), ide);
}

static void streams_teardown(struct pci_ide **ide)
{
	for (int i = 0; i < TIO_IDE_MAX_TC; ++i) {
		if (ide[i]) {
			stream_teardown(ide[i]);
			pci_ide_stream_free(ide[i]);
			ide[i] = NULL;
		}
	}
}

static int stream_alloc(struct pci_dev *pdev, struct pci_ide **ide,
			unsigned int tc)
{
	struct pci_ide *ide1;

	if (ide[tc]) {
		pci_err(pdev, "Stream for class=%d already registered", tc);
		return -EBUSY;
	}

	ide1 = pci_ide_stream_alloc(pdev);
	if (!ide1)
		return -EFAULT;

	ide1->stream_id = ide1->host_bridge_stream;

	ide[tc] = ide1;

	return 0;
}

static void tio_dobj_free(struct tio_dobj *obj)
{
	kfree(obj->data);
	obj->data = NULL;
	obj->len = 0;
}

/* Takes the ownership of @data */
static void tio_dobj_replace(struct tio_dobj *obj, void *data, size_t len)
{
	kfree(obj->data);
	obj->data = data;
	obj->len = len;
}

static void dsm_evidence_free(struct tio_dsm *dsm)
{
	tio_dobj_free(&dsm->certs);
	tio_dobj_free(&dsm->meas);
	dsm->meas_log = false;
}

static void dsm_att_unregister(struct tio_dsm *dsm);
static void dsm_fn_destroy(struct pci_dev *pdev, struct tio_fn *fn);

static struct pci_tsm *tio_pf0_probe(struct pci_dev *pdev, struct tsm_dev *tsmdev)
{
	struct tio_dsm *dsm __free(kfree) = kzalloc_obj(*dsm);
	int rc;

	if (!dsm)
		return NULL;

	dsm->tsm.doe_mb = pci_find_doe_mailbox(pdev, PCI_VENDOR_ID_PCI_SIG,
					       PCI_DOE_FEATURE_CMA);
	if (!dsm->tsm.doe_mb) {
		pci_warn(pdev, "TSM init failure, no CMA mailbox\n");
		return NULL;
	}

	rc = pci_tsm_pf0_constructor(pdev, &dsm->tsm, tsmdev);
	if (rc)
		return NULL;

	pci_dbg(pdev, "TSM enabled\n");
	return &no_free_ptr(dsm)->tsm.base_tsm;
}

/*
 * A function (VF/TDI) managed by the DSM of its PF0. It does not own any TIO state, the
 * TDI is created when its vDEVICE asks for it; the context only links the device
 * to its DSM so that the vIOMMU and the vDEVICE can find the TSM and the connection.
 */
static struct pci_tsm *tio_tdi_probe(struct pci_dev *pdev, struct tsm_dev *tsmdev)
{
	struct tio_vf *vf __free(kfree) = kzalloc_obj(*vf);
	int rc;

	if (!vf)
		return NULL;

	rc = pci_tsm_link_constructor(pdev, &vf->tsm, tsmdev);
	if (rc)
		return NULL;

	pci_dbg(pdev, "TSM (sub-function) enabled\n");
	return &no_free_ptr(vf)->tsm;
}

static struct pci_tsm *dsm_probe(struct tsm_dev *tsmdev, struct pci_dev *pdev)
{
	/*
	 * tsm_register() makes the TSM device visible before sev_tio_host_init() can set its
	 * driver data (the TIO status, see tsm_dev_to_tio_host()), so a device connected in this
	 * short window must be refused as the PSP commands need the status.
	 */
	if (!tsm_dev_to_tio_host(tsmdev))
		return NULL;

	if (is_pci_tsm_pf0(pdev))
		return tio_pf0_probe(pdev, tsmdev);
	return tio_tdi_probe(pdev, tsmdev);
}

static void dsm_remove(struct pci_tsm *tsm)
{
	struct pci_dev *pdev = tsm->pdev;

	pci_dbg(pdev, "TSM disabled\n");

	if (is_pci_tsm_pf0(pdev)) {
		struct tio_dsm *dsm = container_of(tsm, struct tio_dsm, tsm.base_tsm);

		dsm_att_unregister(dsm);
		dsm_fn_destroy(pdev, &dsm->fn);
		dsm_evidence_free(dsm);
		pci_tsm_pf0_destructor(&dsm->tsm);
		kfree(dsm);
	} else {
		struct tio_vf *vf = container_of(tsm, struct tio_vf, tsm);

		/*
		 * The core removes the functions before it disconnects the DSM, under the
		 * same locks as the disconnect: a TDI which outlived its vDEVICE (forced
		 * removal) goes now, while the PSP still has the device.
		 */
		dsm_fn_destroy(pdev, &vf->fn);
		kfree(vf);
	}
}

/* The pages of the guest requests (see tio_vdevice_guest_request()), live as long as the DEV */
static void dsm_guest_bufs_free(struct tsm_dsm_tio *dev_data)
{
	if (dev_data->guest_resp_buf)
		snp_free_firmware_page(dev_data->guest_resp_buf);

	if (dev_data->guest_req_buf)
		free_page((unsigned long)dev_data->guest_req_buf);

	dev_data->guest_req_buf = NULL;
	dev_data->guest_resp_buf = NULL;
}

static int dsm_create(struct tio_dsm *dsm)
{
	struct pci_dev *pdev = dsm->tsm.base_tsm.pdev;
	struct pci_dev *rootport;
	u8 segment_id;
	u16 device_id;
	u16 root_port_id;
	u32 lnkcap = 0;
	void *req_pg, *resp_pg;
	int ret;

	if (!pdev->bus)
		return -ENODEV;

	segment_id = pci_domain_nr(pdev->bus);
	rootport = pcie_find_root_port(pdev);
	device_id = pci_dev_id(pdev);

	if (pci_read_config_dword(rootport, pci_pcie_cap(rootport) + PCI_EXP_LNKCAP,
				  &lnkcap))
		return -ENODEV;

	root_port_id = FIELD_GET(PCI_EXP_LNKCAP_PN, lnkcap);

	req_pg = (void *)get_zeroed_page(GFP_KERNEL_ACCOUNT);
	if (!req_pg)
		return -ENOMEM;

	/* The PSP writes the response, so its page must be in the firmware state */
	resp_pg = snp_alloc_firmware_page(GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!resp_pg) {
		free_page((unsigned long)req_pg);
		return -ENOMEM;
	}

	dsm->data.guest_req_buf = req_pg;
	dsm->data.guest_resp_buf = resp_pg;

	ret = sev_tio_dev_create(&dsm->data, device_id, root_port_id, segment_id);
	if (ret)
		dsm_guest_bufs_free(&dsm->data);

	return ret;
}

#define dsm_to_pdev(dsm)	((dsm)->tsm.base_tsm.pdev)

/* DEV_DISCONNECT, forced if the graceful one fails (or at the system shutdown) */
static void dsm_dev_disconnect(struct tio_dsm *dsm)
{
	bool force = SYSTEM_HALT <= system_state && system_state <= SYSTEM_RESTART;
	struct tsm_dsm_tio *dev_data = &dsm->data;
	int ret;

	ret = sev_tio_dev_disconnect(dev_data, force);
	ret = sev_tio_spdm_cmd(dsm, ret);
	if (ret && !force) {
		pci_warn(dsm_to_pdev(dsm), "DEV_DISCONNECT failed (%d, psp %x), forcing\n",
			 ret, dev_data->psp_ret);
		ret = sev_tio_dev_disconnect(dev_data, true);
		ret = sev_tio_spdm_cmd(dsm, ret);
		if (ret)
			pci_warn(dsm_to_pdev(dsm), "Forced DEV_DISCONNECT failed (%d, psp %x)\n",
				 ret, dev_data->psp_ret);
	}
}

static void dsm_conn_down(struct tio_dsm *dsm)
{
	struct tsm_dsm_tio *dev_data = &dsm->data;

	/*
	 * The TDI of PF0 itself, if it was assigned. The TDIs of the other functions are
	 * gone with their contexts, which the core removes before disconnecting.
	 */
	dsm_fn_destroy(dsm_to_pdev(dsm), &dsm->fn);

	dsm_dev_disconnect(dsm);

	sev_tio_dev_reclaim(dev_data);
	dsm_guest_bufs_free(dev_data);

	streams_disable(dev_data->ide);
	streams_unregister(dev_data->ide);
	streams_teardown(dev_data->ide);

	dsm->connected = false;
	dsm->accepted = false;
	dsm_evidence_free(dsm);
}

static int dsm_measure(struct tio_dsm *dsm, const u8 nonce[32])
{
	struct tsm_dsm_tio *dev_data = &dsm->data;
	size_t len;
	void *buf;
	u8 type;
	int ret;

	ret = sev_tio_dev_measurements(dev_data, nonce);
	ret = sev_tio_spdm_cmd(dsm, ret);
	if (ret)
		return ret;

	ret = sev_tio_save_output(dev_data, SPDM_DOBJ_ID_MEASUREMENT, &type, &buf, &len);
	if (ret)
		return ret;

	tio_dobj_replace(&dsm->meas, buf, len);
	dsm->meas_log = type == TIO_SPDM_MEASUREMENTS_LOG;

	return 0;
}

static int dsm_get_certs(struct tio_dsm *dsm)
{
	struct tsm_dsm_tio *dev_data = &dsm->data;
	size_t len;
	void *buf;
	u8 type;
	int ret;

	/* DEV_CONNECT normally returns the certificates, ask for them if it did not */
	ret = sev_tio_save_output(dev_data, SPDM_DOBJ_ID_CERTIFICATE, &type, &buf, &len);
	if (ret == -ENOENT) {
		ret = sev_tio_dev_certificates(dev_data);
		ret = sev_tio_spdm_cmd(dsm, ret);
		if (ret)
			return ret;

		ret = sev_tio_save_output(dev_data, SPDM_DOBJ_ID_CERTIFICATE, &type, &buf, &len);
	}
	if (ret)
		return ret;

	tio_dobj_replace(&dsm->certs, buf, len);

	return 0;
}

/* Establish the SPDM session with the device but do not enable IDE yet */
static int dsm_conn_up(struct tio_dsm *dsm, unsigned int slot)
{
	static const u8 zero_nonce[32] = {};
	struct pci_dev *pdev = dsm_to_pdev(dsm);
	struct tsm_dsm_tio *dev_data = &dsm->data;
	u8 ids[TIO_IDE_MAX_TC];
	u8 tc_mask;
	int ret;

	if (dsm->connected)
		return -EBUSY;

	ret = stream_alloc(pdev, dev_data->ide, 0);
	if (ret)
		return ret;

	ret = dsm_create(dsm);
	if (ret)
		goto ide_free_exit;

	tc_mask = streams_setup(dev_data->ide, ids);

	if (ide_do_not_recommended(pdev))
		streams_enable(dev_data->ide);

	dev_data->cert_slot = slot;
	ret = sev_tio_dev_connect(dev_data, tc_mask, ids, dev_data->cert_slot);
	ret = sev_tio_spdm_cmd(dsm, ret);
	if (ret)
		goto free_exit;

	ret = dsm_get_certs(dsm);
	if (ret)
		goto disconnect_exit;

	/* Measurements without a nonce, to have something to put to the transcript */
	ret = dsm_measure(dsm, zero_nonce);
	if (ret)
		goto disconnect_exit;

	if (!ide_do_not_recommended(pdev))
		streams_enable(dev_data->ide);

	ret = streams_register(dev_data->ide);
	if (ret)
		goto disconnect_exit;

	dsm->connected = true;

	return 0;

disconnect_exit:
	/* The device is connected: the PSP must close the SPDM session before the reclaim */
	dsm_dev_disconnect(dsm);
free_exit:
	sev_tio_dev_reclaim(dev_data);
	dsm_guest_bufs_free(dev_data);

	streams_disable(dev_data->ide);
	streams_unregister(dev_data->ide);
	dsm_evidence_free(dsm);
ide_free_exit:

	streams_teardown(dev_data->ide);

	return ret;
}

/* Let the device use the link: enable IDE and allow the device assignment */
static int dsm_conn_accept(struct tio_dsm *dsm)
{
	struct tsm_dsm_tio *dev_data = &dsm->data;
	int ret;

	if (!dsm->connected)
		return -ENODEV;

	ret = streams_enable(dev_data->ide);
	if (ret)
		goto disable;

	ret = streams_register(dev_data->ide);
	if (ret)
		goto disable;

	dsm->accepted = true;
	pci_tsm_set_ready(&dsm->tsm, true);

	return 0;

disable:
	streams_disable(dev_data->ide);

	return ret;
}

/*
 * Attestation. Two endpoints are registered for the DSM on connect:
 * - the host one authenticates the device (the PSP does DEV_CONNECT) and returns
 *   the evidence of the host's session; accepting it enables IDE and the assignment;
 * - the object service one gives the VMM the device certificates, fresh measurements
 *   and the TDISP interface report of the bound TDI to pass on to the guest.
 */
struct tio_dsm_att {
	struct attestation_spdm spdm; /* First */
	struct tio_dsm *dsm;
	/* The function an object service endpoint serves (its TDI), NULL for the host one */
	struct pci_dev *pdev;
};

#define tio_att_to_dsm(s)	(container_of((s), struct tio_dsm_att, spdm)->dsm)

/* Operations of the endpoints cannot wait for the locks, disconnect waits for them */
static void dsm_att_unlock(struct tio_dsm *dsm)
{
	mutex_unlock(&dsm->tsm.lock);
	pci_tsm_unlock_association(&dsm->tsm.base_tsm);
}

static int dsm_att_lock(struct tio_dsm *dsm)
{
	struct pci_tsm *tsm = pci_tsm_trylock_association(&dsm->tsm.base_tsm);

	if (IS_ERR(tsm))
		return PTR_ERR(tsm);

	if (!mutex_trylock(&dsm->tsm.lock)) {
		pci_tsm_unlock_association(tsm);
		return -EAGAIN;
	}

	if (dsm->tsm.removing) {
		dsm_att_unlock(dsm);
		return -ENODEV;
	}

	return 0;
}

/* Puts the device certificates to the endpoint data */
static int dsm_att_put_certs(struct tio_dsm *dsm, struct attestation_spdm_data *data)
{
	const u8 *der;
	size_t der_len;
	int ret;

	if (!dsm->certs.data)
		return 0;

	ret = sev_tio_certs_to_der(dsm->certs.data, dsm->certs.len, &der, &der_len);
	if (ret)
		return ret;

	return attestation_spdm_object_set(data, dsm->data.cert_slot, der, der_len);
}

/* Puts the device certificates and the measurements to the endpoint data */
static int dsm_att_put_evidence(struct tio_dsm *dsm, struct attestation_spdm_data *data)
{
	int ret;

	ret = dsm_att_put_certs(dsm, data);
	if (ret)
		return ret;

	if (dsm->meas.data) {
		ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_MEASUREMENTS,
						  dsm->meas.data, dsm->meas.len);
		if (ret)
			return ret;
	}

	return 0;
}

static int dsm_att_authenticate(struct attestation_spdm *spdm, unsigned int slot,
				struct attestation_spdm_data *data)
{
	struct tio_dsm *dsm = tio_att_to_dsm(spdm);
	int ret;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	ret = dsm_conn_up(dsm, slot);
	if (ret)
		goto out;

	ret = dsm_att_put_evidence(dsm, data);
	if (ret)
		goto down;

	if (dsm->meas.data) {
		/*
		 * The PSP offers no SPDM message transcript, the measurements are the only
		 * record of the exchange which the PSP did so use it for the transcript too.
		 */
		ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_TRANSCRIPT,
						  dsm->meas.data, dsm->meas.len);
		if (ret)
			goto down;
	}

	data->info.authenticated_slots = BIT(slot);
	data->info.transcript_format = ATTESTATION_SPDM_TRANSCRIPT_MESSAGES;
	data->info.transcript_complete = false;
	goto out;

down:
	dsm_conn_down(dsm);
out:
	dsm_att_unlock(dsm);

	return ret;
}

static int dsm_att_prepare_restart(struct attestation_spdm *spdm, bool acceptance_started)
{
	struct tio_dsm *dsm = tio_att_to_dsm(spdm);
	int ret;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	/* Devices are still using the link, do not pull it from under them */
	if (dsm->tsm.dsm_context_users) {
		ret = -EBUSY;
		goto out;
	}

	if (dsm->connected) {
		pci_tsm_set_ready(&dsm->tsm, false);
		dsm_conn_down(dsm);
	}
out:
	dsm_att_unlock(dsm);

	return ret;
}

static int dsm_att_accept(struct attestation_spdm *spdm)
{
	struct tio_dsm *dsm = tio_att_to_dsm(spdm);
	int ret;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	ret = dsm_conn_accept(dsm);

	dsm_att_unlock(dsm);

	return ret;
}

#define DSM_ATT_SLOTS		0xff
#define DSM_ATT_HOST_OBJECTS	(DSM_ATT_SLOTS | BIT(ATTESTATION_SPDM_TRANSCRIPT) | \
				 BIT(ATTESTATION_SPDM_MEASUREMENTS))

static const struct attestation_spdm_ops dsm_att_host_ops = {
	.role = ATTESTATION_SPDM_ROLE_HOST,
	.supported_objects = DSM_ATT_HOST_OBJECTS,
	.supported_slots = DSM_ATT_SLOTS,
	.prepare_restart = dsm_att_prepare_restart,
	.authenticate = dsm_att_authenticate,
	.accept = dsm_att_accept,
};

/*
 * The VMM object service of a vDEVICE: refreshes the measurements for the nonce of the
 * guest and the TDISP interface report of the bound TDI, as asked by the VMM.
 */
static int dsm_att_collect_objects(struct attestation_spdm *spdm,
				   const struct attestation_spdm_collection *request,
				   struct attestation_spdm_data *data)
{
	struct tio_dsm *dsm = tio_att_to_dsm(spdm);
	struct pci_dev *pdev = container_of(spdm, struct tio_dsm_att, spdm)->pdev;
	struct tsm_dsm_tio *dev_data = &dsm->data;
	struct tio_fn *fn;
	size_t len;
	void *buf;
	u8 type;
	int ret;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	fn = pdev ? pdev_to_tio_fn(pdev) : NULL;
	if (!dsm->connected || !fn) {
		ret = -ENODEV;
		goto out;
	}

	/* The PSP uses the slot the session was set up with */
	if (request->slot != dev_data->cert_slot) {
		ret = -EINVAL;
		goto out;
	}

	if (request->objects & BIT(ATTESTATION_SPDM_MEASUREMENTS)) {
		ret = dsm_measure(dsm, request->nonce);
		if (ret)
			goto out;
	}

	if (request->objects & BIT(ATTESTATION_SPDM_REPORT)) {
		if (!fn->tdi) {
			ret = -ENODEV;
			goto out;
		}

		ret = sev_tio_tdi_report(dev_data, fn->tdi);
		ret = sev_tio_spdm_cmd(dsm, ret);
		if (ret)
			goto out;

		ret = sev_tio_save_output(dev_data, SPDM_DOBJ_ID_REPORT, &type, &buf, &len);
		if (ret)
			goto out;

		tio_dobj_replace(&fn->report, buf, len);
	}

	/* The result replaces what was published, so always give all that is known */
	ret = dsm_att_put_evidence(dsm, data);
	if (ret)
		goto out;

	if (fn->report.data)
		ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_REPORT, fn->report.data,
						  fn->report.len);
out:
	dsm_att_unlock(dsm);

	return ret;
}

/*
 * The nonce of a measurements refresh is published with the result (spdm_collect()), so it
 * is one of the objects of the endpoint, otherwise spdm_info_get() refuses the state (-EPROTO).
 */
#define DSM_ATT_OBJSVC_OBJECTS	(DSM_ATT_SLOTS | BIT(ATTESTATION_SPDM_MEASUREMENTS) | \
				 BIT(ATTESTATION_SPDM_REPORT) | BIT(ATTESTATION_SPDM_NONCE))

static const struct attestation_spdm_ops dsm_att_objsvc_ops = {
	.role = ATTESTATION_SPDM_ROLE_OBJECT_SERVICE,
	.supported_objects = DSM_ATT_OBJSVC_OBJECTS,
	.supported_slots = DSM_ATT_SLOTS,
	.collect_objects = dsm_att_collect_objects,
};

static struct tio_dsm_att *dsm_att_create(struct tio_dsm *dsm, struct pci_dev *pdev,
					  const struct attestation_spdm_ops *ops,
					  bool anonymous)
{
	struct tio_dsm_att *att;
	int ret;

	att = attestation_spdm_alloc(&dsm_to_pdev(dsm)->dev, ops, struct tio_dsm_att, spdm);
	if (IS_ERR(att))
		return att;

	att->dsm = dsm;
	att->pdev = pdev;
	if (anonymous)
		ret = attestation_register_anonymous(&att->spdm.att);
	else
		ret = attestation_register(&att->spdm.att);
	if (ret) {
		attestation_put(&att->spdm.att);
		return ERR_PTR(ret);
	}

	return att;
}

static void dsm_att_destroy(struct tio_dsm_att **attp)
{
	struct tio_dsm_att *att = *attp;

	if (!att)
		return;

	/* Waits for running operations, none runs afterwards */
	attestation_spdm_unregister(&att->spdm);
	attestation_put(&att->spdm.att);
	*attp = NULL;
}

static int dsm_att_register(struct tio_dsm *dsm)
{
	struct tio_dsm_att *att;

	att = dsm_att_create(dsm, NULL, &dsm_att_host_ops, false);
	if (IS_ERR(att))
		return PTR_ERR(att);

	dsm->host_att = att;

	return 0;
}

static void dsm_att_unregister(struct tio_dsm *dsm)
{
	dsm_att_destroy(&dsm->host_att);
}
/*
 * TDI: there is one per vDEVICE, in the state of the function of the vDEVICE (struct tio_fn
 * reached via pci_dev->tsm), and many of them share a DSM. The vDEVICE requests the TDISP
 * state changes. The TDI (and the report) is gone with the vDEVICE or with the context of the
 * function, whichever comes first. All these run with dsm_att_lock() taken.
 */
static int dsm_tdi_status(struct tio_dsm *dsm, struct tsm_tdi_tio *tdi_data,
			  enum sev_tio_tdisp_state *state)
{
	struct tsm_dsm_tio *dev_data = &dsm->data;
	int ret;

	ret = sev_tio_tdi_status(dev_data, tdi_data);
	ret = sev_tio_spdm_cmd(dsm, ret);
	if (ret)
		return ret;

	return sev_tio_tdi_status_fin(dev_data, state);
}

static int dsm_tdi_save_report(struct tio_dsm *dsm, struct tio_fn *fn)
{
	struct tsm_dsm_tio *dev_data = &dsm->data;
	size_t len;
	void *buf;
	u8 type;
	int ret;

	ret = sev_tio_save_output(dev_data, SPDM_DOBJ_ID_REPORT, &type, &buf, &len);
	if (ret)
		return ret;

	tio_dobj_replace(&fn->report, buf, len);

	return 0;
}

/*
 * Releases the TDI of the function @fn of @pdev, if any. The PSP part runs only while the DSM
 * is connected, with the DSM lock taken (by the caller, or by the disconnect).
 */
static void dsm_fn_destroy(struct pci_dev *pdev, struct tio_fn *fn)
{
	struct tio_dsm *dsm = pdev_to_tio_dsm(pdev->tsm->dsm_dev);
	struct tsm_dsm_tio *dev_data = &dsm->data;
	struct tsm_tdi_tio *tdi_data = fn->tdi;
	enum sev_tio_tdisp_state state;
	bool fenced = false;
	int ret;

	tio_dobj_free(&fn->report);

	if (!tdi_data)
		return;

	if (!dsm->connected) {
		/* The PSP has dropped the device with the connection */
		fn->tdi = NULL;
		fn->tdi_owner = NULL;
		kfree(tdi_data);
		return;
	}

	/* TDI_UNBIND is only for TDIs which were bound */
	if (tdi_data->gctx_paddr) {
		ret = sev_tio_tdi_unbind(dev_data, tdi_data, false);
		ret = sev_tio_spdm_cmd(dsm, ret);
		if (ret) {
			ret = sev_tio_tdi_unbind(dev_data, tdi_data, true);
			sev_tio_spdm_cmd(dsm, ret);
		}

		/* Verify the TDISP state is CONFIG_UNLOCKED now */
		ret = dsm_tdi_status(dsm, tdi_data, &state);
		if (ret)
			pci_err(pdev, "TDI status failed, ret=%d\n", ret);
		else if (state != SEV_TIO_TDISP_CONFIG_UNLOCKED)
			pci_err(pdev, "TDI is not unlocked, state=%d\n", state);

		if (!sev_tio_asid_fence_status(dev_data, tdi_data->asid, &fenced) && fenced &&
		    tdi_data->unfence) {
			ret = sev_tio_asid_fence_clear(dev_data->dev_ctx, tdi_data->gctx_paddr,
						       &dev_data->psp_ret);
			pci_notice(pdev, "Unfenced VM=%llx ASID=%d ret=%d %d",
				   tdi_data->gctx_paddr, tdi_data->asid, ret, dev_data->psp_ret);
		}
	}

	sev_tio_tdi_reclaim(dev_data, tdi_data);

	fn->tdi = NULL;
	fn->tdi_owner = NULL;
	kfree(tdi_data);
}

/* The VM context of the TDI: the guest context page and the ASID */
static int dsm_tdi_vm_context(struct kvm *kvm, u64 *gctx_paddr, u32 *asid)
{
#if IS_ENABLED(CONFIG_KVM_AMD_SEV)
	struct kvm_sev_info *sev = &to_kvm_svm(kvm)->sev_info;

	if (!sev->es_active || !sev->snp_context)
		return -ENOSYS;

	*gctx_paddr = __psp_pa(sev->snp_context);
	*asid = sev->asid;

	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

/*
 * TDI_CREATE and TDI_BIND (leaves the TDI in CONFIG_LOCKED unless @run).
 * The TDI is the function of the vDEVICE (a VF, or PF0 itself), not the DSM: the DSM is PF0
 * which only provides the SPDM session and IDE. The guest sees the TDI at the vDEVICE's virt_id.
 */
static int dsm_tdi_bind(struct tio_dsm *dsm, struct iommufd_vdevice *vdev, struct kvm *kvm,
			bool run)
{
	struct pci_dev *pdev = to_pci_dev(iommufd_vdevice_to_device(vdev));
	struct tio_fn *fn = pdev_to_tio_fn(pdev);
	void *owner = vdev;
	struct tsm_dsm_tio *dev_data = &dsm->data;
	enum sev_tio_tdisp_state state;
	struct tsm_tdi_tio *tdi_data;
	u64 gctx_paddr, max_res_len = 0;
	struct resource *r;
	bool first_bind;
	u32 asid;
	int ret, i;

	ret = dsm_tdi_vm_context(kvm, &gctx_paddr, &asid);
	if (ret)
		return ret;

	if (!dsm->connected || !dsm->accepted || !fn)
		return -ENODEV;

	if (fn->tdi && fn->tdi_owner != owner)
		return -EBUSY;

	if (!fn->tdi) {
		tdi_data = kzalloc_obj(*tdi_data);
		if (!tdi_data)
			return -ENOMEM;

		pci_dev_for_each_resource(pdev, r, i)
			max_res_len = max(max_res_len, pci_resource_len(pdev, i));

		/* The MMIO offset reported to the guest, random and 4K aligned */
		tdi_data->mmio_reporting_offset = get_random_u64() & ~(max_res_len - 1) &
					     ~(0xFULL << 60);

		ret = sev_tio_tdi_create(dev_data, tdi_data, pci_dev_id(pdev), pci_domain_nr(pdev->bus));
		if (ret) {
			kfree(tdi_data);
			return ret;
		}

		fn->tdi = tdi_data;
		fn->tdi_owner = owner;
	}

	tdi_data = fn->tdi;

	if (run) {
		/* Moving on from CONFIG_LOCKED only */
		ret = dsm_tdi_status(dsm, tdi_data, &state);
		if (ret)
			return ret;
		if (state == SEV_TIO_TDISP_RUN)
			return 0;
		if (state != SEV_TIO_TDISP_CONFIG_LOCKED)
			return -EFAULT;
	} else if (tdi_data->gctx_paddr) {
		ret = dsm_tdi_status(dsm, tdi_data, &state);
		if (ret)
			return ret;
		return state == SEV_TIO_TDISP_CONFIG_LOCKED ? 0 : -EBUSY;
	}

	/*
	 * The PSP requires ALL_REQUEST_REDIRECT if neither XT nor the root port
	 * enforcement is there; XT is not supported.
	 */
	first_bind = !tdi_data->gctx_paddr;
	ret = sev_tio_tdi_bind(dev_data, tdi_data, vdev->virt_id, gctx_paddr, asid, run, true);
	ret = sev_tio_spdm_cmd(dsm, ret);
	if (ret) {
		pci_err(pdev, "TDI_BIND%s failed: ret=%d psp_ret=%d\n", run ? " (RUN)" : "",
			ret, dev_data->psp_ret);
		return ret;
	}

	ret = dsm_tdi_save_report(dsm, fn);
	if (ret)
		return ret;

	/*
	 * The PSP assigns a new TDI ID when it locks the interface, the VMM passes it on
	 * to the guest. LOCKED -> RUN keeps it.
	 */
	struct sev_tio_tdi_info_data info = { .length = sizeof(info) };
	if (!run || first_bind) {
		ret = sev_tio_tdi_info(dev_data, tdi_data, &info);
		if (ret) {
			pci_err(pdev, "TDI_INFO failed: ret=%d psp_ret=%d\n", ret,
				dev_data->psp_ret);
			return ret;
		}
		tdi_data->tdi_id = info.tdi_id;
	}

	if (run) {
		tdi_data->unfence = true;
		return 0;
	}

	ret = dsm_tdi_status(dsm, tdi_data, &state);
	if (ret)
		return ret;

	return state == SEV_TIO_TDISP_CONFIG_LOCKED ? 0 : -EFAULT;
}

/*
 * vIOMMU and vDEVICE: the VMM creates a vIOMMU of the TSM of the device and a vDEVICE
 * for each device assigned to the guest. The vDEVICE keeps the DSM connected and gives
 * the VMM the object service endpoint (as an FD, there can be many per DSM).
 */
struct tio_vdev {
	struct iommufd_vdevice core; /* First */
	bool ctx; /* The device holds a pci_tsm_context_get() reference */
	struct tio_dsm *dsm;
	struct tio_dsm_att *obj_att;
};

static size_t tio_viommu_get_size(struct device *dev, enum iommu_viommu_type type)
{
	return sizeof(struct iommufd_viommu);
}

static int tio_viommu_init(struct iommufd_viommu *viommu, struct device *dev,
			   struct iommu_domain *parent, const struct iommu_user_data *user_data)
{
	/* No nesting parent and no driver data */
// We disabled .flags = IOMMUFD_VIOMMU_NO_HWPT so parent must be not NULL
	if (!parent || user_data)
		return -EINVAL;

	return 0;
}

static void tio_vdevice_destroy(struct iommufd_vdevice *vdev)
{
	struct tio_vdev *tv = container_of(vdev, struct tio_vdev, core);
	struct pci_dev *pdev = to_pci_dev(iommufd_vdevice_to_device(vdev));
	struct tio_dsm *dsm = tv->dsm;
	int ret;

	/*
	 * The TDI must go before the DSM connection does. The context blocks the
	 * disconnect but not the forced removal which does the cleanup itself.
	 */
	do {
		ret = dsm_att_lock(dsm);
		if (ret == -EAGAIN)
			msleep(1);
	} while (ret == -EAGAIN);

	if (!ret) {
		struct tio_fn *fn = pdev_to_tio_fn(pdev);

		if (fn && fn->tdi_owner == vdev)
			dsm_fn_destroy(pdev, fn);
		dsm_att_unlock(dsm);
	}

	dsm_att_destroy(&tv->obj_att);
	pci_tsm_context_put(pdev);
	tv->ctx = false;
}

static struct file *tio_vdevice_attestation_file(struct iommufd_vdevice *vdev)
{
	struct tio_vdev *tv = container_of(vdev, struct tio_vdev, core);

	if (!tv->obj_att)
		return ERR_PTR(-EOPNOTSUPP);

	return attestation_file_create(&tv->obj_att->spdm.att);
}

static int tio_vdevice_set_tdisp_state(struct iommufd_vdevice *vdev,
				       enum iommu_vdevice_tdisp_state state, u64 *tdi_id)
{
	struct tio_vdev *tv = container_of(vdev, struct tio_vdev, core);
	struct device *dev = iommufd_vdevice_to_device(vdev);
	struct tio_dsm *dsm = tv->dsm;
	struct tio_fn *fn;
	struct kvm *kvm;
	int ret;

	switch (state) {
	case IOMMU_VDEVICE_TDISP_STATE_UNLOCKED:
	case IOMMU_VDEVICE_TDISP_STATE_LOCKED:
	case IOMMU_VDEVICE_TDISP_STATE_RUN:
		break;
	default:
		return -EOPNOTSUPP;
	}

	kvm = file_to_kvm_x86(vdev->viommu->kvm_file);
	if (!kvm)
		return -EINVAL;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	fn = pdev_to_tio_fn(to_pci_dev(dev));
	if (!fn) {
		ret = -ENODEV;
		goto out;
	}

	if (state == IOMMU_VDEVICE_TDISP_STATE_UNLOCKED) {
		if (fn->tdi_owner == vdev)
			dsm_fn_destroy(to_pci_dev(dev), fn);
		goto out;
	}

	/* Switch the DTE of the device to the one of the secure world */
	ret = amd_iommu_tsm_enable(dev);
	if (ret)
		goto out;

	ret = dsm_tdi_bind(dsm, vdev, kvm, state == IOMMU_VDEVICE_TDISP_STATE_RUN);
	if (ret && fn->tdi_owner == vdev && !fn->tdi->gctx_paddr)
		dsm_fn_destroy(to_pci_dev(dev), fn);
	else if (!ret && fn->tdi_owner == vdev)
		*tdi_id = fn->tdi->tdi_id;
out:
	dsm_att_unlock(dsm);

	return ret;
}

/* A guest message and its response are a page each */
static int tio_vdevice_guest_request(struct iommufd_vdevice *vdev, void *req, size_t req_len,
				     void *rsp, size_t rsp_cap, size_t *rsp_len, u64 *fw_err)
{
	struct tio_vdev *tv = container_of(vdev, struct tio_vdev, core);
	struct device *dev = iommufd_vdevice_to_device(vdev);
	struct tio_dsm *dsm = tv->dsm;
	struct tsm_dsm_tio *dev_data = &dsm->data;
	struct tio_fn *fn;
	int ret;

	if (req_len > PAGE_SIZE)
		return -EINVAL;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	fn = pdev_to_tio_fn(to_pci_dev(dev));
	if (!fn || fn->tdi_owner != vdev || !fn->tdi || !fn->tdi->gctx_paddr ||
	    !dev_data->guest_req_buf || !dev_data->guest_resp_buf) {
		ret = -ENODEV;
		goto out;
	}

	ret = amd_iommu_tsm_enable(dev);
	if (ret)
		goto out;

	/* The pages are of the DSM, the lock makes it one request at a time */
	memset(dev_data->guest_req_buf, 0, PAGE_SIZE);
	memcpy(dev_data->guest_req_buf, req, req_len);

	ret = sev_tio_guest_request(dev_data, fn->tdi, dev_data->guest_req_buf,
				    dev_data->guest_resp_buf);
	ret = sev_tio_spdm_cmd(dsm, ret);
	*fw_err = dev_data->psp_ret;
	if (ret)
		goto out;

	*rsp_len = min_t(size_t, rsp_cap, PAGE_SIZE);
	memcpy(rsp, dev_data->guest_resp_buf, *rsp_len);
out:
	dsm_att_unlock(dsm);

	return ret;
}

static const struct iommufd_vdevice_ops tio_vdevice_ops = {
	.attestation_file = tio_vdevice_attestation_file,
	.set_tdisp_state = tio_vdevice_set_tdisp_state,
	.guest_request = tio_vdevice_guest_request,
};

static int tio_vdevice_init(struct iommufd_vdevice *vdev)
{
	struct tio_vdev *tv = container_of(vdev, struct tio_vdev, core);
	struct device *dev = iommufd_vdevice_to_device(vdev);
	struct pci_dev *pdev;
	struct tio_dsm_att *att;
	struct tio_dsm *dsm;
	int ret;

	if (!dev_is_pci(dev))
		return 0;

	pdev = to_pci_dev(dev);

	/*
	 * The vIOMMU holds the TSM and this module; require the device to be connected
	 * to that very TSM, with its evidence accepted. The context blocks the PF0
	 * disconnect until the vDEVICE is destroyed.
	 */
	ret = pci_tsm_context_get(pdev, vdev->viommu->tsm_dev);
	if (ret)
		/* Devices without a link TSM remain ordinary vdevices */
		return ret == -EOPNOTSUPP ? 0 : ret;
	tv->ctx = true;

	dsm = pdev_to_tio_dsm(pdev->tsm->dsm_dev);

	att = dsm_att_create(dsm, pdev, &dsm_att_objsvc_ops, true);
	if (IS_ERR(att)) {
		ret = PTR_ERR(att);
		goto put_ctx;
	}

	/* The VMM can read the certificates before the first refresh of the measurements */
	ret = dsm_att_lock(dsm);
	if (ret)
		goto destroy;

	att->spdm.slot = dsm->data.cert_slot;
	ret = dsm_att_put_certs(dsm, &att->spdm.data);
	dsm_att_unlock(dsm);
	if (ret)
		goto destroy;

	tv->dsm = dsm;
	tv->obj_att = att;
	vdev->ops = &tio_vdevice_ops;
	vdev->supported_ops = BIT_ULL(IOMMU_VDEVICE_OP_GET_ATTESTATION_FD) |
			      BIT_ULL(IOMMU_VDEVICE_OP_SET_TDISP_STATE) |
			      BIT_ULL(IOMMU_VDEVICE_OP_GUEST_REQUEST);
	vdev->destroy = tio_vdevice_destroy;

	return 0;

destroy:
	dsm_att_destroy(&att);
put_ctx:
	pci_tsm_context_put(pdev);
	tv->ctx = false;

	return ret;
}

/*
 * A VFIO guest_memfd MMIO provider attaches to the vDEVICE of the device. The MMIO of
 * a TDI is validated by the guest (MMIO_VALIDATE) into the RMP, so unlike an RMM vDEVICE
 * there is no handle for KVM to keep: just require the vDEVICE to belong to the VM which
 * asks and to hold the TSM connection (tio_vdevice_init() sets ->ctx only for those).
 * Called with vdev->mmio_lock held.
 */
static int tio_vdevice_get_mmio_owner(struct iommufd_vdevice *vdev, struct kvm *kvm,
				      unsigned long *owner)
{
	struct tio_vdev *tv = container_of(vdev, struct tio_vdev, core);

	if (!tv->ctx || !vdev->viommu->kvm_file ||
	    file_to_kvm_x86(vdev->viommu->kvm_file) != kvm)
		return -EINVAL;

	*owner = 0;
	return 0;
}

static const struct iommufd_viommu_ops tio_viommu_ops = {
//	.flags = IOMMUFD_VIOMMU_NO_HWPT,
	.get_viommu_size = tio_viommu_get_size,
	.viommu_init = tio_viommu_init,
	.vdevice_size = VDEVICE_STRUCT_SIZE(struct tio_vdev, core),
	.vdevice_init = tio_vdevice_init,
	.vdevice_get_mmio_owner = tio_vdevice_get_mmio_owner,
};

static const struct iommufd_viommu_ops *tio_viommu_get_ops(struct device *dev,
							   enum iommu_viommu_type type)
{
	if (type != IOMMU_VIOMMU_TYPE_AMD_TSM)
		return NULL;

	return &tio_viommu_ops;
}

/*
 * connect() only makes the device known to the attestation: the SPDM session is set up
 * by authenticate and IDE is enabled by accept of the host endpoint.
 */
static int dsm_connect(struct pci_dev *pdev)
{
	struct tio_dsm *dsm = pdev_to_tio_dsm(pdev);

	if (pci_find_doe_mailbox(pdev, PCI_VENDOR_ID_PCI_SIG,
				 PCI_DOE_FEATURE_SSESSION) != dsm->tsm.doe_mb) {
		pci_err(pdev, "CMA DOE MB must support SSESSION\n");
		return -EFAULT;
	}

	/* The device cannot be assigned until its evidence is accepted */
	pci_tsm_set_ready(&dsm->tsm, false);

	return dsm_att_register(dsm);
}

static void dsm_disconnect(struct pci_dev *pdev)
{
	struct tio_dsm *dsm = pdev_to_tio_dsm(pdev);

	dsm_att_unregister(dsm);

	if (dsm->connected)
		dsm_conn_down(dsm);
}

static const struct pci_tsm_ops sev_tsm_ops = {
	.owner = THIS_MODULE,
	.viommu_get_ops = tio_viommu_get_ops,
	.probe = dsm_probe,
	.remove = dsm_remove,
	.connect = dsm_connect,
	.disconnect = dsm_disconnect,
};

/* Serializes sev_tio_host_init() and sev_tio_host_uninit() */
static DEFINE_MUTEX(sev_tio_host_mutex);

static int match_sev_tio_tsm(struct device *dev, const void *data)
{
	struct tsm_dev *tsmdev = container_of(dev, struct tsm_dev, dev);

	return dev->class && !strcmp(dev->class->name, "tsm") &&
	       tsmdev->pci_ops == &sev_tsm_ops;
}

/* Finds the TSM device which sev_tio_host_init() created under the PSP, takes a reference */
static struct tsm_dev *sev_tio_find_tsm(struct device *psp)
{
	struct device *dev = device_find_child(psp, NULL, match_sev_tio_tsm);

	return dev ? container_of(dev, struct tsm_dev, dev) : NULL;
}

/*
 * Called by KVM after SEV-SNP is initialized. Creates the TSM device, does nothing
 * if it exists already. Returns -ENODEV if there is no SEV-TIO.
 */
int sev_tio_host_init(void)
{
	struct tio_host *host;
	struct sev_tio_status *t;
	struct tsm_dev *tsmdev;
	struct device *dev;
	void *status_page;
	int ret;

	guard(mutex)(&sev_tio_host_mutex);

	dev = sev_get_device();
	if (!dev)
		return -ENODEV;

	tsmdev = sev_tio_find_tsm(dev);
	if (tsmdev) {
		put_device(&tsmdev->dev);
		return 0;
	}

	host = kzalloc_obj(*host);
	status_page = snp_alloc_firmware_page(GFP_KERNEL_ACCOUNT | __GFP_ZERO);
	if (!host || !status_page) {
		ret = -ENOMEM;
		goto free_exit;
	}

	t = &host->status;

	ret = sev_tio_init(status_page);
	if (ret) {
		/* No SEV-TIO support or it is disabled, not an error */
		if (ret != -ENOENT)
			pr_warn("SEV-TIO STATUS failed with %d\n", ret);
		ret = ret == -ENOENT ? -ENODEV : ret;
		goto free_exit;
	}

	memcpy(t, status_page, sizeof(*t));

	tsmdev = tsm_register(dev, &sev_tsm_ops);
	if (IS_ERR(tsmdev)) {
		ret = PTR_ERR(tsmdev);
		pr_err("Failed to enable SEV-TIO: ret=%d en=%d initdone=%d SEV=%d\n",
		       ret, t->tio_en, t->tio_init_done, boot_cpu_has(X86_FEATURE_SEV));
		goto free_exit;
	}

	/*
	 * tsm_register() creates and exposes the TSM device, so it is not possible to have
	 * the driver data set before the device is visible. Until it is set, dsm_probe()
	 * refuses to connect devices.
	 */
	dev_set_drvdata(&tsmdev->dev, host);

	pr_notice("SEV-TIO status: EN=%d INIT_DONE=%d rq=%d..%d rs=%d..%d "
		  "scr=%d..%d out=%d..%d dev=%d tdi=%d algos=%x\n",
		  t->tio_en, t->tio_init_done,
		  t->spdm_req_size_min, t->spdm_req_size_max,
		  t->spdm_rsp_size_min, t->spdm_rsp_size_max,
		  t->spdm_scratch_size_min, t->spdm_scratch_size_max,
		  t->spdm_out_size_min, t->spdm_out_size_max,
		  t->devctx_size, t->tdictx_size,
		  t->tio_crypto_alg);

	host = NULL;
	ret = 0;

free_exit:
	if (status_page)
		snp_free_firmware_page(status_page);
	kfree(host);

	return ret;
}
EXPORT_SYMBOL_GPL(sev_tio_host_init);

/* Called by KVM before the PSP is shut down and when the module is unloaded */
void sev_tio_host_uninit(void)
{
	struct device *dev = sev_get_device();
	struct tio_host *host;
	struct tsm_dev *tsmdev;

	guard(mutex)(&sev_tio_host_mutex);

	if (!dev)
		return;

	tsmdev = sev_tio_find_tsm(dev);
	if (!tsmdev)
		return;

	host = tsm_dev_to_tio_host(tsmdev);

	/* The TSM device might still be in use so leak @host on failure */
	if (WARN_ON(tsm_unregister(tsmdev))) {
		put_device(&tsmdev->dev);
		return;
	}

	put_device(&tsmdev->dev);
	kfree(host);
}
EXPORT_SYMBOL_GPL(sev_tio_host_uninit);

static int __init sev_tio_host_mod_init(void)
{
	/* SEV-SNP might have been initialized already, KVM will do if not */
	sev_tio_host_init();

	return 0;
}

static void __exit sev_tio_host_mod_exit(void)
{
	sev_tio_host_uninit();
}

module_init(sev_tio_host_mod_init);
module_exit(sev_tio_host_mod_exit);

MODULE_DESCRIPTION("AMD SEV-TIO host TSM driver");
MODULE_LICENSE("GPL");
