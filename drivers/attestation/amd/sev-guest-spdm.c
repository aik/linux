// SPDX-License-Identifier: GPL-2.0-only

// Attestation SPDM endpoint of the SEV-TIO guest TSM

#include <linux/attestation-spdm.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/pci-tsm.h>
#include <linux/sev-tio-evidence.h>
#include <uapi/ctlv/ctlv_attestation_spdm_gen.h>
#include <uapi/linux/sev-guest.h>

#include <asm/svm.h>

#include "../../tsm/amd/sev-guest.h"

MODULE_IMPORT_NS("ATTESTATION");
MODULE_IMPORT_NS("CTLV");

/*
 * Evidence reporting through the attestation SPDM interface. Each locked TDI gets
 * a guest role endpoint: collect() asks the PSP, via the host, for the certificates,
 * the measurements signed over the verifier's nonce, the TDISP interface report
 * and the TDI binding; accept() moves the TDI to RUN and accepts the device.
 */
struct tio_guest_att {
	struct attestation_spdm spdm; /* First */
	struct tio_guest_tdi *gtdi;
};

#define tio_att_to_gtdi(s)	(container_of((s), struct tio_guest_att, spdm)->gtdi)

#define TIO_ATT_SLOT		0

static int tio_att_collect(struct attestation_spdm *spdm, unsigned int slot,
			   const u8 *nonce, size_t nonce_length,
			   const u8 *key_digest, size_t key_digest_length,
			   struct attestation_spdm_data *data)
{
	struct tio_guest_tdi *gtdi = tio_att_to_gtdi(spdm);
	struct pci_dev *pdev = gtdi->ds.base_tsm.pdev;
	struct tio_info info = {};
	const u8 *der;
	size_t der_len;
	u64 fw_err = 0;
	int ret;

	if (slot != TIO_ATT_SLOT || !nonce || nonce_length != SPDM_MEASUREMENTS_NONCE_LEN)
		return -EINVAL;

	/* The PSP cannot select the measurement signing key */
	if (key_digest_length)
		return -EOPNOTSUPP;

	struct pci_tsm *tsm __free(pci_tsm_unlock) = pci_tsm_trylock_association(&gtdi->ds.base_tsm);
	if (IS_ERR(tsm))
		return PTR_ERR(tsm);

	ret = gtdi->ops->tdi_info(gtdi->tio, gtdi->tdi_id, ghcb_tio_sbdfn(pdev),
				  SVM_VMGEXIT_SEV_TIO_GR_INFO_CERTS |
				  SVM_VMGEXIT_SEV_TIO_GR_INFO_MEAS |
				  SVM_VMGEXIT_SEV_TIO_GR_INFO_REPORT,
				  nonce, &info, &fw_err);
	if (ret)
		goto out;

	if (fw_err) {
		pci_err(pdev, "TDI info failed, fw_err=0x%llx\n", fw_err);
		ret = -EIO;
		goto out;
	}

	/* Recheck the binding: it must still be this TDI, locked, with measurements present */
	if (info.rsp.tdi_id != gtdi->tdi_id ||
	    info.rsp.status != TIO_MSG_TDI_INFO_RSP_STATUS_BOUND) {
		ret = -ENODEV;
		goto out;
	}

	if (!info.rsp.meas_digest_valid) {
		ret = -ENODATA;
		goto out;
	}

	if (!info.certs.data || !info.meas.data || !info.report.data) {
		ret = -ENODATA;
		goto out;
	}

	/* The report was used to set up MMIO, it must not change underneath */
	if (info.report.len != gtdi->report.len ||
	    memcmp(info.report.data, gtdi->report.data, info.report.len)) {
		pci_err(pdev, "TDISP interface report has changed\n");
		ret = -EIO;
		goto out;
	}

	ret = sev_tio_certs_to_der(info.certs.data, info.certs.len, &der, &der_len);
	if (ret)
		goto out;

	ret = attestation_spdm_object_set(data, slot, der, der_len);
	if (ret)
		goto out;

	ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_MEASUREMENTS, info.meas.data,
					  info.meas.len);
	if (ret)
		goto out;

	/*
	 * The PSP offers no SPDM message transcript, the measurements blob is the only
	 * record of the exchange which signed the measurements so use it for both.
	 */
	ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_TRANSCRIPT, info.meas.data,
					  info.meas.len);
	if (ret)
		goto out;

	ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_REPORT, info.report.data,
					  info.report.len);
	if (ret)
		goto out;

	ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_BINDING, &info.rsp,
					  sizeof(info.rsp));
	if (ret)
		goto out;

	data->info.authenticated_slots = BIT(slot);
	data->info.transcript_format = ATTESTATION_SPDM_TRANSCRIPT_MESSAGES;
	data->info.transcript_complete = false;

out:
	tio_info_clear(&info);
	return ret;
}

static int tio_att_accept(struct attestation_spdm *spdm)
{
	struct tio_guest_tdi *gtdi = tio_att_to_gtdi(spdm);

	struct pci_tsm *tsm __free(pci_tsm_unlock) = pci_tsm_trylock_association(&gtdi->ds.base_tsm);
	if (IS_ERR(tsm))
		return PTR_ERR(tsm);

	return gtdi->ops->accept(gtdi->ds.base_tsm.pdev);
}

static const struct attestation_spdm_ops tio_att_ops = {
	.role = ATTESTATION_SPDM_ROLE_GUEST,
	.supported_objects = BIT(TIO_ATT_SLOT) |
			     GENMASK(ATTESTATION_SPDM_OBJECTS - 1, ATTESTATION_SPDM_TRANSCRIPT),
	.binding_format = CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_SEV_TIO_BINDING,
	.supported_slots = BIT(TIO_ATT_SLOT),
	.collect = tio_att_collect,
	.accept = tio_att_accept,
};

int tio_att_register(struct tio_guest_tdi *gtdi)
{
	struct tio_guest_att *att;
	int ret;

	att = attestation_spdm_alloc(&gtdi->ds.base_tsm.pdev->dev, &tio_att_ops,
				     struct tio_guest_att, spdm);
	if (IS_ERR(att))
		return PTR_ERR(att);

	att->gtdi = gtdi;
	ret = attestation_register(&att->spdm.att);
	if (ret) {
		attestation_put(&att->spdm.att);
		return ret;
	}

	gtdi->att = att;

	return 0;
}
EXPORT_SYMBOL_GPL(tio_att_register);

void tio_att_unregister(struct tio_guest_tdi *gtdi)
{
	struct tio_guest_att *att = gtdi->att;

	if (!att)
		return;

	/* Waits for running operations, none of them runs after this */
	attestation_spdm_unregister(&att->spdm);
	attestation_put(&att->spdm.att);
	gtdi->att = NULL;
}
EXPORT_SYMBOL_GPL(tio_att_unregister);

MODULE_DESCRIPTION("AMD SEV-TIO guest attestation SPDM endpoint");
MODULE_LICENSE("GPL");
