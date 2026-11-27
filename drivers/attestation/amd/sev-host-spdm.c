// SPDX-License-Identifier: GPL-2.0-only

// Attestation SPDM endpoints of the SEV-TIO host TSM

#include <linux/attestation-spdm.h>
#include <linux/module.h>
#include <linux/pci.h>
#include <linux/pci-tsm.h>
#include <linux/sev-tio-evidence.h>
#include <uapi/ctlv/ctlv_attestation_spdm_gen.h>

#include "../../tsm/amd/sev-host.h"

MODULE_IMPORT_NS("ATTESTATION");
MODULE_IMPORT_NS("CTLV");

#define tio_att_to_dsm(s)	(container_of((s), struct tio_dsm_att, spdm)->dsm)

/* Operations of the endpoints cannot wait for the locks, disconnect waits for them */
void dsm_att_unlock(struct tio_dsm *dsm)
{
	mutex_unlock(&dsm->tsm.lock);
	pci_tsm_unlock_association(&dsm->tsm.base_tsm);
}
EXPORT_SYMBOL_GPL(dsm_att_unlock);

int dsm_att_lock(struct tio_dsm *dsm)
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
EXPORT_SYMBOL_GPL(dsm_att_lock);

/* Puts the device certificates to the endpoint data */
int dsm_att_put_certs(struct tio_dsm *dsm, struct attestation_spdm_data *data)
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
EXPORT_SYMBOL_GPL(dsm_att_put_certs);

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

	ret = dsm->ops->conn_up(dsm, slot);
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
	dsm->ops->conn_down(dsm);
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
		dsm->ops->conn_down(dsm);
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

	ret = dsm->ops->conn_accept(dsm);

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
	struct tio_dsm_data *dev_data = &dsm->data;
	struct tio_tdi_data *tdi_data;
	int ret;

	ret = dsm_att_lock(dsm);
	if (ret)
		return ret;

	tdi_data = pdev ? pdev_to_tio_tdi_data(pdev) : NULL;
	if (!dsm->connected || !tdi_data) {
		ret = -ENODEV;
		goto out;
	}

	/* The PSP uses the slot the session was set up with */
	if (request->slot != dev_data->cert_slot) {
		ret = -EINVAL;
		goto out;
	}

	if (request->objects & BIT(ATTESTATION_SPDM_MEASUREMENTS)) {
		ret = dsm->ops->measure(dsm, request->nonce);
		if (ret)
			goto out;
	}

	if (request->objects & BIT(ATTESTATION_SPDM_REPORT)) {
		if (!tdi_data->owner) {
			ret = -ENODEV;
			goto out;
		}

		ret = dsm->ops->tdi_report(dsm, tdi_data);
		if (ret)
			goto out;
	}

	/* The result replaces what was published, so always give all that is known */
	ret = dsm_att_put_evidence(dsm, data);
	if (ret)
		goto out;

	if (tdi_data->report.data)
		ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_REPORT,
						  tdi_data->report.data, tdi_data->report.len);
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

const struct attestation_spdm_ops dsm_att_objsvc_ops = {
	.role = ATTESTATION_SPDM_ROLE_OBJECT_SERVICE,
	.supported_objects = DSM_ATT_OBJSVC_OBJECTS,
	.supported_slots = DSM_ATT_SLOTS,
	.collect_objects = dsm_att_collect_objects,
};
EXPORT_SYMBOL_GPL(dsm_att_objsvc_ops);

struct tio_dsm_att *dsm_att_create(struct tio_dsm *dsm, struct pci_dev *pdev,
				   const struct attestation_spdm_ops *ops, bool anonymous)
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
EXPORT_SYMBOL_GPL(dsm_att_create);

void dsm_att_destroy(struct tio_dsm_att **attp)
{
	struct tio_dsm_att *att = *attp;

	if (!att)
		return;

	/* Waits for running operations, none runs afterwards */
	attestation_spdm_unregister(&att->spdm);
	attestation_put(&att->spdm.att);
	*attp = NULL;
}
EXPORT_SYMBOL_GPL(dsm_att_destroy);

int dsm_att_register(struct tio_dsm *dsm)
{
	struct tio_dsm_att *att;

	att = dsm_att_create(dsm, NULL, &dsm_att_host_ops, false);
	if (IS_ERR(att))
		return PTR_ERR(att);

	dsm->host_att = att;

	return 0;
}
EXPORT_SYMBOL_GPL(dsm_att_register);

void dsm_att_unregister(struct tio_dsm *dsm)
{
	dsm_att_destroy(&dsm->host_att);
}
EXPORT_SYMBOL_GPL(dsm_att_unregister);

MODULE_DESCRIPTION("AMD SEV-TIO host attestation SPDM endpoints");
MODULE_LICENSE("GPL");
