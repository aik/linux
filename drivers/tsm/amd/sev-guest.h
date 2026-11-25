/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __TSM_SEV_GUEST_H
#define __TSM_SEV_GUEST_H

#include <linux/pci.h>
#include <linux/pci-tsm.h>
#include <linux/slab.h>
#include <linux/types.h>

/*
 * Shared by sev-guest.c (the TSM, the sev-guest-tio module) and sev-guest-spdm.c
 * (the attestation SPDM endpoint, the sev-guest-spdm module).
 */

struct sev_tio_guest;

#define ghcb_tio_sbdfn(pdev)	((pci_domain_nr((pdev)->bus) << 16) | pci_dev_id(pdev))

#define SPDM_MEASUREMENTS_NONCE_LEN 32

struct tio_blob {
	void *data;
	size_t len;
};

struct tio_guest_att;
struct tio_guest_ops;

struct tio_guest_tdi {
	struct pci_tsm_devsec ds;
	struct sev_tio_guest *tio;
	const struct tio_guest_ops *ops;
	u64 tdi_id; /* Runtime FW generated TDI id */
	struct tio_blob report; /* TDISP Device Interface Report */
	struct tio_guest_att *att;
};

enum {
	TIO_MSG_TDI_INFO_RSP_STATUS_BOUND = 0,
	TIO_MSG_TDI_INFO_RSP_STATUS_INVALID = 1,
	TIO_MSG_TDI_INFO_RSP_STATUS_UNBOUND = 2,
};

struct tio_msg_tdi_info_rsp {
	u64 tdi_id;
	u16 status; /* TIO_MSG_TDI_INFO_RSP_STATUS_xxx */
	u8 reserved1[6];

	u32 meas_digest_valid:1;
	u32 meas_digest_fresh:1;
	u32 reserved2:30;

	/* These are TDISP's LOCK_INTERFACE_REQUEST flags */
	u32 no_fw_update:1;
	u32 cache_line_size:1;
	u32 lock_msix:1;
	u32 bind_p2p:1;
	u32 all_request_redirect:1;
	u32 reserved3:27;

	u64 spdm_algos;
	u8 certs_digest[48];
	u8 meas_digest[48];
	u8 interface_report_digest[48];
	u64 tdi_report_count;
	u64 reserved4;
} __packed;

/* Everything TIO_MSG_TDI_INFO_REQ can return */
struct tio_info {
	struct tio_msg_tdi_info_rsp rsp;
	struct tio_blob certs;
	struct tio_blob meas;
	struct tio_blob report;
};

static inline void tio_blob_clear(struct tio_blob *obj)
{
	if (!obj)
		return;

	kfree(obj->data);
	obj->data = NULL;
	obj->len = 0;
}

static inline void tio_info_clear(struct tio_info *info)
{
	tio_blob_clear(&info->certs);
	tio_blob_clear(&info->meas);
	tio_blob_clear(&info->report);
}

/* What the attestation SPDM endpoint needs from the TSM */
struct tio_guest_ops {
	/* TIO_MSG_TDI_INFO_REQ, the caller clears @info with tio_info_clear() */
	int (*tdi_info)(struct sev_tio_guest *tio, u64 tdi_id, u64 bdfn, u64 flags,
			const u8 *nonce, struct tio_info *info, u64 *fw_err);
	/* Moves the TDI to RUN and accepts the device */
	int (*accept)(struct pci_dev *pdev);
};

/* Exported by sev-guest-spdm.c to the TSM, it calls the TSM back via tio_guest_tdi::ops */
int tio_att_register(struct tio_guest_tdi *gtdi);
void tio_att_unregister(struct tio_guest_tdi *gtdi);

#endif /* __TSM_SEV_GUEST_H */
