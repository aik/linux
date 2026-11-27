/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __PSP_SEV_TIO_H__
#define __PSP_SEV_TIO_H__

#include <linux/attestation-spdm.h>
#include <linux/pci-tsm.h>
#include <linux/pci-ide.h>
#include <linux/tsm.h>
#include <linux/psp-sev.h>

struct sla_addr_t {
	union {
		u64 sla;
		struct {
			u64 page_type	:1,
			    page_size	:1,
			    reserved1	:10,
			    pfn		:40,
			    reserved2	:12;
		};
	};
} __packed;

#define SEV_TIO_MAX_COMMAND_LENGTH	128

/* SPDM control structure for DOE */
struct tsm_spdm {
	unsigned long req_len;
	void *req;
	unsigned long rsp_len;
	void *rsp;
};

/* Describes TIO device */
struct tio_dsm_data {
	u8 cert_slot;
	struct sla_addr_t dev_ctx;
	struct sla_addr_t req;
	struct sla_addr_t resp;
	struct sla_addr_t scratch;
	struct sla_addr_t output;
	size_t output_len;
	size_t scratch_len;
	struct tsm_spdm spdm;
	struct sla_buffer_hdr *reqbuf; /* vmap'ed @req for DOE */
	struct sla_buffer_hdr *respbuf; /* vmap'ed @resp for DOE */

	int cmd;
	int psp_ret;
	u8 cmd_data[SEV_TIO_MAX_COMMAND_LENGTH];
	void *data_pg; /* Data page for DEV_STATUS/TDI_STATUS/TDI_INFO/ASID_FENCE */
	/* Guest request (TDI_INFO_REQ etc.) pages, used one request at a time (DSM lock) */
	void *guest_req_buf;
	void *guest_resp_buf; /* Firmware page, the PSP writes the response */

#define TIO_IDE_MAX_TC	8
	struct pci_ide *ide[TIO_IDE_MAX_TC];
};

/* Data object payload saved from the output buffer of a PSP command */
struct tio_dobj {
	void *data;
	size_t len;
};

struct tio_dsm_att;
struct tio_dsm;

/*
 * Per-function TDISP state, protected by the DSM lock. The storage lives
 * with the PCI function, but the PSP context and report belong to the vDEVICE.
 */
struct tio_tdi_data {
	/* Set after TDI_CREATE, even if TDI_BIND has not succeeded yet. */
	struct iommufd_vdevice *owner;
	struct tio_dobj report;
	struct sla_addr_t tdi_ctx;
	u64 gctx_paddr;
	u32 asid;
	bool unfence;
	u64 mmio_reporting_offset;
	/* Runtime FW generated TDI ID, valid after TDI_BIND; the guest has to use it */
	u64 tdi_id;
};

/* TSM context of a function other than PF0, reached via pci_dev->tsm. */
struct tio_tdi {
	struct pci_tsm tsm;
	struct tio_tdi_data data;
};

/*
 * What the attestation SPDM endpoints (the sev-host-spdm module) need from the TSM
 * (the sev-host-tio module), all are called with the DSM locked (dsm_att_lock()).
 */
struct tio_dsm_ops {
	/* Establishes the SPDM session with the device, IDE is not enabled yet */
	int (*conn_up)(struct tio_dsm *dsm, unsigned int slot);
	void (*conn_down)(struct tio_dsm *dsm);
	/* Lets the device use the link: enables IDE and allows the device assignment */
	int (*conn_accept)(struct tio_dsm *dsm);
	/* Refreshes the measurements (tio_dsm::meas) for @nonce */
	int (*measure)(struct tio_dsm *dsm, const u8 nonce[32]);
	/* Refreshes the TDISP interface report of the TDI (tio_tdi_data::report) */
	int (*tdi_report)(struct tio_dsm *dsm, struct tio_tdi_data *tdi_data);
};

/* Describes TSM structure for PF0 pointed by pci_dev->tsm */
struct tio_dsm {
	struct pci_tsm_pf0 tsm;
	struct tio_dsm_data data;
	const struct tio_dsm_ops *ops;

	/* The PSP has an SPDM session with the device (DEV_CONNECT succeeded) */
	bool connected;
	/* IDE streams are enabled, the device is in use */
	bool accepted;
	/* Device evidence saved from PSP outputs */
	struct tio_dobj certs;
	struct tio_dobj meas;
	/* @meas holds the measurements log (the exchange), not just the response */
	bool meas_log;
	/* PF0's own TDISP state, for when PF0 itself is assigned to a guest */
	struct tio_tdi_data tdi_data;

	/* Attestation endpoint for authentication of the device */
	struct tio_dsm_att *host_att;
};

#define pdev_to_tio_dsm(pdev)	(container_of((pdev)->tsm, struct tio_dsm, tsm.base_tsm))

static inline struct tio_tdi_data *pdev_to_tio_tdi_data(struct pci_dev *pdev)
{
	if (!pdev->tsm)
		return NULL;

	if (is_pci_tsm_pf0(pdev))
		return &pdev_to_tio_dsm(pdev)->tdi_data;

	return &container_of(pdev->tsm, struct tio_tdi, tsm)->data;
}

/* Data object IDs */
#define SPDM_DOBJ_ID_NONE		0
#define SPDM_DOBJ_ID_REQ		1
#define SPDM_DOBJ_ID_RESP		2
#define SPDM_DOBJ_ID_CERTIFICATE	4
#define SPDM_DOBJ_ID_MEASUREMENT	5
#define SPDM_DOBJ_ID_REPORT		6

struct spdm_dobj_hdr {
	u32 id;     /* Data object type identifier */
	u32 length; /* Length of the data object, INCLUDING THIS HEADER */
	struct { /* Version of the data object structure */
		u8 minor;
		u8 major;
	} version;
} __packed;

#define TIO_SPDM_CERTIFICATES		1

struct spdm_dobj_hdr_cert {
	struct spdm_dobj_hdr hdr; /* hdr.id == SPDM_DOBJ_ID_CERTIFICATE */
	u8 reserved1[6];
	u16 device_id;
	u8 segment_id;
	u8 type; /* TIO_SPDM_CERTIFICATES* */
	u8 reserved2[12];
} __packed;

#define TIO_SPDM_MEASUREMENTS		1
#define TIO_SPDM_MEASUREMENTS_LOG	2

struct spdm_dobj_hdr_meas {
	struct spdm_dobj_hdr hdr; /* hdr.id == SPDM_DOBJ_ID_MEASUREMENT */
	u8 reserved1[6];
	u16 device_id;
	u8 segment_id;
	u8 type; /* TIO_SPDM_MEASUREMENTS* */
	u8 reserved2[12];
} __packed;

#define TIO_SPDM_REPORT			1

/* TDISP interface report */
struct spdm_dobj_hdr_report {
	struct spdm_dobj_hdr hdr; /* hdr.id == SPDM_DOBJ_ID_REPORT */
	u8 reserved1[6];
	u16 device_id;
	u8 segment_id;
	u8 type; /* TIO_SPDM_REPORT* */
	u8 reserved2[12];
} __packed;

/*
 * TDISP INTERFACE_ID as used by the PSP: the function identifier of
 * the device hosting the TDI followed by 8 reserved bytes.
 */
#define SEV_TIO_IID_REQUESTER_ID	GENMASK(15, 0)
#define SEV_TIO_IID_RSEG		GENMASK(23, 16)
#define SEV_TIO_IID_RSEG_VALID		BIT(24)

struct sev_tio_iid {
	u32 function_id; /* SEV_TIO_IID_xxxx */
	u8 reserved[8];
} __packed;

/**
 * struct sev_tio_algos - SPDM algorithms in use
 */
struct sev_tio_algos {
	u8 dhe;
	u8 aead;
	u8 asym;
	u8 hash;
	u8 key_sched;
	u8 reserved[3];
};

/**
 * struct sev_tio_dev_status - Device status structure written by TIO_DEV_STATUS
 *
 * @length: Length of this status structure
 * @ctx_state: Current context state
 * @p1_flags: SEV_TIO_DEV_STATUS_P1_FLAG_xxx
 * @certs_slot: Certificate slot number
 * @device_id: PCIe Routing Identifier of the device
 * @segment_id: PCIe Segment Identifier
 * @tc_mask: Traffic class mask
 * @request_pending_command: Command ID of pending request
 * @request_pending_interface_id: TDISP interface ID for pending request
 * @p2_flags: SEV_TIO_DEV_STATUS_P2_FLAG_xxx
 * @ide_stream_id: IDE stream IDs for traffic classes
 * @certs_digest: Certificate digest
 * @meas_digest: Measurement digest
 * @tdi_count: Total number of TDIs
 * @bound_tdi_count: Number of bound TDIs
 * @algos: SPDM algorithms in use
 */
#define SEV_TIO_DEV_STATUS_P1_FLAG_REQUEST_PENDING	BIT(0)
#define SEV_TIO_DEV_STATUS_P1_FLAG_REQUEST_PENDING_TDI	BIT(1)
#define SEV_TIO_DEV_STATUS_P2_FLAG_MEAS_DIGEST_VALID	BIT(0)
#define SEV_TIO_DEV_STATUS_P2_FLAG_NO_FW_UPDATE		BIT(1)

struct sev_tio_dev_status {
	u32 length;
	u8 ctx_state;
	u8 reserved1;
	u8 p1_flags;
	u8 certs_slot;
	u16 device_id;
	u8 segment_id;
	u8 tc_mask;
	u16 request_pending_command;
	u16 reserved2;
	struct sev_tio_iid request_pending_interface_id;
	u8 p2_flags;
	u8 reserved3[3];
	u8 ide_stream_id[8];
	u8 reserved4[8];
	u8 certs_digest[48];
	u8 meas_digest[48];
	u32 tdi_count;
	u32 bound_tdi_count;
	struct sev_tio_algos algos;
} __packed;

/**
 * struct sev_tio_tdi_info_data - TDI information written by TIO_TDI_INFO
 *
 * @length: Length of this structure
 * @interface_id: TDISP INTERFACE_ID
 * @p1_flags: SEV_TIO_TDI_INFO_P1_xxx, TDI status in bits 3:2
 * @p2_flags: SEV_TIO_TDI_INFO_P2_FLAG_xxx
 * @spdm_algos: SPDM algorithms in use, TIO_SPDM_ALGOS_xxx
 * @certs_digest: Certificates digest
 * @meas_digest: Measurements digest
 * @interface_report_digest: Interface report digest
 * @intf_report_counter: Interface report counter
 * @asid: ASID of the guest this device is assigned to
 * @tdi_id: Secure binding ID of the TDI
 */
#define SEV_TIO_TDI_INFO_P1_FLAG_MEAS_DIGEST_VALID	BIT(0)
#define SEV_TIO_TDI_INFO_P1_FLAG_MEAS_DIGEST_FRESH	BIT(1)
#define SEV_TIO_TDI_INFO_P1_TDI_STATUS_MASK		GENMASK(3, 2)
#define SEV_TIO_TDI_INFO_P2_FLAG_NO_FW_UPDATE		BIT(0)
#define SEV_TIO_TDI_INFO_P2_FLAG_CACHE_LINE_SIZE	BIT(1)
#define SEV_TIO_TDI_INFO_P2_FLAG_LOCK_MSIX		BIT(2)
#define SEV_TIO_TDI_INFO_P2_FLAG_BIND_P2P		BIT(3)
#define SEV_TIO_TDI_INFO_P2_FLAG_ALL_REQUEST_REDIRECT	BIT(4)

struct sev_tio_tdi_info_data {
	u32 length;
	struct sev_tio_iid interface_id;
	u32 p1_flags;
	u32 p2_flags;
	u64 spdm_algos;
	u8 certs_digest[48];
	u8 meas_digest[48];
	u8 interface_report_digest[48];
	u64 intf_report_counter;
	u32 asid;
	u8 reserved2[4];
	u64 tdi_id;
} __packed;

/* TDISP states as reported by TIO_TDI_STATUS */
enum sev_tio_tdisp_state {
	SEV_TIO_TDISP_CONFIG_UNLOCKED = 0,
	SEV_TIO_TDISP_CONFIG_LOCKED = 1,
	SEV_TIO_TDISP_RUN = 2,
	SEV_TIO_TDISP_ERROR = 3,
};

/**
 * struct sev_tio_status - TIO_STATUS command's info_paddr buffer
 *
 * @length: Length of this structure in bytes
 * @tio_en: Indicates that SNP_INIT_EX initialized the RMP for SEV-TIO
 * @tio_init_done: Indicates TIO_INIT has been invoked
 * @spdm_req_size_min: Minimum SPDM request buffer size in bytes
 * @spdm_req_size_max: Maximum SPDM request buffer size in bytes
 * @spdm_scratch_size_min: Minimum SPDM scratch buffer size in bytes
 * @spdm_scratch_size_max: Maximum SPDM scratch buffer size in bytes
 * @spdm_out_size_min: Minimum SPDM output buffer size in bytes
 * @spdm_out_size_max: Maximum for the SPDM output buffer size in bytes
 * @spdm_rsp_size_min: Minimum SPDM response buffer size in bytes
 * @spdm_rsp_size_max: Maximum SPDM response buffer size in bytes
 * @devctx_size: Size of a device context buffer in bytes
 * @tdictx_size: Size of a TDI context buffer in bytes
 * @tio_crypto_alg: TIO crypto algorithms supported
 */
struct sev_tio_status {
	u32 length;
	u32 tio_en	  :1,
	    tio_init_done :1,
	    reserved	  :30;
	u32 spdm_req_size_min;
	u32 spdm_req_size_max;
	u32 spdm_scratch_size_min;
	u32 spdm_scratch_size_max;
	u32 spdm_out_size_min;
	u32 spdm_out_size_max;
	u32 spdm_rsp_size_min;
	u32 spdm_rsp_size_max;
	u32 devctx_size;
	u32 tdictx_size;
	u32 tio_crypto_alg;
	u8 reserved2[12];
} __packed;

/* Describes a SEV-TIO host TSM, it is the driver data of the TSM device */
struct tio_host {
	struct sev_tio_status status;
};

#define tsm_dev_to_tio_host(tsmdev)	((struct tio_host *)dev_get_drvdata(&(tsmdev)->dev))

int sev_tio_init(struct sev_tio_status *t);
int sev_tio_save_output(struct tio_dsm_data *dev_data, u32 dobjid, u8 *type, void **data,
			size_t *len);
int sev_tio_continue(struct tio_dsm_data *dev_data);

int sev_tio_dev_create(struct tio_dsm_data *dev_data, u16 device_id, u16 root_port_id,
		       u8 segment_id);
int sev_tio_dev_connect(struct tio_dsm_data *dev_data, u8 tc_mask, u8 ids[8], u8 cert_slot);
int sev_tio_dev_disconnect(struct tio_dsm_data *dev_data, bool force);
int sev_tio_dev_reclaim(struct tio_dsm_data *dev_data);
int sev_tio_dev_measurements(struct tio_dsm_data *dev_data, const u8 nonce[32]);
int sev_tio_dev_certificates(struct tio_dsm_data *dev_data);
int sev_tio_dev_status(struct tio_dsm_data *dev_data, struct sev_tio_dev_status *status);
int sev_tio_ide_refresh(struct tio_dsm_data *dev_data);

int sev_tio_tdi_create(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data,
		       u16 dev_id, u8 rseg);
void sev_tio_tdi_reclaim(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data);
int sev_tio_tdi_bind(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data,
		     u32 guest_rid, u64 gctx_paddr, u32 asid, bool force_run,
		     bool all_request_redirect);
int sev_tio_tdi_unbind(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data,
		       bool force);
int sev_tio_tdi_report(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data);
int sev_tio_tdi_info(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data,
		     struct sev_tio_tdi_info_data *info);
int sev_tio_tdi_status(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data);
int sev_tio_tdi_status_fin(struct tio_dsm_data *dev_data, enum sev_tio_tdisp_state *state);
int sev_tio_guest_request(struct tio_dsm_data *dev_data, struct tio_tdi_data *tdi_data,
			  void *req, void *res);

int sev_tio_asid_fence_clear(struct sla_addr_t dev_ctx, u64 gctx_paddr, int *psp_ret);
int sev_tio_asid_fence_status(struct tio_dsm_data *dev_data, u32 asid, bool *fenced);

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

#define dsm_to_pdev(dsm)	((dsm)->tsm.base_tsm.pdev)

/*
 * Exported by sev-host-spdm.c (the attestation SPDM endpoints, the sev-host-spdm module)
 * to the TSM, it calls the TSM back via tio_dsm::ops.
 */
struct attestation_spdm_data;
struct attestation_spdm_ops;

void dsm_att_unlock(struct tio_dsm *dsm);
int dsm_att_lock(struct tio_dsm *dsm);
int dsm_att_put_certs(struct tio_dsm *dsm, struct attestation_spdm_data *data);
struct tio_dsm_att *dsm_att_create(struct tio_dsm *dsm, struct pci_dev *pdev,
				   const struct attestation_spdm_ops *ops, bool anonymous);
void dsm_att_destroy(struct tio_dsm_att **attp);
int dsm_att_register(struct tio_dsm *dsm);
void dsm_att_unregister(struct tio_dsm *dsm);
extern const struct attestation_spdm_ops dsm_att_objsvc_ops;

#endif	/* __PSP_SEV_TIO_H__ */
