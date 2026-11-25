/* SPDX-License-Identifier: ((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause) */
/*
 * Generated from Documentation/ctlv/specs/ctlv-attestation-spdm.yaml by
 * tools/ctlv/ctlv-regen.sh. Do not edit.
 */
/* CTLV-GEN uapi header */

/*
 * Constants of the ctlv-attestation-spdm CTLV family. Types and op IDs are complete; the message
 * format carrying them is in <ctlv/ctlv.h>.
 *
 * The inherited ctlv-attestation header is included here, so one include covers the whole effective
 * schema.
 */

#ifndef _UAPI_CTLV_CTLV_ATTESTATION_SPDM_GEN_H
#define _UAPI_CTLV_CTLV_ATTESTATION_SPDM_GEN_H

#include <ctlv/ctlv.h>
#include <ctlv/ctlv_attestation_gen.h>
#include <ctlv/ctlv_families_gen.h>

/* enum evidence-vendor-format, an extension point of ctlv-attestation */
enum _ctlv_attestation_spdm_evidence_vendor_format {
	/* Concatenated DER certificates, root first, without the SPDM wrapper. */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_CERT_CHAIN_DER = 1,
	/*
	 * Captured Version/Capabilities/Algorithms messages in exchange order. Partial transcript:
	 * no KEY_EXCHANGE or FINISH is implied by this format.
	 */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_VCA = 2,
	/*
	 * Ordered complete SPDM messages. Each entry is a little-endian u32 byte length, a u8
	 * direction (0 request, 1 response), three zero reserved bytes, then that many SPDM message
	 * bytes, with no inter-entry padding. The length excludes this eight-byte header and
	 * transport framing. This format alone does not assert that all signature inputs have been
	 * captured.
	 */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_TRANSCRIPT = 3,
	/* Common versioned SPDM bundle, defined in linux/attestation_spdm.h. */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_SPDM_BUNDLE = 4,
	/*
	 * Canonical GET_MEASUREMENTS request followed by its response. Verifiers must check
	 * signatures and nonce binding before acceptance.
	 */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_MEASUREMENTS = 5,
	/* Canonical TDISP interface report bytes. */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_INTERFACE_REPORT = 6,
	/* Trusted CCA RSI device binding, version 1. */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_CCA_BINDING = 7,
	/* Raw caller nonce, whose binding is checked against signed measurements. */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_NONCE = 8,
	/*
	 * AMD SEV-TIO device binding: the TIO_MSG_TDI_INFO_RSP structure that the PSP returned over
	 * the secure guest request channel, without its authentication tag. It holds the TDI state,
	 * the SPDM algorithms in use and the certificate, measurement and interface report digests.
	 */
	CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_SEV_TIO_BINDING = 9,
};

/* enum spdm-status */
enum _ctlv_attestation_spdm_spdm_status {
	/* Context exists; no authenticated connection yet. */
	CTLV_ATTESTATION_SPDM_SPDM_STATUS_PREPARED = 1,
	/* Firmware authenticated the selected identity; device use remains disabled. */
	CTLV_ATTESTATION_SPDM_SPDM_STATUS_AUTHENTICATED = 2,
	/* Userspace accepted the evidence and native device use is enabled. */
	CTLV_ATTESTATION_SPDM_SPDM_STATUS_ACCEPTED = 3,
	/* A native transition failed; restart if the backend can safely reset. */
	CTLV_ATTESTATION_SPDM_SPDM_STATUS_FAILED = 4,
	/* Discovery completed; firmware is paused before session authentication. */
	CTLV_ATTESTATION_SPDM_SPDM_STATUS_DISCOVERED = 5,
};

/* device-info */
/* Bit N says the provider supports certificate slot address N. Fixed. */
#define CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_SUPPORTED_SLOTS \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00010000, 1)
/* Whether certificate discovery before authentication is supported. */
#define CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_PRE_AUTH_DISCOVERY \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00010000, 2)
/* 0 host authentication, 1 guest device attestation, 2 VMM object service. */
#define CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_ROLE \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00010000, 3)
/* Container contract revision; sections can extend without changing CTLV. */
#define CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_BUNDLE_VERSION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00010000, 4)
/* Fixed individual-object addresses supported by this provider. */
#define CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_SUPPORTED_OBJECTS \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00010000, 5)

/* spdm-state */
/* Changes with each connection-changing operation, including failures. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00020000, 1)
/* Whether native authentication and device activation have completed. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_STATE \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00020000, 2)
/* Authenticated identity, or the VDEVICE's PDEV-selected identity. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SELECTED_SLOT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00020000, 3)
/*
 * Bit N says captured object N is readable. Discovery captures before authentication are explicitly
 * unbound. Zero is valid.
 */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_AVAILABLE_OBJECTS \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00020000, 4)
/* Absent means unknown; a present zero means discovery found no slots. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_POPULATED_SLOTS \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00020000, 5)
/* One per populated slot, when discovery information is available. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00020000, 6)

/* spdm-state.slots */
/* Certificate slot address, independently of request ordering. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_ID \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00021000, 1)
/* Certificate chain digest from DIGESTS, using the negotiated SPDM base hash. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_DIGEST \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00021000, 2)
/*
 * The following three fields are present together only when DIGESTS returned multi-key information.
 * They are absent for single-key 1.2.
 */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_KEY_PAIR_ID \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00021000, 3)
/* CertificateInfo from DIGESTS. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_CERTIFICATE_INFO \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00021000, 4)
/* KeyUsageMask from DIGESTS; bit 0 permits KEY_EXCHANGE use. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_KEY_USAGE \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00021000, 5)

/* evidence-parameters */
/* Connection or lock generation this collection belongs to. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_PARAMETERS_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00030000, 1)
/* Guest measurement-signing slot; host must omit it. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_PARAMETERS_SLOT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00030000, 2)
/* Selected public-key digest, when supported by the backend. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_PARAMETERS_PUBLIC_KEY_DIGEST \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00030000, 3)

/* evidence-details */
/* Connection or lock generation of the delivered bundle. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_DETAILS_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00040000, 1)
/* Present only when this bundle can be accepted for device activation. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_DETAILS_RECEIPT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x00040000, 2)

/* spdm-start reply */
/* Current SPDM state. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_START_SPDM \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0010000, 1)

/* spdm-get request */
/* Omit for metadata only. One captured chain, without an acceptance receipt. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80020000, 1)
/*
 * Read one existing object. Mutually exclusive with certificate. Host/guest endpoints read their
 * current evidence cache. On a VMM VDEVICE endpoint, measurement/report reads refresh the requested
 * object.
 */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80020000, 2)

/* spdm-get certificate */
/* Reject a request from another connection attempt with ESTALE. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80021000, 1)
/* Certificate slot to read, independently of the selected session slot. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_SLOT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80021000, 2)
/* Output buffer for the captured chain, with no SPDM wrapper. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_DATA \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80021000, 3)

/* spdm-get object */
/* Reject lookups from an old connection or lock. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80022000, 1)
/*
 * 0..7 certificates, 8 transcript, 9 measurements, 10 report, 11 trusted native bindings, 12 caller
 * nonce.
 */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_ID \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80022000, 2)
/* Output buffer; only the reported length is part of the object. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_DATA \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80022000, 3)
/* VMM measurement reads only; default is the PDEV-selected identity. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_SLOT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80022000, 4)
/* VMM measurement reads require the guest's 32-byte nonce. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_NONCE \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80022000, 5)
/* VMM measurements only: 0 hashes (default), 1 raw values. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RAW_MEASUREMENTS \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80022000, 6)

/* spdm-get reply */
/* Current SPDM state. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_SPDM \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0020000, 1)
/* Present when a certificate was requested and copied successfully. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0020000, 2)
/* Present only for an object request. Never issues an acceptance receipt. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0020000, 3)

/* spdm-get certificate-result */
/* Slot whose captured chain was copied. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT_SLOT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0021000, 1)
/* Certificate chain layout, currently cert-chain-der. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT_VENDOR_FORMAT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0021000, 2)
/* Bytes copied, not the allocated capacity. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT_LENGTH \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0021000, 3)

/* spdm-get object-result */
/* Requested individual object address. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT_ID \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0022000, 1)
/* Canonical payload format. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT_VENDOR_FORMAT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0022000, 2)
/* Bytes copied. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT_LENGTH \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0022000, 3)

/* spdm-authenticate request */
/* Generation previously returned by spdm-get or spdm-start. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80030000, 1)
/* Certificate slot used for this connection. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_SLOT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80030000, 2)

/* spdm-authenticate reply */
/* Updated SPDM state. */
#define CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_SPDM \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0030000, 1)

/* evidence-accept request */
/* Generation returned with the evidence receipt. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_DEVICE_GENERATION \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80040000, 1)
/* Receipt returned by evidence-get for the complete immutable bundle. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_RECEIPT \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0x80040000, 2)

/* evidence-accept reply */
/* Updated SPDM state. */
#define CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_SPDM \
	CTLV_TYPE(CTLV_FAMILY_ATTESTATION_SPDM, 0xc0040000, 1)

/* ops */
#define CTLV_ATTESTATION_SPDM_OP_SPDM_START CTLV_OP(CTLV_FAMILY_ATTESTATION_SPDM, 1)
#define CTLV_ATTESTATION_SPDM_OP_SPDM_GET CTLV_OP(CTLV_FAMILY_ATTESTATION_SPDM, 2)
#define CTLV_ATTESTATION_SPDM_OP_SPDM_AUTHENTICATE CTLV_OP(CTLV_FAMILY_ATTESTATION_SPDM, 3)
#define CTLV_ATTESTATION_SPDM_OP_EVIDENCE_ACCEPT CTLV_OP(CTLV_FAMILY_ATTESTATION_SPDM, 4)

#endif /* _UAPI_CTLV_CTLV_ATTESTATION_SPDM_GEN_H */
