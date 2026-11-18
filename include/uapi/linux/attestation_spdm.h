/* SPDX-License-Identifier: ((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause) */
#ifndef _UAPI_LINUX_ATTESTATION_SPDM_H
#define _UAPI_LINUX_ATTESTATION_SPDM_H

#include <linux/types.h>

/* Common container; payloads remain canonical SPDM/TDISP/X.509 bytes. */
#define ATTESTATION_SPDM_BUNDLE_MAGIC 0x4d445053 /* "SPDM" */
#define ATTESTATION_SPDM_BUNDLE_VERSION 1
#define ATTESTATION_SPDM_ROLE_HOST 0
#define ATTESTATION_SPDM_ROLE_GUEST 1
/* VMM object collection; neither authenticates nor accepts device use. */
#define ATTESTATION_SPDM_ROLE_OBJECT_SERVICE 2

#define ATTESTATION_SPDM_BUNDLE_TRANSCRIPT_COMPLETE (1U << 0)
/* Session authentication, not verification of each measurement signature. */
#define ATTESTATION_SPDM_BUNDLE_FIRMWARE_AUTHENTICATED (1U << 1)

/* Unknown required sections or flags prevent acceptance by a verifier. */
#define ATTESTATION_SPDM_SECTION_REQUIRED (1U << 0)

#define ATTESTATION_SPDM_OBJECT_TRANSCRIPT 8
#define ATTESTATION_SPDM_OBJECT_MEASUREMENTS 9
#define ATTESTATION_SPDM_OBJECT_REPORT 10
#define ATTESTATION_SPDM_OBJECT_BINDING 11
#define ATTESTATION_SPDM_OBJECT_NONCE 12

/* All integers are little endian; header_length permits future header fields. */
struct attestation_spdm_bundle_header {
	__le32 magic;
	__le16 version;
	__le16 header_length;
	__le64 total_length;
	__le64 device_generation;
	__le64 reserved; /* Written as zero; readers ignore this field. */
	__le32 role;
	__le32 flags;
	__le32 selected_slot;
	__le32 section_count;
};

/*
 * Followed by length payload bytes and zero padding to an eight-byte boundary.
 * type is an individual object address (0..7 for certificate slots). format is
 * a ctlv-attestation-spdm evidence-vendor-format value. A type occurs at most
 * once. The signature/digest rules belong to the payload's protocol, not to
 * the container. No signature over this header or section headers is implied.
 */
struct attestation_spdm_bundle_section {
	__le32 type;
	__le32 format;
	__le32 flags;
	__le32 reserved;
	__le64 length;
};

/* CCA binding v1: RSI state and digests, obtained over the trusted interface. */
struct attestation_spdm_cca_binding {
	__le32 version;
	__le32 length;
	__le64 vdev_id;
	__le64 hash_algorithm; /* linux/hash_info.h, not the RSI encoding */
	__le64 state;
	__le64 lock_sequence;
	__le64 measurement_sequence;
	__le64 report_sequence;
	__le64 identity_slot;
	__u8 protocol_digest[64];
	__u8 identity_digest[64];
	__u8 public_key_digest[64];
	__u8 measurement_digest[64];
	__u8 report_digest[64];
};

#endif /* _UAPI_LINUX_ATTESTATION_SPDM_H */
