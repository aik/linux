/* SPDX-License-Identifier: ((GPL-2.0 WITH Linux-syscall-note) OR BSD-3-Clause) */
/*
 * Generated from Documentation/ctlv/specs/ctlv-attestation-spdm.yaml by
 * tools/ctlv/ctlv-regen.sh. Do not edit.
 */
/* CTLV-GEN kernel header */

/* Kernel metadata and family API of the ctlv-attestation-spdm CTLV family. */

#ifndef _LINUX_CTLV_ATTESTATION_SPDM_GEN_H
#define _LINUX_CTLV_ATTESTATION_SPDM_GEN_H

#include <linux/ctlv_family.h>
#include <linux/err.h>
#include <linux/errno.h>

#include <uapi/ctlv/ctlv_attestation_spdm_gen.h>

#include "ctlv_attestation_gen.h"

/* Ops this family declares, in declaration order. */
extern const struct ctlv_op_schema ctlv_attestation_spdm_op_schemas[];

extern const struct ctlv_family_schema ctlv_attestation_spdm_schema;

/* Implemented by this family, one per action and query it declares. */
int ctlv_attestation_spdm_spdm_start_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
					    const struct ctlv_cursor *request,
					    struct ctlv_cursor *reply);
int ctlv_attestation_spdm_spdm_get_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
					  const struct ctlv_cursor *request,
					  struct ctlv_cursor *reply);
int ctlv_attestation_spdm_spdm_authenticate_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						   const struct ctlv_cursor *request,
						   struct ctlv_cursor *reply);
int ctlv_attestation_spdm_evidence_accept_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						 const struct ctlv_cursor *request,
						 struct ctlv_cursor *reply);

/* device-info of ctlv-attestation: fill callback. */
int ctlv_attestation_spdm_device_info_fill(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
					   const struct ctlv_cursor *request,
					   struct ctlv_cursor *record);

/* evidence-parameters of ctlv-attestation: fill callback. */
int ctlv_attestation_spdm_evidence_parameters_fill(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						   const struct ctlv_cursor *request,
						   struct ctlv_cursor *record);

/* evidence-details of ctlv-attestation: fill callback. */
int ctlv_attestation_spdm_evidence_details_fill(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						const struct ctlv_cursor *request,
						struct ctlv_cursor *record);

extern const struct ctlv_family ctlv_attestation_spdm_family;

#ifndef _CTLV_GENERATED_METADATA_ONLY

/* Reading a validated message. A blob has a resolver instead of a getter. */
/* Connection or lock generation this collection belongs to. */
CTLV_IN_REF(ctlv_attestation_spdm_evidence_parameters_device_generation,
	    CTLV_ATTESTATION_SPDM_T_EVIDENCE_PARAMETERS_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_evidence_parameters_device_generation)
CTLV_IN_U64(ctlv_attestation_spdm_evidence_parameters_device_generation)
/* Guest measurement-signing slot; host must omit it. */
CTLV_IN_REF(ctlv_attestation_spdm_evidence_parameters_slot,
	    CTLV_ATTESTATION_SPDM_T_EVIDENCE_PARAMETERS_SLOT, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_evidence_parameters_slot)
CTLV_IN_U64(ctlv_attestation_spdm_evidence_parameters_slot)
/* Selected public-key digest, when supported by the backend. */
CTLV_IN_REF(ctlv_attestation_spdm_evidence_parameters_public_key_digest,
	    CTLV_ATTESTATION_SPDM_T_EVIDENCE_PARAMETERS_PUBLIC_KEY_DIGEST, CTLV_SCHEMA_BINARY)
CTLV_IN_HAS(ctlv_attestation_spdm_evidence_parameters_public_key_digest)
CTLV_IN_BINARY(ctlv_attestation_spdm_evidence_parameters_public_key_digest)
/* Omit for metadata only. One captured chain, without an acceptance receipt. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_certificate,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE, CTLV_SCHEMA_RECORD)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_certificate)
CTLV_IN_RECORD(ctlv_attestation_spdm_spdm_get_certificate)
/* Reject a request from another connection attempt with ESTALE. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_certificate_device_generation,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_certificate_device_generation)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_get_certificate_device_generation)
/* Certificate slot to read, independently of the selected session slot. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_certificate_slot,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_SLOT, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_certificate_slot)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_get_certificate_slot)
/* Output buffer for the captured chain, with no SPDM wrapper. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_certificate_data,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_DATA, CTLV_SCHEMA_BLOB)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_certificate_data)
CTLV_IN_BLOB(ctlv_attestation_spdm_spdm_get_certificate_data)
/*
 * Read one existing object. Mutually exclusive with certificate. Host/guest endpoints read their
 * current evidence cache. On a VMM VDEVICE endpoint, measurement/report reads refresh the requested
 * object.
 */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object, CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT,
	    CTLV_SCHEMA_RECORD)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object)
CTLV_IN_RECORD(ctlv_attestation_spdm_spdm_get_object)
/* Reject lookups from an old connection or lock. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object_device_generation,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object_device_generation)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_get_object_device_generation)
/*
 * 0..7 certificates, 8 transcript, 9 measurements, 10 report, 11 trusted native bindings, 12 caller
 * nonce.
 */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object_id, CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_ID,
	    CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object_id)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_get_object_id)
/* Output buffer; only the reported length is part of the object. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object_data,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_DATA, CTLV_SCHEMA_BLOB)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object_data)
CTLV_IN_BLOB(ctlv_attestation_spdm_spdm_get_object_data)
/* VMM measurement reads only; default is the PDEV-selected identity. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object_slot,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_SLOT, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object_slot)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_get_object_slot)
/* VMM measurement reads require the guest's 32-byte nonce. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object_nonce,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_NONCE, CTLV_SCHEMA_BINARY)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object_nonce)
CTLV_IN_BINARY(ctlv_attestation_spdm_spdm_get_object_nonce)
/* VMM measurements only: 0 hashes (default), 1 raw values. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_get_object_raw_measurements,
	    CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RAW_MEASUREMENTS, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_get_object_raw_measurements)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_get_object_raw_measurements)
/* Generation previously returned by spdm-get or spdm-start. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_authenticate_device_generation,
	    CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_authenticate_device_generation)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_authenticate_device_generation)
/* Certificate slot used for this connection. */
CTLV_IN_REF(ctlv_attestation_spdm_spdm_authenticate_slot,
	    CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_SLOT, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_spdm_authenticate_slot)
CTLV_IN_U64(ctlv_attestation_spdm_spdm_authenticate_slot)
/* Generation returned with the evidence receipt. */
CTLV_IN_REF(ctlv_attestation_spdm_evidence_accept_device_generation,
	    CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
CTLV_IN_HAS(ctlv_attestation_spdm_evidence_accept_device_generation)
CTLV_IN_U64(ctlv_attestation_spdm_evidence_accept_device_generation)
/* Receipt returned by evidence-get for the complete immutable bundle. */
CTLV_IN_REF(ctlv_attestation_spdm_evidence_accept_receipt,
	    CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_RECEIPT, CTLV_SCHEMA_BINARY)
CTLV_IN_HAS(ctlv_attestation_spdm_evidence_accept_receipt)
CTLV_IN_BINARY(ctlv_attestation_spdm_evidence_accept_receipt)

/* Writing a reply. An append is atomic; a record ends with ctlv_record_end(). */
/* Bit N says the provider supports certificate slot address N. Fixed. */
CTLV_PUT_U64(ctlv_attestation_spdm_device_info_supported_slots,
	     CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_SUPPORTED_SLOTS, CTLV_SCHEMA_UINT)
/* Whether certificate discovery before authentication is supported. */
CTLV_PUT_U64(ctlv_attestation_spdm_device_info_pre_auth_discovery,
	     CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_PRE_AUTH_DISCOVERY, CTLV_SCHEMA_UINT)
/* 0 host authentication, 1 guest device attestation, 2 VMM object service. */
CTLV_PUT_U64(ctlv_attestation_spdm_device_info_role, CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_ROLE,
	     CTLV_SCHEMA_UINT)
/* Container contract revision; sections can extend without changing CTLV. */
CTLV_PUT_U64(ctlv_attestation_spdm_device_info_bundle_version,
	     CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_BUNDLE_VERSION, CTLV_SCHEMA_UINT)
/* Fixed individual-object addresses supported by this provider. */
CTLV_PUT_U64(ctlv_attestation_spdm_device_info_supported_objects,
	     CTLV_ATTESTATION_SPDM_T_DEVICE_INFO_SUPPORTED_OBJECTS, CTLV_SCHEMA_UINT)
/* Connection or lock generation of the delivered bundle. */
CTLV_PUT_U64(ctlv_attestation_spdm_evidence_details_device_generation,
	     CTLV_ATTESTATION_SPDM_T_EVIDENCE_DETAILS_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
/* Present only when this bundle can be accepted for device activation. */
CTLV_PUT_BINARY(ctlv_attestation_spdm_evidence_details_receipt,
		CTLV_ATTESTATION_SPDM_T_EVIDENCE_DETAILS_RECEIPT, CTLV_SCHEMA_BINARY)
/* Current SPDM state. */
CTLV_RECORD_START(ctlv_attestation_spdm_spdm_start_spdm, CTLV_ATTESTATION_SPDM_T_SPDM_START_SPDM,
		  CTLV_SCHEMA_RECORD)
/* Changes with each connection-changing operation, including failures. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_device_generation,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_DEVICE_GENERATION, CTLV_SCHEMA_UINT)
/* Whether native authentication and device activation have completed. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_state, CTLV_ATTESTATION_SPDM_T_SPDM_STATE_STATE,
	     CTLV_SCHEMA_ENUM)
/* Authenticated identity, or the VDEVICE's PDEV-selected identity. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_selected_slot,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SELECTED_SLOT, CTLV_SCHEMA_UINT)
/*
 * Bit N says captured object N is readable. Discovery captures before authentication are explicitly
 * unbound. Zero is valid.
 */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_available_objects,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_AVAILABLE_OBJECTS, CTLV_SCHEMA_UINT)
/* Absent means unknown; a present zero means discovery found no slots. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_populated_slots,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_POPULATED_SLOTS, CTLV_SCHEMA_UINT)
/* One per populated slot, when discovery information is available. */
CTLV_RECORD_START(ctlv_attestation_spdm_spdm_state_slots, CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS,
		  CTLV_SCHEMA_RECORD)
/* Certificate slot address, independently of request ordering. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_slots_id, CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_ID,
	     CTLV_SCHEMA_UINT)
/* Certificate chain digest from DIGESTS, using the negotiated SPDM base hash. */
CTLV_PUT_BINARY(ctlv_attestation_spdm_spdm_state_slots_digest,
		CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_DIGEST, CTLV_SCHEMA_BINARY)
/*
 * The following three fields are present together only when DIGESTS returned multi-key information.
 * They are absent for single-key 1.2.
 */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_slots_key_pair_id,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_KEY_PAIR_ID, CTLV_SCHEMA_UINT)
/* CertificateInfo from DIGESTS. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_slots_certificate_info,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_CERTIFICATE_INFO, CTLV_SCHEMA_UINT)
/* KeyUsageMask from DIGESTS; bit 0 permits KEY_EXCHANGE use. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_state_slots_key_usage,
	     CTLV_ATTESTATION_SPDM_T_SPDM_STATE_SLOTS_KEY_USAGE, CTLV_SCHEMA_UINT)
/* Current SPDM state. */
CTLV_RECORD_START(ctlv_attestation_spdm_spdm_get_spdm, CTLV_ATTESTATION_SPDM_T_SPDM_GET_SPDM,
		  CTLV_SCHEMA_RECORD)
/* Present when a certificate was requested and copied successfully. */
CTLV_RECORD_START(ctlv_attestation_spdm_spdm_get_certificate_result,
		  CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT, CTLV_SCHEMA_RECORD)
/* Slot whose captured chain was copied. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_get_certificate_result_slot,
	     CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT_SLOT, CTLV_SCHEMA_UINT)
/* Certificate chain layout, currently cert-chain-der. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_get_certificate_result_vendor_format,
	     CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT_VENDOR_FORMAT, CTLV_SCHEMA_ENUM)
/* Bytes copied, not the allocated capacity. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_get_certificate_result_length,
	     CTLV_ATTESTATION_SPDM_T_SPDM_GET_CERTIFICATE_RESULT_LENGTH, CTLV_SCHEMA_UINT)
/* Present only for an object request. Never issues an acceptance receipt. */
CTLV_RECORD_START(ctlv_attestation_spdm_spdm_get_object_result,
		  CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT, CTLV_SCHEMA_RECORD)
/* Requested individual object address. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_get_object_result_id,
	     CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT_ID, CTLV_SCHEMA_UINT)
/* Canonical payload format. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_get_object_result_vendor_format,
	     CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT_VENDOR_FORMAT, CTLV_SCHEMA_ENUM)
/* Bytes copied. */
CTLV_PUT_U64(ctlv_attestation_spdm_spdm_get_object_result_length,
	     CTLV_ATTESTATION_SPDM_T_SPDM_GET_OBJECT_RESULT_LENGTH, CTLV_SCHEMA_UINT)
/* Updated SPDM state. */
CTLV_RECORD_START(ctlv_attestation_spdm_spdm_authenticate_spdm,
		  CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_SPDM, CTLV_SCHEMA_RECORD)
/* Updated SPDM state. */
CTLV_RECORD_START(ctlv_attestation_spdm_evidence_accept_spdm,
		  CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_SPDM, CTLV_SCHEMA_RECORD)
#endif /* _CTLV_GENERATED_METADATA_ONLY */

#endif /* _LINUX_CTLV_ATTESTATION_SPDM_GEN_H */
