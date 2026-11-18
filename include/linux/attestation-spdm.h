/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _LINUX_ATTESTATION_SPDM_H
#define _LINUX_ATTESTATION_SPDM_H

#include <linux/attestation.h>
#include <uapi/linux/attestation_spdm.h>

#define ATTESTATION_SPDM_SLOTS 8
#define ATTESTATION_SPDM_TRANSCRIPT ATTESTATION_SPDM_SLOTS
#define ATTESTATION_SPDM_KEY_EX_USE BIT(0)
#define ATTESTATION_SPDM_OBJECTS 13
#define ATTESTATION_SPDM_MEASUREMENTS ATTESTATION_SPDM_OBJECT_MEASUREMENTS
#define ATTESTATION_SPDM_REPORT ATTESTATION_SPDM_OBJECT_REPORT
#define ATTESTATION_SPDM_BINDING ATTESTATION_SPDM_OBJECT_BINDING
#define ATTESTATION_SPDM_NONCE ATTESTATION_SPDM_OBJECT_NONCE

struct attestation_spdm_snapshot;

/* A VMM request; collect_objects() must not retain this pointer. */
struct attestation_spdm_collection {
	u16 objects;
	unsigned int slot;
	bool raw_measurements;
	bool has_nonce;
	u8 nonce[32];
};

struct attestation_spdm;

enum attestation_spdm_transcript_format {
	ATTESTATION_SPDM_TRANSCRIPT_VCA,
	ATTESTATION_SPDM_TRANSCRIPT_MESSAGES,
};

/* DIGESTS data. key_info is false when the multi-key fields were absent. */
struct attestation_spdm_slot {
	u8 digest[64];
	u8 digest_length;
	bool key_info;
	u8 key_pair_id;
	u8 certificate_info;
	u16 key_usage;
};

/*
 * Retained discovery and authentication metadata. Fixed slot-address support, discovered slot
 * population, readable objects and authenticated chains are distinct sets.
 * has_slots distinguishes unknown population from a known zero value.
 * transcript_complete means all inputs to verify session authentication were
 * captured; it is not a verifier's trust decision. Raw VCA is always partial.
 */
struct attestation_spdm_info {
	bool has_slots;
	u8 populated_slots;
	struct attestation_spdm_slot slots[ATTESTATION_SPDM_SLOTS];
	u16 available_objects;
	u8 authenticated_slots;
	enum attestation_spdm_transcript_format transcript_format;
	bool transcript_complete;
};

/* Objects and metadata owned by attestation, including unpublished results. */
struct attestation_spdm_data {
	struct attestation_spdm_info info;
	struct {
		void *data;
		size_t length;
	} objects[ATTESTATION_SPDM_OBJECTS];
};

/*
 * Operations run under spdm->att.lock. Backends take their device locks.
 * Return EAGAIN only before starting device operations or changing state;
 * the core preserves the generation, cached objects and receipt.
 * Map firmware errors after starting an operation to another errno.
 * prepare_restart() discards the previous attempt when spdm-start is repeated.
 * It may also return EBUSY unchanged when active users or stream resources
 * require disconnect. Other errors invalidate the old attempt.
 *
 * Results are zero-initialized, owned by attestation and published on success.
 * Supply captured objects with the object helpers and discovery
 * metadata in data->info. Leave information firmware lacks unknown.
 * start() is optional; with pre_auth_discovery it pauses before KEY_EXCHANGE.
 * authenticate() authenticates the selected identity without enabling use.
 * collect() fetches and verifies guest objects and rechecks the device state
 * before returning. accept() rechecks the device association and enables use.
 * collect_objects() serves VMM requests without authenticating or enabling use.
 * Unregister waits for ongoing commands; no callback runs after it returns.
 */
struct attestation_spdm_ops {
	unsigned int role;
	u16 supported_objects;
	u32 binding_format;
	u8 supported_slots;
	bool pre_auth_discovery;
	int (*start)(struct attestation_spdm *spdm,
		     struct attestation_spdm_data *data);
	int (*prepare_restart)(struct attestation_spdm *spdm, bool acceptance_started);
	int (*authenticate)(struct attestation_spdm *spdm, unsigned int slot,
			    struct attestation_spdm_data *data);
	int (*collect)(struct attestation_spdm *spdm, unsigned int slot,
		       const u8 *nonce, size_t nonce_length,
		       const u8 *key_digest, size_t key_digest_length,
		       struct attestation_spdm_data *data);
	int (*collect_objects)(struct attestation_spdm *spdm,
			       const struct attestation_spdm_collection *request,
			       struct attestation_spdm_data *data);
	int (*accept)(struct attestation_spdm *spdm);
};

/* Embed first; mutable fields are protected by att.lock. */
struct attestation_spdm {
	struct attestation_dev att;
	const struct attestation_spdm_ops *ops;
	struct attestation_spdm_data data;
	u64 generation;
	struct attestation_spdm_snapshot *snapshot;
	unsigned int state;
	unsigned int slot;
	/* start() succeeded; discovery may still be unsupported. */
	bool started;
	bool discovery_complete;
	bool receipt_valid;
	bool acceptance_started;
	u8 receipt[32];
};

struct attestation_spdm *
_attestation_spdm_alloc(struct device *parent,
			const struct attestation_spdm_ops *ops, size_t size,
			size_t offset);
#define attestation_spdm_alloc(parent, ops, type, member)           \
	((type *)_attestation_spdm_alloc(parent, ops, sizeof(type), \
					 offsetof(type, member)))

/* Wait for ongoing commands and free cached evidence before backend cleanup. */
void attestation_spdm_unregister(struct attestation_spdm *spdm);
/*
 * First prevent conflicting device operations. Release device-operation locks
 * before invalidating evidence: this function takes spdm->att.lock.
 */
void attestation_spdm_invalidate(struct attestation_spdm *spdm);
/* Borrow an object from the current bundle under att.lock; never collects. */
const void *attestation_spdm_snapshot_object(struct attestation_spdm *spdm,
					  unsigned int id, size_t *length);

/* Result helpers; set/append copy bytes and attestation releases the storage. */
int attestation_spdm_object_set(struct attestation_spdm_data *data,
				unsigned int id, const void *buffer, size_t length);
int attestation_spdm_object_append(struct attestation_spdm_data *data,
				   unsigned int id, const void *buffer, size_t length);
const void *attestation_spdm_object(const struct attestation_spdm_data *data,
				   unsigned int id, size_t *length);
void attestation_spdm_data_clear(struct attestation_spdm_data *data);

#endif /* _LINUX_ATTESTATION_SPDM_H */
