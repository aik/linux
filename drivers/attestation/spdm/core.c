// SPDX-License-Identifier: GPL-2.0-only
#include <crypto/utils.h>
#include <linux/attestation-spdm.h>
#include <linux/cleanup.h>
#include <linux/module.h>
#include <linux/random.h>
#include <linux/slab.h>
#include <linux/sizes.h>

#include "ctlv_attestation_spdm_gen.h"

static_assert(sizeof(struct attestation_spdm_bundle_header) == 48);
static_assert(sizeof(struct attestation_spdm_bundle_section) == 24);

#define SPDM_PREPARED CTLV_ATTESTATION_SPDM_SPDM_STATUS_PREPARED
#define SPDM_AUTHENTICATED CTLV_ATTESTATION_SPDM_SPDM_STATUS_AUTHENTICATED
#define SPDM_ACCEPTED CTLV_ATTESTATION_SPDM_SPDM_STATUS_ACCEPTED
#define SPDM_FAILED CTLV_ATTESTATION_SPDM_SPDM_STATUS_FAILED
#define SPDM_DISCOVERED CTLV_ATTESTATION_SPDM_SPDM_STATUS_DISCOVERED

static const struct attestation_evidence_format spdm_certificate_format = {
	.vendor = true,
	.value = CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_CERT_CHAIN_DER,
};

static const struct attestation_evidence_format spdm_transcript_formats[] = {
	[ATTESTATION_SPDM_TRANSCRIPT_VCA] = {
		.vendor = true,
		.value = CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_VCA,
	},
	[ATTESTATION_SPDM_TRANSCRIPT_MESSAGES] = {
		.vendor = true,
		.value = CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_TRANSCRIPT,
	},
};

static const struct attestation_evidence_format spdm_bundle_format = {
	.vendor = true,
	.value = CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_SPDM_BUNDLE,
};

/* Individual objects are spdm-get addresses, not evidence-get output IDs. */
static const struct attestation_evidence_supported_object spdm_objects[] = {
	{
		.evidence_class = ATTESTATION_EVIDENCE_BUNDLE,
		.formats = &spdm_bundle_format,
		.formats_count = 1,
		.max_length = SZ_64M,
	},
};

static const struct attestation_evidence_challenge_length spdm_nonce_length = {
	.min = 32,
	.max = 32,
};

static const struct attestation_evidence_supported_object spdm_guest_objects[] = {
	{
		.evidence_class = ATTESTATION_EVIDENCE_BUNDLE,
		.formats = &spdm_bundle_format,
		.formats_count = 1,
		.challenge_lengths = &spdm_nonce_length,
		.challenge_lengths_count = 1,
		.max_length = SZ_64M,
	},
};

static const struct attestation_evidence_caps spdm_caps = {
	.objects = spdm_objects,
	.objects_count = ARRAY_SIZE(spdm_objects),
};

static const struct attestation_evidence_caps spdm_guest_caps = {
	.objects = spdm_guest_objects,
	.objects_count = ARRAY_SIZE(spdm_guest_objects),
};

struct attestation_spdm_snapshot {
	void *bundle;
	size_t length;
	u16 objects;
	struct {
		size_t offset;
		size_t length;
		u32 format;
	} object[ATTESTATION_SPDM_OBJECTS];
};

void attestation_spdm_data_clear(struct attestation_spdm_data *data)
{
	unsigned int id;

	for (id = 0; id < ATTESTATION_SPDM_OBJECTS; id++)
		kvfree(data->objects[id].data);

	memset(data, 0, sizeof(*data));
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_data_clear, "ATTESTATION");

int attestation_spdm_object_set(struct attestation_spdm_data *data, unsigned int id,
				const void *buffer, size_t length)
{
	gfp_t gfp;
	void *copy;

	if (id >= ATTESTATION_SPDM_OBJECTS || !length)
		return -EINVAL;

	if (length > SZ_16M)
		return -E2BIG;

	if (id <= ATTESTATION_SPDM_TRANSCRIPT)
		gfp = GFP_KERNEL;
	else
		gfp = GFP_KERNEL_ACCOUNT;

	copy = kvmemdup(buffer, length, gfp);
	if (!copy)
		return -ENOMEM;

	kvfree(data->objects[id].data);
	data->objects[id].data = copy;
	data->objects[id].length = length;
	data->info.available_objects |= BIT(id);

	return 0;
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_object_set, "ATTESTATION");

int attestation_spdm_object_append(struct attestation_spdm_data *data, unsigned int id,
				   const void *buffer, size_t length)
{
	size_t old_length;
	gfp_t gfp;
	void *copy;

	if (id >= ATTESTATION_SPDM_OBJECTS)
		return -EINVAL;

	old_length = data->objects[id].length;
	if (length > SZ_16M || old_length > SZ_16M - length)
		return -E2BIG;

	if (!length)
		return 0;

	if (id <= ATTESTATION_SPDM_TRANSCRIPT)
		gfp = GFP_KERNEL;
	else
		gfp = GFP_KERNEL_ACCOUNT;

	copy = kvrealloc(data->objects[id].data, old_length + length, gfp);
	if (!copy)
		return -ENOMEM;

	memcpy(copy + old_length, buffer, length);
	data->objects[id].data = copy;
	data->objects[id].length = old_length + length;
	data->info.available_objects |= BIT(id);

	return 0;
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_object_append, "ATTESTATION");

const void *attestation_spdm_object(const struct attestation_spdm_data *data, unsigned int id,
				    size_t *length)
{
	if (id >= ATTESTATION_SPDM_OBJECTS || !data->objects[id].length)
		return ERR_PTR(-ENODATA);

	*length = data->objects[id].length;

	return data->objects[id].data;
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_object, "ATTESTATION");

static void spdm_data_free(struct attestation_spdm_data *data)
{
	if (!data)
		return;

	attestation_spdm_data_clear(data);
	kfree(data);
}

DEFINE_FREE(spdm_data, struct attestation_spdm_data *, spdm_data_free(_T));

static void spdm_collection_clear(struct attestation_spdm *spdm)
{
	unsigned int id;

	for (id = ATTESTATION_SPDM_MEASUREMENTS; id < ATTESTATION_SPDM_OBJECTS; id++) {
		kvfree(spdm->data.objects[id].data);
		spdm->data.objects[id].data = NULL;
		spdm->data.objects[id].length = 0;
		spdm->data.info.available_objects &= ~BIT(id);
	}
}

static void spdm_data_publish(struct attestation_spdm *spdm, struct attestation_spdm_data *data)
{
	attestation_spdm_data_clear(&spdm->data);
	spdm->data = *data;
	memset(data, 0, sizeof(*data));
}

static u16 spdm_supported_objects(const struct attestation_spdm *spdm)
{
	if (spdm->ops->supported_objects)
		return spdm->ops->supported_objects;

	return spdm->ops->supported_slots | BIT(ATTESTATION_SPDM_TRANSCRIPT);
}

static void spdm_snapshot_clear(struct attestation_spdm *spdm)
{
	if (spdm->snapshot) {
		kvfree(spdm->snapshot->bundle);
		kfree(spdm->snapshot);
		spdm->snapshot = NULL;
	}

	spdm->receipt_valid = false;
}

const void *attestation_spdm_snapshot_object(struct attestation_spdm *spdm, unsigned int id,
					     size_t *length)
{
	struct attestation_spdm_snapshot *snapshot = spdm->snapshot;

	lockdep_assert_held(&spdm->att.lock);

	if (!snapshot || id >= ATTESTATION_SPDM_OBJECTS || !(snapshot->objects & BIT(id)))
		return ERR_PTR(-ENODATA);

	*length = snapshot->object[id].length;

	return snapshot->bundle + snapshot->object[id].offset;
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_snapshot_object, "ATTESTATION");

static struct attestation_spdm *spdm_from_ctlv(struct ctlv *ctlv)
{
	return container_of(attestation_from_ctlv(ctlv), struct attestation_spdm, att);
}

static bool spdm_authenticated(struct attestation_spdm *spdm)
{
	return spdm->state == SPDM_AUTHENTICATED || spdm->state == SPDM_ACCEPTED;
}

static int spdm_info_get(struct attestation_spdm *spdm, struct attestation_spdm_info *info)
{
	unsigned int slot;

	lockdep_assert_held(&spdm->att.lock);

	memset(info, 0, sizeof(*info));
	if (spdm->state == SPDM_FAILED)
		return 0;

	*info = spdm->data.info;
	/* These lengths and masks will index arrays or be copied to userspace. */
	if (info->available_objects & ~spdm_supported_objects(spdm) ||
	    info->authenticated_slots & ~info->available_objects ||
	    (!spdm_authenticated(spdm) && info->authenticated_slots))
		return -EPROTO;

	if (spdm_authenticated(spdm))
		info->available_objects &=
			info->authenticated_slots |
			GENMASK(ATTESTATION_SPDM_OBJECTS - 1, ATTESTATION_SPDM_TRANSCRIPT);
	if (info->available_objects & BIT(ATTESTATION_SPDM_TRANSCRIPT)) {
		if (info->transcript_format >= ARRAY_SIZE(spdm_transcript_formats))
			return -EPROTO;
	}

	if (info->transcript_complete &&
	    (!spdm_authenticated(spdm) ||
	     !(info->available_objects & BIT(ATTESTATION_SPDM_TRANSCRIPT)) ||
	     info->transcript_format != ATTESTATION_SPDM_TRANSCRIPT_MESSAGES))
		return -EPROTO;

	if (spdm->snapshot)
		info->available_objects |= spdm->snapshot->objects;

	if (info->has_slots) {
		for (slot = 0; slot < ATTESTATION_SPDM_SLOTS; slot++) {
			if (!(info->populated_slots & BIT(slot)))
				continue;

			if (!info->slots[slot].digest_length ||
			    info->slots[slot].digest_length > sizeof(info->slots[slot].digest))
				return -EPROTO;
		}
	}

	return 0;
}

static bool spdm_slots_put(struct ctlv_cursor *connection, const struct attestation_spdm_info *info)
{
	unsigned int id;
	bool ok;

	if (!ctlv_attestation_spdm_spdm_state_populated_slots_put(connection,
								  info->populated_slots))
		return false;

	for (id = 0; id < ATTESTATION_SPDM_SLOTS; id++) {
		const struct attestation_spdm_slot *info_slot = &info->slots[id];
		struct ctlv_cursor slot;

		if (!(info->populated_slots & BIT(id)))
			continue;

		if (!ctlv_attestation_spdm_spdm_state_slots_start(connection, &slot))
			return false;

		ok = ctlv_attestation_spdm_spdm_state_slots_id_put(&slot, id);
		ok &= ctlv_attestation_spdm_spdm_state_slots_digest_put(&slot, info_slot->digest,
									info_slot->digest_length);
		if (info_slot->key_info) {
			ok &= ctlv_attestation_spdm_spdm_state_slots_key_pair_id_put(
				&slot, info_slot->key_pair_id);
			ok &= ctlv_attestation_spdm_spdm_state_slots_certificate_info_put(
				&slot, info_slot->certificate_info);
			ok &= ctlv_attestation_spdm_spdm_state_slots_key_usage_put(
				&slot, info_slot->key_usage);
		}

		ctlv_record_end(&slot);
		if (!ok)
			return false;
	}

	return true;
}

static int spdm_connection_put(struct attestation_spdm *spdm, struct ctlv_cursor *reply, u64 type)
{
	struct attestation_spdm_info info;
	struct ctlv_cursor connection;
	bool ok;
	int ret;

	ret = spdm_info_get(spdm, &info);
	if (ret)
		return ret;

	if (!ctlv_record_start(reply, &connection, type, CTLV_SCHEMA_RECORD))
		return -EMSGSIZE;

	ok = ctlv_attestation_spdm_spdm_state_device_generation_put(&connection, spdm->generation);
	ok &= ctlv_attestation_spdm_spdm_state_state_put(&connection, spdm->state);
	if (spdm_authenticated(spdm) || spdm->ops->role == ATTESTATION_SPDM_ROLE_OBJECT_SERVICE)
		ok &= ctlv_attestation_spdm_spdm_state_selected_slot_put(&connection, spdm->slot);

	ok &= ctlv_attestation_spdm_spdm_state_available_objects_put(&connection,
								     info.available_objects);
	if (info.has_slots)
		ok &= spdm_slots_put(&connection, &info);

	ctlv_record_end(&connection);
	if (ok)
		return 0;

	return -EMSGSIZE;
}

int ctlv_attestation_spdm_device_info_fill(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
					   const struct ctlv_cursor *request,
					   struct ctlv_cursor *record)
{
	struct attestation_spdm *spdm = spdm_from_ctlv(ctlv);

	if (ctlv_attestation_spdm_device_info_supported_slots_put(record,
								  spdm->ops->supported_slots) &&
	    ctlv_attestation_spdm_device_info_pre_auth_discovery_put(
		    record, spdm->ops->pre_auth_discovery) &&
	    ctlv_attestation_spdm_device_info_role_put(record, spdm->ops->role) &&
	    ctlv_attestation_spdm_device_info_bundle_version_put(record,
								 ATTESTATION_SPDM_BUNDLE_VERSION) &&
	    ctlv_attestation_spdm_device_info_supported_objects_put(record,
								    spdm_supported_objects(spdm)))
		return 0;

	return -EMSGSIZE;
}

static int spdm_read_object(struct attestation_spdm *spdm, const struct attestation_spdm_info *info,
			    unsigned int id, void **buffer, size_t *length)
{
	if (spdm->state == SPDM_FAILED)
		return -EIO;

	if (!spdm_authenticated(spdm) && spdm->ops->role != ATTESTATION_SPDM_ROLE_OBJECT_SERVICE) {
		if (!spdm->ops->pre_auth_discovery)
			return -EOPNOTSUPP;

		if (!spdm->discovery_complete)
			return -EAGAIN;
	}

	if (id >= ATTESTATION_SPDM_OBJECTS)
		return -EINVAL;

	if (id < ATTESTATION_SPDM_SLOTS) {
		if (info->has_slots && !(info->populated_slots & BIT(id)))
			return -ENOENT;

		if (spdm_authenticated(spdm) && !(info->authenticated_slots & BIT(id)))
			return -ENODATA;
	}

	if (!(info->available_objects & BIT(id)))
		return -ENODATA;

	*length = spdm->data.objects[id].length;
	if (!*length)
		return -ENODATA;

	*buffer = kvmemdup(spdm->data.objects[id].data, *length, GFP_KERNEL);
	if (*buffer)
		return 0;

	return -ENOMEM;
}

/* Read cached identity bytes without changing generation, state or receipts. */
static int spdm_get_certificate(struct attestation_spdm *spdm,
				const struct attestation_spdm_info *info, u64 generation,
				unsigned int slot, void **buffer, size_t *length)
{
	int ret;

	lockdep_assert_held(&spdm->att.lock);

	if (generation != spdm->generation)
		return -ESTALE;

	if (slot >= ATTESTATION_SPDM_SLOTS || !(spdm->ops->supported_slots & BIT(slot)))
		return -EINVAL;

	ret = spdm_read_object(spdm, info, slot, buffer, length);
	if (ret)
		return ret;

	if (*length > SZ_16M)
		return -E2BIG;

	return 0;
}

static int spdm_certificate_put(struct attestation_spdm *spdm, struct ctlv_op_ctx *ctx,
				const struct ctlv_cursor *request, struct ctlv_cursor *reply)
{
	struct attestation_spdm_info info;
	struct ctlv_cursor certificate, result;
	struct ctlv_blob *output;
	void *buffer = NULL;
	size_t length;
	u64 generation;
	unsigned int slot;
	int ret, put_ret;

	ctlv_attestation_spdm_spdm_get_certificate_get(&certificate, request);
	generation = ctlv_attestation_spdm_spdm_get_certificate_device_generation_get(&certificate);
	slot = ctlv_attestation_spdm_spdm_get_certificate_slot_get(&certificate);
	ret = spdm_info_get(spdm, &info);
	if (ret)
		return ret;

	ret = spdm_get_certificate(spdm, &info, generation, slot, &buffer, &length);
	if (ret)
		goto out_free;

	output = ctlv_attestation_spdm_spdm_get_certificate_data_resolve(ctx, &certificate);
	if (IS_ERR(output)) {
		ret = PTR_ERR(output);
		goto out_free;
	}

	if (length > ctlv_blob_len(output)) {
		ret = ctlv_blob_too_short(output, length);
		goto out_put;
	}

	/* Reserve the complete reply before writing the caller's output blob. */
	if (!ctlv_attestation_spdm_spdm_get_certificate_result_start(reply, &result)) {
		ret = -EMSGSIZE;
		goto out_put;
	}

	if (ctlv_attestation_spdm_spdm_get_certificate_result_slot_put(&result, slot) &&
	    ctlv_attestation_spdm_spdm_get_certificate_result_vendor_format_put(
		    &result, CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_CERT_CHAIN_DER) &&
	    ctlv_attestation_spdm_spdm_get_certificate_result_length_put(&result, length))
		ret = 0;
	else
		ret = -EMSGSIZE;

	ctlv_record_end(&result);
	if (!ret)
		ret = ctlv_blob_write(output, 0, buffer, length);

out_put:
	put_ret = ctlv_blob_put(output);
	if (!ret)
		ret = put_ret;

out_free:
	kvfree(buffer);

	return ret;
}

static u32 spdm_object_format(struct attestation_spdm *spdm, unsigned int id,
			      const struct attestation_spdm_info *info);

static int spdm_get_object(struct attestation_spdm *spdm, u64 generation, unsigned int id,
			   void **buffer, size_t *length, u32 *format)
{
	struct attestation_spdm_info info;
	const void *data;
	int ret;

	lockdep_assert_held(&spdm->att.lock);

	if (generation != spdm->generation)
		return -ESTALE;

	if (id >= ATTESTATION_SPDM_OBJECTS || !(spdm_supported_objects(spdm) & BIT(id)))
		return -EINVAL;

	if (spdm->snapshot && (spdm->snapshot->objects & BIT(id))) {
		data = attestation_spdm_snapshot_object(spdm, id, length);
		if (IS_ERR(data))
			return PTR_ERR(data);

		*format = spdm->snapshot->object[id].format;
		*buffer = kvmemdup(data, *length, GFP_KERNEL);
		if (*buffer)
			return 0;

		return -ENOMEM;
	}

	ret = spdm_info_get(spdm, &info);
	if (ret)
		return ret;

	ret = spdm_read_object(spdm, &info, id, buffer, length);
	if (ret)
		return ret;

	if (*length > SZ_16M)
		return -E2BIG;

	*format = spdm_object_format(spdm, id, &info);

	return 0;
}

static int spdm_object_put(struct attestation_spdm *spdm, struct ctlv_op_ctx *ctx,
			   const struct ctlv_cursor *request, struct ctlv_cursor *reply)
{
	struct ctlv_cursor object, result;
	struct ctlv_blob *output;
	void *buffer = NULL;
	size_t length;
	u64 generation;
	u32 format;
	unsigned int id;
	int ret, put_ret;
	bool ok;

	ctlv_attestation_spdm_spdm_get_object_get(&object, request);
	generation = ctlv_attestation_spdm_spdm_get_object_device_generation_get(&object);
	id = ctlv_attestation_spdm_spdm_get_object_id_get(&object);
	ret = spdm_get_object(spdm, generation, id, &buffer, &length, &format);
	if (ret)
		goto out_free;

	output = ctlv_attestation_spdm_spdm_get_object_data_resolve(ctx, &object);
	if (IS_ERR(output)) {
		ret = PTR_ERR(output);
		goto out_free;
	}

	if (length > ctlv_blob_len(output)) {
		ret = ctlv_blob_too_short(output, length);
		goto out_put;
	}

	if (!ctlv_attestation_spdm_spdm_get_object_result_start(reply, &result)) {
		ret = -EMSGSIZE;
		goto out_put;
	}

	ok = ctlv_attestation_spdm_spdm_get_object_result_id_put(&result, id);
	ok &= ctlv_attestation_spdm_spdm_get_object_result_vendor_format_put(&result, format);
	ok &= ctlv_attestation_spdm_spdm_get_object_result_length_put(&result, length);
	ctlv_record_end(&result);
	if (ok)
		ret = ctlv_blob_write(output, 0, buffer, length);
	else
		ret = -EMSGSIZE;

out_put:
	put_ret = ctlv_blob_put(output);
	if (!ret)
		ret = put_ret;

out_free:
	kvfree(buffer);

	return ret;
}

static int spdm_collect(struct attestation_spdm *spdm, u64 generation,
			const struct attestation_spdm_collection *request);

static int spdm_object_refresh(struct attestation_spdm *spdm, const struct ctlv_cursor *request)
{
	struct attestation_spdm_collection collection = { .slot = spdm->slot };
	struct ctlv_cursor object;
	const u8 *nonce;
	u32 id, length;
	bool has_slot, has_nonce, has_raw;

	ctlv_attestation_spdm_spdm_get_object_get(&object, request);
	has_slot = ctlv_attestation_spdm_spdm_get_object_slot_present(&object);
	has_nonce = ctlv_attestation_spdm_spdm_get_object_nonce_present(&object);
	has_raw = ctlv_attestation_spdm_spdm_get_object_raw_measurements_present(&object);
	id = ctlv_attestation_spdm_spdm_get_object_id_get(&object);
	if (spdm->ops->role != ATTESTATION_SPDM_ROLE_OBJECT_SERVICE ||
	    (id != ATTESTATION_SPDM_MEASUREMENTS && id != ATTESTATION_SPDM_REPORT)) {
		if (has_slot || has_nonce || has_raw)
			return -EINVAL;

		return 0;
	}

	if (id == ATTESTATION_SPDM_MEASUREMENTS) {
		if (!has_nonce)
			return -EINVAL;

		nonce = ctlv_attestation_spdm_spdm_get_object_nonce_get(&object, &length);
		if (length != sizeof(collection.nonce))
			return -EINVAL;

		memcpy(collection.nonce, nonce, length);
		collection.has_nonce = true;
		if (has_slot)
			collection.slot = ctlv_attestation_spdm_spdm_get_object_slot_get(&object);

		if (has_raw)
			collection.raw_measurements =
				ctlv_attestation_spdm_spdm_get_object_raw_measurements_get(&object);
	} else if (has_slot || has_nonce || has_raw) {
		return -EINVAL;
	}

	collection.objects = BIT(id);

	return spdm_collect(spdm,
			    ctlv_attestation_spdm_spdm_get_object_device_generation_get(&object),
			    &collection);
}

int ctlv_attestation_spdm_spdm_get_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
					  const struct ctlv_cursor *request,
					  struct ctlv_cursor *reply)
{
	struct attestation_spdm *spdm = spdm_from_ctlv(ctlv);
	int ret;

	if (ctlv_attestation_spdm_spdm_get_certificate_present(request) &&
	    ctlv_attestation_spdm_spdm_get_object_present(request))
		return -EINVAL;

	if (ctlv_attestation_spdm_spdm_get_object_present(request)) {
		ret = spdm_object_refresh(spdm, request);
		if (ret)
			return ret;
	}

	ret = spdm_connection_put(spdm, reply, CTLV_ATTESTATION_SPDM_T_SPDM_GET_SPDM);
	if (!ret && ctlv_attestation_spdm_spdm_get_certificate_present(request))
		ret = spdm_certificate_put(spdm, ctx, request, reply);

	if (!ret && ctlv_attestation_spdm_spdm_get_object_present(request))
		ret = spdm_object_put(spdm, ctx, request, reply);

	return ret;
}

static int spdm_start(struct attestation_spdm *spdm)
{
	struct attestation_spdm_data *data __free(spdm_data) = NULL;
	bool restart_prepared = false;
	int ret = 0;

	lockdep_assert_held(&spdm->att.lock);

	if (spdm->ops->role != ATTESTATION_SPDM_ROLE_HOST)
		return -EOPNOTSUPP;

	if (spdm->state == SPDM_PREPARED && !spdm->started && !spdm->ops->start)
		return 0;

	if (spdm->ops->start) {
		data = kzalloc_obj(*data);
		if (!data)
			return -ENOMEM;
	}

	if (spdm->state != SPDM_PREPARED || spdm->started) {
		ret = spdm->ops->prepare_restart(spdm, spdm->acceptance_started);
		if (ret == -EBUSY || ret == -EAGAIN)
			return ret;

		spdm->generation++;
		spdm_snapshot_clear(spdm);

		attestation_spdm_data_clear(&spdm->data);
		spdm->discovery_complete = false;
		spdm->started = false;
		if (ret) {
			spdm->state = SPDM_FAILED;

			return ret;
		}

		spdm->acceptance_started = false;
		spdm->state = SPDM_PREPARED;
		restart_prepared = true;
	}

	if (spdm->ops->start) {
		ret = spdm->ops->start(spdm, data);
		if (ret == -EAGAIN)
			return ret;

		if (!restart_prepared)
			spdm->generation++;

		spdm_snapshot_clear(spdm);

		if (!ret)
			spdm_data_publish(spdm, data);
		else
			attestation_spdm_data_clear(&spdm->data);

		spdm->started = !ret;
	}

	if (ret) {
		spdm->state = SPDM_FAILED;
	} else if (spdm->ops->pre_auth_discovery) {
		spdm->state = SPDM_DISCOVERED;
		spdm->discovery_complete = true;
	}

	return ret;
}

int ctlv_attestation_spdm_spdm_start_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
					    const struct ctlv_cursor *request,
					    struct ctlv_cursor *reply)
{
	struct attestation_spdm *spdm = spdm_from_ctlv(ctlv);
	int ret;

	ret = spdm_start(spdm);
	if (!ret)
		ret = spdm_connection_put(spdm, reply, CTLV_ATTESTATION_SPDM_T_SPDM_START_SPDM);

	return ret;
}

static int spdm_authenticate(struct attestation_spdm *spdm, u64 generation, unsigned int slot)
{
	struct attestation_spdm_info info;
	struct attestation_spdm_data *data __free(spdm_data) = NULL;
	int ret;

	lockdep_assert_held(&spdm->att.lock);

	if (spdm->ops->role != ATTESTATION_SPDM_ROLE_HOST)
		return -EOPNOTSUPP;

	if (generation != spdm->generation)
		return -ESTALE;

	if (slot >= ATTESTATION_SPDM_SLOTS || !(spdm->ops->supported_slots & BIT(slot)))
		return -EINVAL;

	if (spdm->state != SPDM_PREPARED && spdm->state != SPDM_DISCOVERED)
		return -EBUSY;

	if (spdm->ops->start && !spdm->started)
		return -EAGAIN;

	ret = spdm_info_get(spdm, &info);
	if (ret)
		return ret;

	if (info.has_slots) {
		if (!(info.populated_slots & BIT(slot)))
			return -ENOENT;

		if (info.slots[slot].key_info &&
		    !(info.slots[slot].key_usage & ATTESTATION_SPDM_KEY_EX_USE))
			return -EOPNOTSUPP;
	}

	data = kzalloc_obj(*data);
	if (!data)
		return -ENOMEM;

	ret = spdm->ops->authenticate(spdm, slot, data);
	if (ret == -EAGAIN)
		return ret;

	spdm->generation++;
	spdm_snapshot_clear(spdm);

	if (ret)
		spdm->state = SPDM_FAILED;
	else
		spdm->state = SPDM_AUTHENTICATED;

	if (!ret) {
		spdm->slot = slot;
		spdm_data_publish(spdm, data);
	} else {
		attestation_spdm_data_clear(&spdm->data);
	}

	return ret;
}

int ctlv_attestation_spdm_spdm_authenticate_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						   const struct ctlv_cursor *request,
						   struct ctlv_cursor *reply)
{
	struct attestation_spdm *spdm = spdm_from_ctlv(ctlv);
	u64 generation = ctlv_attestation_spdm_spdm_authenticate_device_generation_get(request);
	unsigned int slot = ctlv_attestation_spdm_spdm_authenticate_slot_get(request);
	int ret;

	ret = spdm_authenticate(spdm, generation, slot);
	if (!ret)
		ret = spdm_connection_put(spdm, reply,
					  CTLV_ATTESTATION_SPDM_T_SPDM_AUTHENTICATE_SPDM);

	return ret;
}

static int spdm_accept(struct attestation_spdm *spdm, u64 generation, const u8 *receipt,
		       size_t length)
{
	int ret;

	lockdep_assert_held(&spdm->att.lock);

	if (spdm->ops->role == ATTESTATION_SPDM_ROLE_OBJECT_SERVICE)
		return -EOPNOTSUPP;

	if (generation != spdm->generation || !spdm->receipt_valid ||
	    length != sizeof(spdm->receipt) ||
	    crypto_memneq(receipt, spdm->receipt, sizeof(spdm->receipt)))
		return -ESTALE;

	if (spdm->state != SPDM_AUTHENTICATED)
		return -EBUSY;

	ret = spdm->ops->accept(spdm);
	if (ret == -EAGAIN)
		return ret;

	spdm->receipt_valid = false;
	spdm->acceptance_started = true;
	spdm->generation++;
	spdm_snapshot_clear(spdm);

	if (ret)
		spdm->state = SPDM_FAILED;
	else
		spdm->state = SPDM_ACCEPTED;

	return ret;
}

int ctlv_attestation_spdm_evidence_accept_action(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						 const struct ctlv_cursor *request,
						 struct ctlv_cursor *reply)
{
	struct attestation_spdm *spdm = spdm_from_ctlv(ctlv);
	u64 generation = ctlv_attestation_spdm_evidence_accept_device_generation_get(request);
	const u8 *receipt;
	u32 length;
	int ret;

	receipt = ctlv_attestation_spdm_evidence_accept_receipt_get(request, &length);
	ret = spdm_accept(spdm, generation, receipt, length);
	if (!ret)
		ret = spdm_connection_put(spdm, reply,
					  CTLV_ATTESTATION_SPDM_T_EVIDENCE_ACCEPT_SPDM);

	return ret;
}

static bool spdm_issue_receipt(struct attestation_spdm *spdm, bool certificate, bool transcript)
{
	if (!certificate || !transcript || spdm->state != SPDM_AUTHENTICATED)
		return false;

	get_random_bytes(spdm->receipt, sizeof(spdm->receipt));
	spdm->receipt_valid = true;

	return true;
}

static u32 spdm_object_format(struct attestation_spdm *spdm, unsigned int id,
			      const struct attestation_spdm_info *info)
{
	if (id < ATTESTATION_SPDM_SLOTS)
		return spdm_certificate_format.value;

	switch (id) {
	case ATTESTATION_SPDM_TRANSCRIPT:
		return spdm_transcript_formats[info->transcript_format].value;

	case ATTESTATION_SPDM_MEASUREMENTS:
		return CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_MEASUREMENTS;

	case ATTESTATION_SPDM_REPORT:
		return CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_INTERFACE_REPORT;

	case ATTESTATION_SPDM_BINDING:
		return spdm->ops->binding_format;

	case ATTESTATION_SPDM_NONCE:
		return CTLV_ATTESTATION_SPDM_EVIDENCE_VENDOR_FORMAT_NONCE;

	default:
		return 0;
	}
}

static int spdm_bundle_collect(struct attestation_spdm *spdm, unsigned int slot, const u8 *nonce,
			       const u8 *key_digest, size_t key_digest_length)
{
	struct attestation_spdm_bundle_header *header;
	struct attestation_spdm_snapshot *snapshot;
	struct attestation_spdm_info info;
	void *buffers[ATTESTATION_SPDM_OBJECTS] = {};
	size_t lengths[ATTESTATION_SPDM_OBJECTS] = {};
	size_t length = sizeof(*header), offset;
	u16 required = BIT(slot) | BIT(ATTESTATION_SPDM_TRANSCRIPT);
	u32 flags = ATTESTATION_SPDM_BUNDLE_FIRMWARE_AUTHENTICATED;
	unsigned int id, count = 0;
	int ret;

	lockdep_assert_held(&spdm->att.lock);

	if (spdm->ops->role == ATTESTATION_SPDM_ROLE_GUEST) {
		required |= BIT(ATTESTATION_SPDM_MEASUREMENTS) | BIT(ATTESTATION_SPDM_REPORT) |
			    BIT(ATTESTATION_SPDM_BINDING) | BIT(ATTESTATION_SPDM_NONCE);
	}

	if (spdm->ops->collect) {
		struct attestation_spdm_data *data __free(spdm_data) = kzalloc_obj(*data);
		size_t nonce_length = 0;

		if (!data)
			return -ENOMEM;

		if (nonce)
			nonce_length = 32;

		ret = spdm->ops->collect(spdm, slot, nonce, nonce_length, key_digest,
					 key_digest_length, data);
		if (ret == -EAGAIN)
			return ret;

		spdm_snapshot_clear(spdm);

		if (ret) {
			spdm_collection_clear(spdm);

			return ret;
		}

		spdm_data_publish(spdm, data);
	} else {
		spdm_snapshot_clear(spdm);
	}

	ret = spdm_info_get(spdm, &info);
	if (ret)
		return ret;

	if (nonce)
		info.available_objects |= BIT(ATTESTATION_SPDM_NONCE);

	if ((info.available_objects & required) != required)
		return -ENODATA;

	for (id = 0; id < ATTESTATION_SPDM_OBJECTS; id++) {
		if (!(info.available_objects & BIT(id)))
			continue;

		if (id == ATTESTATION_SPDM_NONCE) {
			buffers[id] = kvmemdup(nonce, 32, GFP_KERNEL);
			lengths[id] = 32;
			if (buffers[id])
				ret = 0;
			else
				ret = -ENOMEM;
		} else {
			ret = spdm_read_object(spdm, &info, id, &buffers[id], &lengths[id]);
		}

		if (ret)
			goto out;

		if (!lengths[id] || lengths[id] > SZ_16M) {
			if (lengths[id])
				ret = -E2BIG;
			else
				ret = -ENODATA;

			goto out;
		}

		length += sizeof(struct attestation_spdm_bundle_section) + ALIGN(lengths[id], 8);
		if (length > SZ_64M) {
			ret = -E2BIG;
			goto out;
		}

		count++;
	}

	snapshot = kzalloc_obj(*snapshot);
	if (!snapshot) {
		ret = -ENOMEM;
		goto out;
	}

	snapshot->bundle = kvzalloc(length, GFP_KERNEL);
	if (!snapshot->bundle) {
		kfree(snapshot);
		ret = -ENOMEM;
		goto out;
	}

	snapshot->length = length;
	snapshot->objects = info.available_objects;
	header = snapshot->bundle;
	header->magic = cpu_to_le32(ATTESTATION_SPDM_BUNDLE_MAGIC);
	header->version = cpu_to_le16(ATTESTATION_SPDM_BUNDLE_VERSION);
	header->header_length = cpu_to_le16(sizeof(*header));
	header->total_length = cpu_to_le64(length);
	header->device_generation = cpu_to_le64(spdm->generation);
	header->role = cpu_to_le32(spdm->ops->role);
	if (info.transcript_complete)
		flags |= ATTESTATION_SPDM_BUNDLE_TRANSCRIPT_COMPLETE;

	header->flags = cpu_to_le32(flags);
	header->selected_slot = cpu_to_le32(slot);
	header->section_count = cpu_to_le32(count);
	offset = sizeof(*header);
	for (id = 0; id < ATTESTATION_SPDM_OBJECTS; id++) {
		struct attestation_spdm_bundle_section *section;

		if (!(info.available_objects & BIT(id)))
			continue;

		section = snapshot->bundle + offset;
		section->type = cpu_to_le32(id);
		section->format = cpu_to_le32(spdm_object_format(spdm, id, &info));
		if (required & BIT(id))
			section->flags = cpu_to_le32(ATTESTATION_SPDM_SECTION_REQUIRED);
		else
			section->flags = 0;

		section->length = cpu_to_le64(lengths[id]);
		offset += sizeof(*section);
		snapshot->object[id].offset = offset;
		snapshot->object[id].length = lengths[id];
		snapshot->object[id].format = le32_to_cpu(section->format);
		memcpy(snapshot->bundle + offset, buffers[id], lengths[id]);
		offset += ALIGN(lengths[id], 8);
	}

	spdm->snapshot = snapshot;
	ret = 0;
out:
	for (id = 0; id < ARRAY_SIZE(buffers); id++)
		kvfree(buffers[id]);

	return ret;
}

/* Every evidence-get refreshes the complete evidence required by its role. */
static int spdm_bundle_prepare(struct attestation_spdm *spdm, u64 generation, unsigned int slot,
			       const u8 *nonce, const u8 *key_digest, size_t key_digest_length)
{
	if (generation != spdm->generation)
		return -ESTALE;

	if (slot >= ATTESTATION_SPDM_SLOTS || key_digest_length > 64)
		return -EINVAL;

	if (!(spdm->ops->supported_slots & BIT(slot))) {
		if (spdm->ops->role == ATTESTATION_SPDM_ROLE_GUEST)
			return -EOPNOTSUPP;

		return -EINVAL;
	}

	return spdm_bundle_collect(spdm, slot, nonce, key_digest, key_digest_length);
}

/* VMM spdm-get refreshes one native object; it does not produce an evidence bundle. */
static int spdm_collect(struct attestation_spdm *spdm, u64 generation,
			const struct attestation_spdm_collection *request)
{
	struct attestation_spdm_data *data __free(spdm_data) = NULL;
	u16 allowed = BIT(ATTESTATION_SPDM_MEASUREMENTS) | BIT(ATTESTATION_SPDM_REPORT);
	int ret;

	if (spdm->ops->role != ATTESTATION_SPDM_ROLE_OBJECT_SERVICE)
		return -EOPNOTSUPP;

	if (generation != spdm->generation)
		return -ESTALE;

	if (!request->objects || request->objects & ~allowed ||
	    request->slot >= ATTESTATION_SPDM_SLOTS ||
	    !(spdm->ops->supported_slots & BIT(request->slot)) ||
	    request->has_nonce != !!(request->objects & BIT(ATTESTATION_SPDM_MEASUREMENTS)) ||
	    (request->raw_measurements && !request->has_nonce))
		return -EINVAL;

	if (request->objects & ~spdm_supported_objects(spdm))
		return -EOPNOTSUPP;

	data = kzalloc_obj(*data);
	if (!data)
		return -ENOMEM;

	ret = spdm->ops->collect_objects(spdm, request, data);
	if (ret == -EAGAIN)
		return ret;

	spdm_snapshot_clear(spdm);

	if (ret) {
		spdm_collection_clear(spdm);

		return ret;
	}

	if (request->has_nonce) {
		ret = attestation_spdm_object_set(data, ATTESTATION_SPDM_NONCE, request->nonce,
						  sizeof(request->nonce));
		if (ret) {
			spdm_collection_clear(spdm);

			return ret;
		}
	}

	spdm_data_publish(spdm, data);

	return 0;
}

static int spdm_evidence_get(struct attestation_dev *att,
			     const struct attestation_evidence_request *request,
			     struct attestation_evidence_result *result)
{
	struct attestation_spdm *spdm = container_of(att, struct attestation_spdm, att);
	const struct ctlv_cursor *parameters = request->parameters;
	const u8 *key_digest = NULL;
	u64 generation;
	u32 key_digest_length = 0;
	unsigned int slot;
	int ret;

	if (!spdm_authenticated(spdm)) {
		if (spdm->state == SPDM_FAILED)
			ret = -EIO;
		else
			ret = -EOPNOTSUPP;

		goto out;
	}

	if (!parameters || request->objects_count != 1) {
		ret = -EINVAL;
		goto out;
	}

	generation = ctlv_attestation_spdm_evidence_parameters_device_generation_get(parameters);
	slot = spdm->slot;
	if (spdm->ops->role == ATTESTATION_SPDM_ROLE_HOST) {
		if (request->challenge ||
		    ctlv_attestation_spdm_evidence_parameters_slot_present(parameters) ||
		    ctlv_attestation_spdm_evidence_parameters_public_key_digest_present(
			    parameters)) {
			ret = -EINVAL;
			goto out;
		}
	} else {
		if (!request->challenge || request->challenge_length != 32 ||
		    !ctlv_attestation_spdm_evidence_parameters_slot_present(parameters)) {
			ret = -EINVAL;
			goto out;
		}

		slot = ctlv_attestation_spdm_evidence_parameters_slot_get(parameters);
		if (ctlv_attestation_spdm_evidence_parameters_public_key_digest_present(parameters))
			key_digest =
				ctlv_attestation_spdm_evidence_parameters_public_key_digest_get(
					parameters, &key_digest_length);
	}

	ret = spdm_bundle_prepare(spdm, generation, slot, request->challenge, key_digest,
				  key_digest_length);
	if (ret)
		goto out;

	ret = attestation_evidence_write(&request->objects[0], spdm->snapshot->bundle,
					 spdm->snapshot->length);
	if (ret)
		goto out;

	result->objects[0].format = spdm_bundle_format;
	result->objects[0].length = spdm->snapshot->length;
	spdm_issue_receipt(spdm, true, true);
	result->has_details = true;
out:
	return ret;
}

static const struct attestation_provider spdm_provider = {
	.evidence_get = spdm_evidence_get,
	.evidence_caps = &spdm_caps,
};

static const struct attestation_provider spdm_guest_provider = {
	.evidence_get = spdm_evidence_get,
	.evidence_caps = &spdm_guest_caps,
};

static const struct attestation_provider spdm_object_provider;

struct attestation_spdm *_attestation_spdm_alloc(struct device *parent,
						 const struct attestation_spdm_ops *ops,
						 size_t size, size_t offset)
{
	const struct attestation_provider *provider;
	struct attestation_spdm *spdm;

	if (!ops || !ops->supported_slots || size < sizeof(*spdm))
		return ERR_PTR(-EINVAL);

	if (ops->role > ATTESTATION_SPDM_ROLE_OBJECT_SERVICE ||
	    (ops->role == ATTESTATION_SPDM_ROLE_HOST &&
	     (!ops->prepare_restart || !ops->authenticate || !ops->accept)) ||
	    (ops->role == ATTESTATION_SPDM_ROLE_GUEST && (!ops->collect || !ops->accept)) ||
	    (ops->role == ATTESTATION_SPDM_ROLE_OBJECT_SERVICE && !ops->collect_objects))
		return ERR_PTR(-EINVAL);

	if (ops->pre_auth_discovery && !ops->start)
		return ERR_PTR(-EINVAL);

	if (ops->role == ATTESTATION_SPDM_ROLE_OBJECT_SERVICE)
		provider = &spdm_object_provider;
	else if (ops->role == ATTESTATION_SPDM_ROLE_GUEST)
		provider = &spdm_guest_provider;
	else
		provider = &spdm_provider;

	spdm = (void *)_attestation_alloc(parent, provider, &ctlv_attestation_spdm_family, size,
					  offset);
	if (IS_ERR(spdm))
		return spdm;

	spdm->ops = ops;
	spdm->generation = 1;
	if (ops->role == ATTESTATION_SPDM_ROLE_GUEST)
		spdm->state = SPDM_AUTHENTICATED;
	else
		spdm->state = SPDM_PREPARED;

	return spdm;
}
EXPORT_SYMBOL_NS_GPL(_attestation_spdm_alloc, "ATTESTATION");

void attestation_spdm_unregister(struct attestation_spdm *spdm)
{
	attestation_unregister(&spdm->att);
	/* Unpublish drained every callback, and the release never calls us. */
	mutex_lock(&spdm->att.lock);
	spdm_snapshot_clear(spdm);

	attestation_spdm_data_clear(&spdm->data);
	mutex_unlock(&spdm->att.lock);
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_unregister, "ATTESTATION");

/* Called after the common handler has copied the complete bundle to userspace. */
int ctlv_attestation_spdm_evidence_details_fill(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						const struct ctlv_cursor *request,
						struct ctlv_cursor *record)
{
	struct attestation_spdm *spdm = spdm_from_ctlv(ctlv);

	if (!ctlv_attestation_spdm_evidence_details_device_generation_put(record, spdm->generation))
		return -EMSGSIZE;

	if (spdm->receipt_valid &&
	    !ctlv_attestation_spdm_evidence_details_receipt_put(record, spdm->receipt,
								sizeof(spdm->receipt)))
		return -EMSGSIZE;

	return 0;
}

/* This extension occurs only in requests; no kernel reply emits it. */
int ctlv_attestation_spdm_evidence_parameters_fill(struct ctlv *ctlv, struct ctlv_op_ctx *ctx,
						   const struct ctlv_cursor *request,
						   struct ctlv_cursor *record)
{
	return -EOPNOTSUPP;
}

MODULE_IMPORT_NS("ATTESTATION");
MODULE_IMPORT_NS("CTLV");
MODULE_DESCRIPTION("Transport-independent SPDM attestation");
MODULE_LICENSE("GPL");

/**
 * attestation_spdm_invalidate - Expire captures after a native state change.
 * @spdm: live endpoint owned by the caller
 *
 * The caller serializes native transitions. Backend operations must trylock
 * that native lock, so taking att.lock here cannot invert lock order.
 */
void attestation_spdm_invalidate(struct attestation_spdm *spdm)
{
	guard(mutex)(&spdm->att.lock);
	spdm_snapshot_clear(spdm);

	spdm_collection_clear(spdm);
	spdm->generation++;
}
EXPORT_SYMBOL_NS_GPL(attestation_spdm_invalidate, "ATTESTATION");
