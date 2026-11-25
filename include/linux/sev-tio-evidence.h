/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef __LINUX_SEV_TIO_EVIDENCE_H
#define __LINUX_SEV_TIO_EVIDENCE_H

#include <crypto/sha2.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/unaligned.h>

/* First byte of a DER encoded certificate: the SEQUENCE tag */
#define SEV_TIO_DER_SEQUENCE	0x30

/**
 * sev_tio_certs_to_der() - Strip the SPDM wrapper from a certificate chain
 * @blob: certificate chain as returned by the PSP
 * @len: length of @blob
 * @der: set to the first DER certificate within @blob
 * @der_len: set to the length of the DER certificates within @blob
 *
 * The PSP returns the chain as defined by SPDM: length, reserved, root hash and then
 * DER certificates. The attestation interface wants the bare DER certificates. The hash
 * algorithm is not known to the caller so every size defined by SPDM is tried.
 * A chain without the wrapper is passed through.
 *
 * Return: 0 on success, -EPROTO if @blob is not a certificate chain.
 */
static inline int sev_tio_certs_to_der(const void *blob, size_t len, const u8 **der,
				       size_t *der_len)
{
	static const unsigned int hash_sizes[] = {
		SHA256_DIGEST_SIZE, SHA384_DIGEST_SIZE, SHA512_DIGEST_SIZE,
	};
	const u8 *b = blob;

	if (len < sizeof(u16))
		return -EPROTO;

	if (get_unaligned_le16(b) == len) {
		for (unsigned int i = 0; i < ARRAY_SIZE(hash_sizes); ++i) {
			size_t off = 2 * sizeof(u16) + hash_sizes[i];

			if (off < len && b[off] == SEV_TIO_DER_SEQUENCE) {
				*der = b + off;
				*der_len = len - off;
				return 0;
			}
		}
		return -EPROTO;
	}

	if (b[0] != SEV_TIO_DER_SEQUENCE)
		return -EPROTO;

	*der = b;
	*der_len = len;
	return 0;
}

#endif /* __LINUX_SEV_TIO_EVIDENCE_H */
