// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Nanocell Labs
/*
 * kwaccel_stream.h — Shared /dev/kwaccel ABI v1 + streaming compression &
 * asymmetric crypto definitions for guest LD_PRELOAD interposers and OpenSSL 3
 * provider (libkwzstd, libkwzlib, libkwlz4, kwcrypto_prov).
 */

#ifndef KWACCEL_STREAM_H
#define KWACCEL_STREAM_H

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>

#define KWACCEL_DEV_PATH              "/dev/kwaccel"
#define KWACCEL_ABI_VERSION           1u
#define KWACCEL_MAX_OP_BYTES          (16u * 1024u * 1024u)
#define KWACCEL_MAX_AAD_BYTES         (64u * 1024u)
#define KWACCEL_MAX_STREAM_HANDLES    64u

/* Query & legacy hash/AEAD/one-shot opcodes */
#define KWACCEL_OP_QUERY                  0x00u
#define KWACCEL_OP_SHA256_ONESHOT         0x10u
#define KWACCEL_OP_SHA256_INIT            0x11u
#define KWACCEL_OP_SHA256_UPDATE          0x12u
#define KWACCEL_OP_SHA256_FINAL           0x13u
#define KWACCEL_OP_SHA512_ONESHOT         0x18u
#define KWACCEL_OP_SHA512_INIT            0x19u
#define KWACCEL_OP_SHA512_UPDATE          0x1Au
#define KWACCEL_OP_SHA512_FINAL           0x1Bu
#define KWACCEL_OP_HANDLE_FREE            0x1Fu
#define KWACCEL_OP_AES_128_GCM_SEAL       0x20u
#define KWACCEL_OP_AES_128_GCM_OPEN       0x21u
#define KWACCEL_OP_AES_256_GCM_SEAL       0x22u
#define KWACCEL_OP_AES_256_GCM_OPEN       0x23u
#define KWACCEL_OP_CHACHA20_POLY1305_SEAL 0x24u
#define KWACCEL_OP_CHACHA20_POLY1305_OPEN 0x25u
#define KWACCEL_OP_ZSTD_COMPRESS          0x30u
#define KWACCEL_OP_ZSTD_DECOMPRESS        0x31u
#define KWACCEL_OP_ZLIB_COMPRESS          0x32u
#define KWACCEL_OP_ZLIB_DECOMPRESS        0x33u
#define KWACCEL_OP_LZ4_COMPRESS           0x34u
#define KWACCEL_OP_LZ4_DECOMPRESS         0x35u

/* Streaming compression opcodes (0x70..0x7F; zero collision with host_ext 0x40..0x6F) */
#define KWACCEL_OP_ZSTD_COMP_INIT         0x70u
#define KWACCEL_OP_ZSTD_DECOMP_INIT       0x71u
#define KWACCEL_OP_ZSTD_STREAM_UPDATE     0x72u
#define KWACCEL_OP_ZSTD_STREAM_FINISH     0x73u
#define KWACCEL_OP_ZLIB_DEFLATE_INIT      0x74u
#define KWACCEL_OP_ZLIB_INFLATE_INIT      0x75u
#define KWACCEL_OP_ZLIB_STREAM_UPDATE     0x76u
#define KWACCEL_OP_ZLIB_STREAM_FINISH     0x77u
#define KWACCEL_OP_LZ4F_COMP_INIT         0x78u
#define KWACCEL_OP_LZ4F_DECOMP_INIT       0x79u
#define KWACCEL_OP_LZ4F_STREAM_UPDATE     0x7Au
#define KWACCEL_OP_LZ4F_STREAM_FINISH     0x7Bu
#define KWACCEL_OP_STREAM_FREE            0x7Fu

/* Asymmetric crypto opcodes (0x80..0x8F) */
#define KWACCEL_OP_ED25519_VERIFY         0x80u
#define KWACCEL_OP_ED25519_SIGN           0x81u
#define KWACCEL_OP_X25519                 0x82u
#define KWACCEL_OP_ECDSA_P256_VERIFY      0x83u
#define KWACCEL_OP_RSA_VERIFY             0x84u

/* Capability bits returned in out_caps by KWACCEL_OP_QUERY */
#define KWACCEL_CAP_SHA256                (1ULL << 0)
#define KWACCEL_CAP_SHA512                (1ULL << 1)
#define KWACCEL_CAP_AES_128_GCM           (1ULL << 2)
#define KWACCEL_CAP_AES_256_GCM           (1ULL << 3)
#define KWACCEL_CAP_CHACHA20_POLY1305     (1ULL << 4)
#define KWACCEL_CAP_ZSTD                  (1ULL << 5)
#define KWACCEL_CAP_ZLIB                  (1ULL << 6)
#define KWACCEL_CAP_LZ4                   (1ULL << 7)
#define KWACCEL_CAP_ZSTD_STREAM           (1ULL << 8)
#define KWACCEL_CAP_ZLIB_STREAM           (1ULL << 9)
#define KWACCEL_CAP_LZ4_STREAM            (1ULL << 10)
#define KWACCEL_CAP_ED25519               (1ULL << 11)
#define KWACCEL_CAP_X25519                (1ULL << 12)
#define KWACCEL_CAP_ECDSA_P256            (1ULL << 13)
#define KWACCEL_CAP_RSA_VERIFY            (1ULL << 14)

/* Streaming status flags returned in upper 32 bits of req.out_caps */
#define KWACCEL_STREAM_EOF                (1u << 0)
#define KWACCEL_STREAM_MORE_OUT           (1u << 1)

/* RSA_VERIFY param algorithm selectors */
#define KWACCEL_RSA_PKCS1_SHA256          0
#define KWACCEL_RSA_PKCS1_SHA384          1
#define KWACCEL_RSA_PKCS1_SHA512          2
#define KWACCEL_RSA_PSS_SHA256            3
#define KWACCEL_RSA_PSS_SHA384            4
#define KWACCEL_RSA_PSS_SHA512            5

/* ECDSA_P256_VERIFY param format selectors */
#define KWACCEL_ECDSA_P256_ASN1           0
#define KWACCEL_ECDSA_P256_FIXED          1

struct kwaccel_ioctl_req {
	uint32_t abi_version;
	uint32_t opcode;
	uint32_t flags;
	uint32_t handle;
	uint64_t in_ptr;
	uint32_t in_len;
	uint32_t out_cap;
	uint64_t out_ptr;
	uint64_t key_ptr;
	uint32_t key_len;
	uint32_t nonce_len;
	uint64_t nonce_ptr;
	uint64_t aad_ptr;
	uint32_t aad_len;
	uint32_t tag_len;
	uint64_t tag_ptr;
	uint32_t out_len;
	int32_t  param;
	uint64_t out_caps;
};

#define KWACCEL_IOC_MAGIC 'K'
#define KWACCEL_IOC_OP    _IOWR(KWACCEL_IOC_MAGIC, 0x01, struct kwaccel_ioctl_req)

_Static_assert(sizeof(struct kwaccel_ioctl_req) == 104,
	       "kwaccel_ioctl_req ABI size must be 104 bytes");

static inline int kwaccel_submit_ioctl(int fd, struct kwaccel_ioctl_req *req)
{
	int rc;

	if (fd < 0) {
		errno = ENODEV;
		return -1;
	}
	req->abi_version = KWACCEL_ABI_VERSION;
	req->flags = 0;
	do {
		rc = ioctl(fd, KWACCEL_IOC_OP, req);
	} while (rc < 0 && errno == EINTR);
	return rc;
}

static inline void kwaccel_stream_free_handle(int fd, uint32_t handle)
{
	struct kwaccel_ioctl_req req;
	int saved_errno;

	if (fd < 0 || handle == 0)
		return;
	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_STREAM_FREE;
	req.handle = handle;
	(void)kwaccel_submit_ioctl(fd, &req);
	errno = saved_errno;
}

static inline uint32_t kwaccel_stream_in_consumed(uint64_t out_caps)
{
	return (uint32_t)(out_caps & 0xFFFFFFFFULL);
}

static inline uint32_t kwaccel_stream_flags(uint64_t out_caps)
{
	return (uint32_t)(out_caps >> 32);
}

static inline int32_t kwaccel_zlib_pack_param(int level, int window_bits)
{
	uint32_t lo = (uint32_t)(int8_t)level & 0xFFu;
	uint32_t hi = (uint32_t)(int8_t)window_bits & 0xFFu;
	return (int32_t)((hi << 8) | lo);
}

static inline int32_t kwaccel_lz4f_pack_param(uint32_t bsid, int content_csum, int block_csum)
{
	uint32_t v = bsid & 0x0Fu;
	if (content_csum)
		v |= (1u << 4);
	if (block_csum)
		v |= (1u << 5);
	return (int32_t)v;
}

/*
 * Fixed-capacity (64-slot) thread-safe pointer -> host stream handle table.
 * Matches host KWACCEL_MAX_STREAM_HANDLES with zero heap allocation per stream.
 */
struct kw_stream_slot {
	const void *key;
	uint32_t handle;
	int32_t  param0;
	int32_t  param1;
	uint8_t  in_use;
	uint8_t  kind;
	uint8_t  bypass;
	uint8_t  started;
	uint8_t  ended;
};

struct kw_stream_table {
	pthread_mutex_t lock;
	struct kw_stream_slot slots[KWACCEL_MAX_STREAM_HANDLES];
};

#define KW_STREAM_TABLE_INIT { .lock = PTHREAD_MUTEX_INITIALIZER }

static inline struct kw_stream_slot *kw_table_find_locked(struct kw_stream_table *t,
							  const void *key)
{
	uint32_t i;

	if (!key)
		return NULL;
	for (i = 0; i < KWACCEL_MAX_STREAM_HANDLES; i++) {
		if (t->slots[i].in_use && t->slots[i].key == key)
			return &t->slots[i];
	}
	return NULL;
}

static inline struct kw_stream_slot *kw_table_alloc_locked(struct kw_stream_table *t,
							   const void *key)
{
	uint32_t i;
	struct kw_stream_slot *existing = kw_table_find_locked(t, key);

	if (existing)
		return existing;
	for (i = 0; i < KWACCEL_MAX_STREAM_HANDLES; i++) {
		if (!t->slots[i].in_use) {
			memset(&t->slots[i], 0, sizeof(t->slots[i]));
			t->slots[i].in_use = 1;
			t->slots[i].key = key;
			return &t->slots[i];
		}
	}
	return NULL;
}

static inline void kw_table_release_all(struct kw_stream_table *t, int fd)
{
	uint32_t i;

	pthread_mutex_lock(&t->lock);
	for (i = 0; i < KWACCEL_MAX_STREAM_HANDLES; i++) {
		if (t->slots[i].in_use) {
			if (t->slots[i].handle != 0)
				kwaccel_stream_free_handle(fd, t->slots[i].handle);
			memset(&t->slots[i], 0, sizeof(t->slots[i]));
		}
	}
	pthread_mutex_unlock(&t->lock);
}

#endif /* KWACCEL_STREAM_H */
