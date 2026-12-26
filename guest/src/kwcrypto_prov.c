// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Nanocell Labs
/*
 * kwcrypto_prov.c — OpenSSL 3 provider module offloading bulk crypto via /dev/kwaccel.
 *
 * Installed at /usr/lib/aarch64-linux-gnu/ossl-modules/kwcrypto.so and activated
 * alongside the "default" provider via OPENSSL_CONF.
 *
 * Offloads payloads using the synchronous, non-suspending /dev/kwaccel ioctl ABI v1:
 *   - Digests:    SHA2-256, SHA2-512 (one-shot & streaming, >= 1 KiB)
 *   - AEADs:      AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305 (stateless one-shot, >= 1 KiB)
 *   - KeyExch:    X25519 (RFC 7748 scalar mult / ECDH)
 *   - Signatures: Ed25519 (verify & sign), ECDSA P-256 (SHA-256 verify),
 *                 RSA 2048..8192-bit (PKCS#1 v1.5 & PSS SHA-256/384/512 verify)
 *
 * Small buffers (< 1 KiB for symmetric), unsupported parameter shapes (e.g.
 * non-12B IV, > 64 KiB AAD, non-P-256 curves, RSA signing or < 2048-bit keys),
 * missing /dev/kwaccel, or -ESTALE after VM snapshot restore fall back
 * transparently to OpenSSL's "default" provider.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <openssl/bn.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include "kwaccel_stream.h"

#define KWCRYPTO_OFFLOAD_THRESHOLD    1024u

/* -------------------------------------------------------------------------
 * Provider context
 * ------------------------------------------------------------------------- */

struct kw_provctx {
	const OSSL_CORE_HANDLE *core;
	OSSL_LIB_CTX *libctx;
	int fd;
	uint64_t caps;
	uint32_t max_op_bytes;
	EVP_MD *sw_sha256;
	EVP_MD *sw_sha512;
	EVP_CIPHER *sw_aes128_gcm;
	EVP_CIPHER *sw_aes256_gcm;
	EVP_CIPHER *sw_chacha20;
	OSSL_ALGORITHM digests[3];
	OSSL_ALGORITHM ciphers[4];
	OSSL_ALGORITHM keymgmts[5];
	OSSL_ALGORITHM keyexchs[2];
	OSSL_ALGORITHM signatures[4];
};

static int kw_ioctl(int fd, struct kwaccel_ioctl_req *req)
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

static void kw_free_handle(int fd, uint32_t handle)
{
	struct kwaccel_ioctl_req req;

	if (fd < 0 || handle == 0)
		return;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_HANDLE_FREE;
	req.handle = handle;
	(void)kw_ioctl(fd, &req);
}

/* -------------------------------------------------------------------------
 * Digest implementation (SHA-256 / SHA-512)
 * ------------------------------------------------------------------------- */

struct kw_digest_ctx {
	struct kw_provctx *prov;
	int is_sha512;
	uint32_t handle;
	EVP_MD_CTX *sw_ctx;
	uint8_t stage[KWCRYPTO_OFFLOAD_THRESHOLD];
	size_t stage_len;
	int use_sw;
};

static EVP_MD *kw_sw_md(struct kw_provctx *prov, int is_sha512)
{
	return is_sha512 ? prov->sw_sha512 : prov->sw_sha256;
}

static int kw_digest_switch_to_sw(struct kw_digest_ctx *ctx)
{
	EVP_MD *md;

	if (ctx->sw_ctx)
		return 1;
	md = kw_sw_md(ctx->prov, ctx->is_sha512);
	if (!md)
		return 0;
	ctx->sw_ctx = EVP_MD_CTX_new();
	if (!ctx->sw_ctx)
		return 0;
	if (!EVP_DigestInit_ex2(ctx->sw_ctx, md, NULL)) {
		EVP_MD_CTX_free(ctx->sw_ctx);
		ctx->sw_ctx = NULL;
		return 0;
	}
	if (ctx->stage_len > 0) {
		if (!EVP_DigestUpdate(ctx->sw_ctx, ctx->stage, ctx->stage_len)) {
			EVP_MD_CTX_free(ctx->sw_ctx);
			ctx->sw_ctx = NULL;
			return 0;
		}
		ctx->stage_len = 0;
	}
	ctx->use_sw = 1;
	return 1;
}

static void *kw_digest_newctx_common(void *vprov, int is_sha512)
{
	struct kw_digest_ctx *ctx = calloc(1, sizeof(*ctx));

	if (!ctx)
		return NULL;
	ctx->prov = (struct kw_provctx *)vprov;
	ctx->is_sha512 = is_sha512;
	return ctx;
}

static void *kw_sha256_newctx(void *vprov)
{
	return kw_digest_newctx_common(vprov, 0);
}

static void *kw_sha512_newctx(void *vprov)
{
	return kw_digest_newctx_common(vprov, 1);
}

static void kw_digest_freectx(void *vctx)
{
	struct kw_digest_ctx *ctx = (struct kw_digest_ctx *)vctx;

	if (!ctx)
		return;
	if (ctx->handle)
		kw_free_handle(ctx->prov->fd, ctx->handle);
	if (ctx->sw_ctx)
		EVP_MD_CTX_free(ctx->sw_ctx);
	free(ctx);
}

static void *kw_digest_dupctx(void *vctx)
{
	struct kw_digest_ctx *src = (struct kw_digest_ctx *)vctx;
	struct kw_digest_ctx *dst;

	if (!src || src->handle != 0)
		return NULL; /* Live host handles are non-clonable; small/sw contexts duplicate cleanly. */

	dst = calloc(1, sizeof(*dst));
	if (!dst)
		return NULL;
	dst->prov = src->prov;
	dst->is_sha512 = src->is_sha512;
	dst->stage_len = src->stage_len;
	dst->use_sw = src->use_sw;
	if (src->stage_len > 0)
		memcpy(dst->stage, src->stage, src->stage_len);
	if (src->sw_ctx) {
		dst->sw_ctx = EVP_MD_CTX_new();
		if (!dst->sw_ctx || !EVP_MD_CTX_copy_ex(dst->sw_ctx, src->sw_ctx)) {
			kw_digest_freectx(dst);
			return NULL;
		}
	}
	return dst;
}

static int kw_digest_init(void *vctx, const OSSL_PARAM params[])
{
	struct kw_digest_ctx *ctx = (struct kw_digest_ctx *)vctx;

	(void)params;
	if (!ctx)
		return 0;
	if (ctx->handle) {
		kw_free_handle(ctx->prov->fd, ctx->handle);
		ctx->handle = 0;
	}
	if (ctx->sw_ctx) {
		EVP_MD_CTX_free(ctx->sw_ctx);
		ctx->sw_ctx = NULL;
	}
	ctx->stage_len = 0;
	ctx->use_sw = 0;
	return 1;
}

static int kw_digest_hw_feed(struct kw_digest_ctx *ctx, const uint8_t *buf, size_t len)
{
	uint32_t max_chunk = ctx->prov->max_op_bytes;
	uint32_t op = ctx->is_sha512 ? KWACCEL_OP_SHA512_UPDATE : KWACCEL_OP_SHA256_UPDATE;

	while (len > 0) {
		struct kwaccel_ioctl_req req;
		size_t chunk = len > max_chunk ? max_chunk : len;

		memset(&req, 0, sizeof(req));
		req.opcode = op;
		req.handle = ctx->handle;
		req.in_ptr = (uint64_t)(uintptr_t)buf;
		req.in_len = (uint32_t)chunk;
		if (kw_ioctl(ctx->prov->fd, &req) < 0)
			return -errno;
		buf += chunk;
		len -= chunk;
	}
	return 0;
}

static int kw_digest_update(void *vctx, const unsigned char *in, size_t inl)
{
	struct kw_digest_ctx *ctx = (struct kw_digest_ctx *)vctx;

	if (!ctx)
		return 0;
	if (inl == 0)
		return 1;
	if (ctx->use_sw)
		return EVP_DigestUpdate(ctx->sw_ctx, in, inl);

	if (ctx->handle == 0) {
		if (ctx->stage_len + inl < KWCRYPTO_OFFLOAD_THRESHOLD) {
			memcpy(ctx->stage + ctx->stage_len, in, inl);
			ctx->stage_len += inl;
			return 1;
		}
		/* Crossed 1 KiB threshold: promote to a host streaming handle. */
		struct kwaccel_ioctl_req req;

		memset(&req, 0, sizeof(req));
		req.opcode = ctx->is_sha512 ? KWACCEL_OP_SHA512_INIT : KWACCEL_OP_SHA256_INIT;
		if (kw_ioctl(ctx->prov->fd, &req) < 0 || req.handle == 0) {
			/* Transparent fallback (e.g. -EMFILE handle cap or -ESTALE). */
			if (!kw_digest_switch_to_sw(ctx))
				return 0;
			return EVP_DigestUpdate(ctx->sw_ctx, in, inl);
		}
		ctx->handle = req.handle;
		if (ctx->stage_len > 0) {
			if (kw_digest_hw_feed(ctx, ctx->stage, ctx->stage_len) < 0) {
				kw_free_handle(ctx->prov->fd, ctx->handle);
				ctx->handle = 0;
				if (!kw_digest_switch_to_sw(ctx))
					return 0;
				return EVP_DigestUpdate(ctx->sw_ctx, in, inl);
			}
			ctx->stage_len = 0;
		}
	}

	if (kw_digest_hw_feed(ctx, in, inl) < 0) {
		/* If a snapshot restore invalidated an in-flight handle (-ESTALE), fail cleanly. */
		ctx->handle = 0;
		return 0;
	}
	return 1;
}

static int kw_digest_final(void *vctx, unsigned char *out, size_t *outl, size_t outsz)
{
	struct kw_digest_ctx *ctx = (struct kw_digest_ctx *)vctx;
	size_t md_len;

	if (!ctx)
		return 0;
	md_len = ctx->is_sha512 ? 64u : 32u;
	if (outsz < md_len)
		return 0;

	if (ctx->handle != 0) {
		struct kwaccel_ioctl_req req;

		memset(&req, 0, sizeof(req));
		req.opcode = ctx->is_sha512 ? KWACCEL_OP_SHA512_FINAL : KWACCEL_OP_SHA256_FINAL;
		req.handle = ctx->handle;
		req.out_ptr = (uint64_t)(uintptr_t)out;
		req.out_cap = (uint32_t)md_len;
		ctx->handle = 0; /* FINAL consumes handle on host regardless of outcome. */
		if (kw_ioctl(ctx->prov->fd, &req) < 0 || req.out_len != md_len)
			return 0;
		if (outl)
			*outl = md_len;
		return 1;
	}

	/* Small (< 1 KiB) or already-software path: hash locally with zero ioctls. */
	if (!ctx->use_sw && !kw_digest_switch_to_sw(ctx))
		return 0;
	unsigned int sw_outl = 0;
	if (!EVP_DigestFinal_ex(ctx->sw_ctx, out, &sw_outl))
		return 0;
	if (outl)
		*outl = sw_outl;
	return 1;
}

static int kw_digest_oneshot_common(void *vprov, int is_sha512,
				    const unsigned char *in, size_t inl,
				    unsigned char *out, size_t *outl, size_t outsz)
{
	struct kw_provctx *prov = (struct kw_provctx *)vprov;
	size_t md_len = is_sha512 ? 64u : 32u;

	if (!prov || outsz < md_len)
		return 0;

	if (inl >= KWCRYPTO_OFFLOAD_THRESHOLD && inl <= prov->max_op_bytes) {
		struct kwaccel_ioctl_req req;

		memset(&req, 0, sizeof(req));
		req.opcode = is_sha512 ? KWACCEL_OP_SHA512_ONESHOT : KWACCEL_OP_SHA256_ONESHOT;
		req.in_ptr = (uint64_t)(uintptr_t)in;
		req.in_len = (uint32_t)inl;
		req.out_ptr = (uint64_t)(uintptr_t)out;
		req.out_cap = (uint32_t)md_len;
		if (kw_ioctl(prov->fd, &req) == 0 && req.out_len == md_len) {
			if (outl)
				*outl = md_len;
			return 1;
		}
	}

	/* Transparent fallback to OpenSSL default provider. */
	EVP_MD *md = kw_sw_md(prov, is_sha512);
	unsigned int sw_outl = 0;

	if (!md || !EVP_Digest(in, inl, out, &sw_outl, md, NULL))
		return 0;
	if (outl)
		*outl = sw_outl;
	return 1;
}

static int kw_sha256_digest(void *vprov, const unsigned char *in, size_t inl,
			    unsigned char *out, size_t *outl, size_t outsz)
{
	return kw_digest_oneshot_common(vprov, 0, in, inl, out, outl, outsz);
}

static int kw_sha512_digest(void *vprov, const unsigned char *in, size_t inl,
			    unsigned char *out, size_t *outl, size_t outsz)
{
	return kw_digest_oneshot_common(vprov, 1, in, inl, out, outl, outsz);
}

static int kw_digest_get_params_common(OSSL_PARAM params[], size_t blocksize, size_t mdsize)
{
	OSSL_PARAM *p;

	p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
	if (p && !OSSL_PARAM_set_size_t(p, blocksize))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
	if (p && !OSSL_PARAM_set_size_t(p, mdsize))
		return 0;
	return 1;
}

static int kw_sha256_get_params(OSSL_PARAM params[])
{
	return kw_digest_get_params_common(params, 64, 32);
}

static int kw_sha512_get_params(OSSL_PARAM params[])
{
	return kw_digest_get_params_common(params, 128, 64);
}

static const OSSL_PARAM *kw_digest_gettable_params(void *vprov)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
		OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
		OSSL_PARAM_END
	};
	(void)vprov;
	return table;
}

static const OSSL_DISPATCH kw_sha256_functions[] = {
	{ OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))kw_sha256_newctx },
	{ OSSL_FUNC_DIGEST_INIT, (void (*)(void))kw_digest_init },
	{ OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))kw_digest_update },
	{ OSSL_FUNC_DIGEST_FINAL, (void (*)(void))kw_digest_final },
	{ OSSL_FUNC_DIGEST_DIGEST, (void (*)(void))kw_sha256_digest },
	{ OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))kw_digest_freectx },
	{ OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))kw_digest_dupctx },
	{ OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))kw_sha256_get_params },
	{ OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))kw_digest_gettable_params },
	{ 0, NULL }
};

static const OSSL_DISPATCH kw_sha512_functions[] = {
	{ OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))kw_sha512_newctx },
	{ OSSL_FUNC_DIGEST_INIT, (void (*)(void))kw_digest_init },
	{ OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))kw_digest_update },
	{ OSSL_FUNC_DIGEST_FINAL, (void (*)(void))kw_digest_final },
	{ OSSL_FUNC_DIGEST_DIGEST, (void (*)(void))kw_sha512_digest },
	{ OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))kw_digest_freectx },
	{ OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))kw_digest_dupctx },
	{ OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))kw_sha512_get_params },
	{ OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))kw_digest_gettable_params },
	{ 0, NULL }
};

/* -------------------------------------------------------------------------
 * AEAD cipher implementation (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
 * ------------------------------------------------------------------------- */

enum kw_aead_kind {
	KW_AEAD_AES_128_GCM = 0,
	KW_AEAD_AES_256_GCM = 1,
	KW_AEAD_CHACHA20_POLY1305 = 2,
};

struct kw_aead_ctx {
	struct kw_provctx *prov;
	enum kw_aead_kind kind;
	int enc;
	uint8_t key[32];
	size_t key_len;
	int key_set;
	uint8_t iv[64];
	size_t iv_len;
	int iv_set;
	uint8_t tag[16];
	size_t tag_len;
	int tag_set;
	uint8_t *aad;
	size_t aad_len;
	size_t aad_cap;
	int hw_done;
	int hw_open_ok;
	EVP_CIPHER_CTX *sw_ctx;
};

static size_t kw_aead_keylen(enum kw_aead_kind kind)
{
	return kind == KW_AEAD_AES_128_GCM ? 16u : 32u;
}

static EVP_CIPHER *kw_sw_cipher(struct kw_provctx *prov, enum kw_aead_kind kind)
{
	switch (kind) {
	case KW_AEAD_AES_128_GCM:
		return prov->sw_aes128_gcm;
	case KW_AEAD_AES_256_GCM:
		return prov->sw_aes256_gcm;
	case KW_AEAD_CHACHA20_POLY1305:
		return prov->sw_chacha20;
	}
	return NULL;
}

static uint32_t kw_aead_opcode(enum kw_aead_kind kind, int enc)
{
	switch (kind) {
	case KW_AEAD_AES_128_GCM:
		return enc ? KWACCEL_OP_AES_128_GCM_SEAL : KWACCEL_OP_AES_128_GCM_OPEN;
	case KW_AEAD_AES_256_GCM:
		return enc ? KWACCEL_OP_AES_256_GCM_SEAL : KWACCEL_OP_AES_256_GCM_OPEN;
	case KW_AEAD_CHACHA20_POLY1305:
		return enc ? KWACCEL_OP_CHACHA20_POLY1305_SEAL : KWACCEL_OP_CHACHA20_POLY1305_OPEN;
	}
	return 0;
}

static int kw_aead_ensure_sw(struct kw_aead_ctx *ctx)
{
	EVP_CIPHER *cipher;
	int outl = 0;

	if (ctx->sw_ctx)
		return 1;
	cipher = kw_sw_cipher(ctx->prov, ctx->kind);
	if (!cipher)
		return 0;
	ctx->sw_ctx = EVP_CIPHER_CTX_new();
	if (!ctx->sw_ctx)
		return 0;
	if (!EVP_CipherInit_ex2(ctx->sw_ctx, cipher, NULL, NULL, ctx->enc, NULL))
		goto err;
	if (ctx->iv_len != 12 &&
	    !EVP_CIPHER_CTX_ctrl(ctx->sw_ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)ctx->iv_len, NULL))
		goto err;
	if (!EVP_CipherInit_ex2(ctx->sw_ctx, NULL,
				ctx->key_set ? ctx->key : NULL,
				ctx->iv_set ? ctx->iv : NULL,
				ctx->enc, NULL))
		goto err;
	if (!ctx->enc && ctx->tag_set &&
	    !EVP_CIPHER_CTX_ctrl(ctx->sw_ctx, EVP_CTRL_AEAD_SET_TAG, (int)ctx->tag_len, ctx->tag))
		goto err;
	if (ctx->aad_len > 0 &&
	    !EVP_CipherUpdate(ctx->sw_ctx, NULL, &outl, ctx->aad, (int)ctx->aad_len))
		goto err;
	return 1;
err:
	EVP_CIPHER_CTX_free(ctx->sw_ctx);
	ctx->sw_ctx = NULL;
	return 0;
}

static void *kw_aead_newctx_common(void *vprov, enum kw_aead_kind kind)
{
	struct kw_aead_ctx *ctx = calloc(1, sizeof(*ctx));

	if (!ctx)
		return NULL;
	ctx->prov = (struct kw_provctx *)vprov;
	ctx->kind = kind;
	ctx->key_len = kw_aead_keylen(kind);
	ctx->iv_len = 12;
	ctx->tag_len = 16;
	return ctx;
}

static void *kw_aes128_gcm_newctx(void *vprov)
{
	return kw_aead_newctx_common(vprov, KW_AEAD_AES_128_GCM);
}

static void *kw_aes256_gcm_newctx(void *vprov)
{
	return kw_aead_newctx_common(vprov, KW_AEAD_AES_256_GCM);
}

static void *kw_chacha20_newctx(void *vprov)
{
	return kw_aead_newctx_common(vprov, KW_AEAD_CHACHA20_POLY1305);
}

static void kw_aead_freectx(void *vctx)
{
	struct kw_aead_ctx *ctx = (struct kw_aead_ctx *)vctx;

	if (!ctx)
		return;
	if (ctx->sw_ctx)
		EVP_CIPHER_CTX_free(ctx->sw_ctx);
	free(ctx->aad);
	OPENSSL_cleanse(ctx->key, sizeof(ctx->key));
	OPENSSL_cleanse(ctx->tag, sizeof(ctx->tag));
	free(ctx);
}

static void *kw_aead_dupctx(void *vctx)
{
	struct kw_aead_ctx *src = (struct kw_aead_ctx *)vctx;
	struct kw_aead_ctx *dst;

	if (!src)
		return NULL;
	dst = calloc(1, sizeof(*dst));
	if (!dst)
		return NULL;
	*dst = *src;
	dst->aad = NULL;
	dst->sw_ctx = NULL;
	if (src->aad_len > 0) {
		dst->aad = malloc(src->aad_len);
		if (!dst->aad) {
			kw_aead_freectx(dst);
			return NULL;
		}
		memcpy(dst->aad, src->aad, src->aad_len);
		dst->aad_cap = src->aad_len;
	}
	if (src->sw_ctx) {
		dst->sw_ctx = EVP_CIPHER_CTX_new();
		if (!dst->sw_ctx || !EVP_CIPHER_CTX_copy(dst->sw_ctx, src->sw_ctx)) {
			kw_aead_freectx(dst);
			return NULL;
		}
	}
	return dst;
}

static int kw_aead_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
	struct kw_aead_ctx *ctx = (struct kw_aead_ctx *)vctx;
	const OSSL_PARAM *p;

	if (!ctx || !params)
		return 1;

	p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_IVLEN);
	if (p) {
		size_t ivl = 0;

		if (!OSSL_PARAM_get_size_t(p, &ivl) || ivl == 0 || ivl > sizeof(ctx->iv))
			return 0;
		ctx->iv_len = ivl;
		if (ctx->sw_ctx &&
		    !EVP_CIPHER_CTX_ctrl(ctx->sw_ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)ivl, NULL))
			return 0;
	}

	p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TAG);
	if (p) {
		if (p->data_type != OSSL_PARAM_OCTET_STRING || p->data_size > sizeof(ctx->tag))
			return 0;
		if (p->data) {
			memcpy(ctx->tag, p->data, p->data_size);
			ctx->tag_len = p->data_size;
			ctx->tag_set = 1;
			if (ctx->sw_ctx &&
			    !EVP_CIPHER_CTX_ctrl(ctx->sw_ctx, EVP_CTRL_AEAD_SET_TAG,
						 (int)ctx->tag_len, ctx->tag))
				return 0;
		}
	}

	/* TLS1_AAD record helper: delegate directly to default provider for exact TLS state. */
	p = OSSL_PARAM_locate_const(params, OSSL_CIPHER_PARAM_AEAD_TLS1_AAD);
	if (p) {
		if (!kw_aead_ensure_sw(ctx))
			return 0;
		if (!EVP_CIPHER_CTX_set_params(ctx->sw_ctx, params))
			return 0;
	}

	return 1;
}

static int kw_aead_get_ctx_params(void *vctx, OSSL_PARAM params[])
{
	struct kw_aead_ctx *ctx = (struct kw_aead_ctx *)vctx;
	OSSL_PARAM *p;

	if (!ctx)
		return 0;
	if (ctx->sw_ctx)
		return EVP_CIPHER_CTX_get_params(ctx->sw_ctx, params);

	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
	if (p && !OSSL_PARAM_set_size_t(p, ctx->iv_len))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
	if (p && !OSSL_PARAM_set_size_t(p, ctx->key_len))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAGLEN);
	if (p && !OSSL_PARAM_set_size_t(p, ctx->tag_len))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD_TAG);
	if (p) {
		if (!ctx->enc || !ctx->tag_set || p->data_type != OSSL_PARAM_OCTET_STRING ||
		    p->data_size == 0 || p->data_size > ctx->tag_len)
			return 0;
		memcpy(p->data, ctx->tag, p->data_size);
	}
	return 1;
}

static int kw_aead_init_common(void *vctx, int enc,
			       const unsigned char *key, size_t keylen,
			       const unsigned char *iv, size_t ivlen,
			       const OSSL_PARAM params[])
{
	struct kw_aead_ctx *ctx = (struct kw_aead_ctx *)vctx;

	if (!ctx)
		return 0;
	if (ctx->sw_ctx) {
		EVP_CIPHER_CTX_free(ctx->sw_ctx);
		ctx->sw_ctx = NULL;
	}
	ctx->enc = enc;
	ctx->aad_len = 0;
	ctx->hw_done = 0;
	ctx->hw_open_ok = 0;
	if (enc)
		ctx->tag_set = 0;

	if (params && !kw_aead_set_ctx_params(ctx, params))
		return 0;
	if (key) {
		if (keylen != ctx->key_len)
			return 0;
		memcpy(ctx->key, key, keylen);
		ctx->key_set = 1;
	}
	if (iv) {
		if (ivlen == 0 || ivlen > sizeof(ctx->iv))
			return 0;
		memcpy(ctx->iv, iv, ivlen);
		ctx->iv_len = ivlen;
		ctx->iv_set = 1;
	}
	return 1;
}

static int kw_aead_encrypt_init(void *vctx,
				const unsigned char *key, size_t keylen,
				const unsigned char *iv, size_t ivlen,
				const OSSL_PARAM params[])
{
	return kw_aead_init_common(vctx, 1, key, keylen, iv, ivlen, params);
}

static int kw_aead_decrypt_init(void *vctx,
				const unsigned char *key, size_t keylen,
				const unsigned char *iv, size_t ivlen,
				const OSSL_PARAM params[])
{
	return kw_aead_init_common(vctx, 0, key, keylen, iv, ivlen, params);
}

static int kw_aead_try_hw(struct kw_aead_ctx *ctx,
			  unsigned char *out, size_t *outl, size_t outsize,
			  const unsigned char *in, size_t inl)
{
	struct kwaccel_ioctl_req req;

	if (!ctx->key_set || !ctx->iv_set || ctx->iv_len != 12 || ctx->tag_len != 16)
		return -1;
	if (!ctx->enc && !ctx->tag_set)
		return -1; /* Tag not yet provided; fall back to software so late-tag works. */
	if (inl < KWCRYPTO_OFFLOAD_THRESHOLD || inl > ctx->prov->max_op_bytes || outsize < inl)
		return -1;
	if (ctx->aad_len > KWACCEL_MAX_AAD_BYTES)
		return -1;

	memset(&req, 0, sizeof(req));
	req.opcode = kw_aead_opcode(ctx->kind, ctx->enc);
	req.in_ptr = (uint64_t)(uintptr_t)in;
	req.in_len = (uint32_t)inl;
	req.out_ptr = (uint64_t)(uintptr_t)out;
	req.out_cap = (uint32_t)inl;
	req.key_ptr = (uint64_t)(uintptr_t)ctx->key;
	req.key_len = (uint32_t)ctx->key_len;
	req.nonce_ptr = (uint64_t)(uintptr_t)ctx->iv;
	req.nonce_len = 12;
	req.aad_ptr = ctx->aad_len ? (uint64_t)(uintptr_t)ctx->aad : 0;
	req.aad_len = (uint32_t)ctx->aad_len;
	req.tag_ptr = (uint64_t)(uintptr_t)ctx->tag;
	req.tag_len = 16;

	if (kw_ioctl(ctx->prov->fd, &req) < 0) {
		if (!ctx->enc && errno == EBADMSG) {
			/* Definitive authentication tag mismatch: report at final(). */
			ctx->hw_done = 1;
			ctx->hw_open_ok = 0;
			*outl = 0;
			return 0;
		}
		return -1; /* Transient/unsupported/ESTALE -> transparent software fallback. */
	}

	ctx->hw_done = 1;
	ctx->hw_open_ok = 1;
	if (ctx->enc)
		ctx->tag_set = 1;
	*outl = req.out_len;
	return 0;
}

static int kw_aead_update(void *vctx,
			  unsigned char *out, size_t *outl, size_t outsize,
			  const unsigned char *in, size_t inl)
{
	struct kw_aead_ctx *ctx = (struct kw_aead_ctx *)vctx;

	if (!ctx || !outl)
		return 0;
	*outl = 0;

	/* out == NULL conveys AAD in OpenSSL 3 AEAD API. */
	if (out == NULL) {
		if (ctx->sw_ctx) {
			int sw_outl = 0;

			if (!EVP_CipherUpdate(ctx->sw_ctx, NULL, &sw_outl, in, (int)inl))
				return 0;
			*outl = (size_t)sw_outl;
			return 1;
		}
		if (ctx->aad_len + inl > KWACCEL_MAX_AAD_BYTES) {
			if (!kw_aead_ensure_sw(ctx))
				return 0;
			int sw_outl = 0;
			if (!EVP_CipherUpdate(ctx->sw_ctx, NULL, &sw_outl, in, (int)inl))
				return 0;
			*outl = (size_t)sw_outl;
			return 1;
		}
		if (ctx->aad_len + inl > ctx->aad_cap) {
			size_t new_cap = ctx->aad_len + inl;
			uint8_t *nb = realloc(ctx->aad, new_cap);

			if (!nb)
				return 0;
			ctx->aad = nb;
			ctx->aad_cap = new_cap;
		}
		if (inl > 0) {
			memcpy(ctx->aad + ctx->aad_len, in, inl);
			ctx->aad_len += inl;
		}
		*outl = inl;
		return 1;
	}

	if (inl == 0)
		return 1;

	if (!ctx->sw_ctx && !ctx->hw_done) {
		if (kw_aead_try_hw(ctx, out, outl, outsize, in, inl) == 0)
			return 1;
	}

	if (ctx->hw_done)
		return 0; /* Multi-chunk after one-shot HW seal/open is unsupported. */

	if (!kw_aead_ensure_sw(ctx))
		return 0;
	if (outsize < inl)
		return 0;
	int sw_outl = 0;
	if (!EVP_CipherUpdate(ctx->sw_ctx, out, &sw_outl, in, (int)inl))
		return 0;
	*outl = (size_t)sw_outl;
	return 1;
}

static int kw_aead_final(void *vctx, unsigned char *out, size_t *outl, size_t outsize)
{
	struct kw_aead_ctx *ctx = (struct kw_aead_ctx *)vctx;

	if (!ctx || !outl)
		return 0;
	*outl = 0;

	if (ctx->hw_done)
		return ctx->enc ? 1 : ctx->hw_open_ok;

	if (!kw_aead_ensure_sw(ctx))
		return 0;
	int sw_outl = 0;
	(void)outsize;
	if (!EVP_CipherFinal_ex(ctx->sw_ctx, out, &sw_outl))
		return 0;
	*outl = (size_t)sw_outl;
	return 1;
}

static int kw_aead_cipher(void *vctx,
			  unsigned char *out, size_t *outl, size_t outsize,
			  const unsigned char *in, size_t inl)
{
	size_t fl = 0;

	if (!kw_aead_update(vctx, out, outl, outsize, in, inl))
		return 0;
	if (!kw_aead_final(vctx, out + *outl, &fl, outsize - *outl))
		return 0;
	*outl += fl;
	return 1;
}

static int kw_aead_get_params_common(OSSL_PARAM params[], size_t keylen, unsigned int mode)
{
	OSSL_PARAM *p;

	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_MODE);
	if (p && !OSSL_PARAM_set_uint(p, mode))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_KEYLEN);
	if (p && !OSSL_PARAM_set_size_t(p, keylen))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_BLOCK_SIZE);
	if (p && !OSSL_PARAM_set_size_t(p, 1))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_IVLEN);
	if (p && !OSSL_PARAM_set_size_t(p, 12))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_AEAD);
	if (p && !OSSL_PARAM_set_int(p, 1))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_CIPHER_PARAM_CUSTOM_IV);
	if (p && !OSSL_PARAM_set_int(p, 1))
		return 0;
	return 1;
}

static int kw_aes128_gcm_get_params(OSSL_PARAM params[])
{
	return kw_aead_get_params_common(params, 16, EVP_CIPH_GCM_MODE);
}

static int kw_aes256_gcm_get_params(OSSL_PARAM params[])
{
	return kw_aead_get_params_common(params, 32, EVP_CIPH_GCM_MODE);
}

static int kw_chacha20_get_params(OSSL_PARAM params[])
{
	return kw_aead_get_params_common(params, 32, 0);
}

static const OSSL_PARAM *kw_aead_gettable_params(void *vprov)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_uint(OSSL_CIPHER_PARAM_MODE, NULL),
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_BLOCK_SIZE, NULL),
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
		OSSL_PARAM_int(OSSL_CIPHER_PARAM_AEAD, NULL),
		OSSL_PARAM_int(OSSL_CIPHER_PARAM_CUSTOM_IV, NULL),
		OSSL_PARAM_END
	};
	(void)vprov;
	return table;
}

static const OSSL_PARAM *kw_aead_gettable_ctx_params(void *vctx, void *vprov)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_KEYLEN, NULL),
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_AEAD_TAGLEN, NULL),
		OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
		OSSL_PARAM_END
	};
	(void)vctx;
	(void)vprov;
	return table;
}

static const OSSL_PARAM *kw_aead_settable_ctx_params(void *vctx, void *vprov)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, NULL),
		OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, NULL, 0),
		OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TLS1_AAD, NULL, 0),
		OSSL_PARAM_END
	};
	(void)vctx;
	(void)vprov;
	return table;
}

#define KW_AEAD_DISPATCH(name, newfn, getparamsfn)                             \
static const OSSL_DISPATCH name[] = {                                          \
	{ OSSL_FUNC_CIPHER_NEWCTX, (void (*)(void))newfn },                    \
	{ OSSL_FUNC_CIPHER_ENCRYPT_INIT, (void (*)(void))kw_aead_encrypt_init }, \
	{ OSSL_FUNC_CIPHER_DECRYPT_INIT, (void (*)(void))kw_aead_decrypt_init }, \
	{ OSSL_FUNC_CIPHER_UPDATE, (void (*)(void))kw_aead_update },           \
	{ OSSL_FUNC_CIPHER_FINAL, (void (*)(void))kw_aead_final },             \
	{ OSSL_FUNC_CIPHER_CIPHER, (void (*)(void))kw_aead_cipher },           \
	{ OSSL_FUNC_CIPHER_FREECTX, (void (*)(void))kw_aead_freectx },         \
	{ OSSL_FUNC_CIPHER_DUPCTX, (void (*)(void))kw_aead_dupctx },           \
	{ OSSL_FUNC_CIPHER_GET_PARAMS, (void (*)(void))getparamsfn },          \
	{ OSSL_FUNC_CIPHER_GET_CTX_PARAMS, (void (*)(void))kw_aead_get_ctx_params }, \
	{ OSSL_FUNC_CIPHER_SET_CTX_PARAMS, (void (*)(void))kw_aead_set_ctx_params }, \
	{ OSSL_FUNC_CIPHER_GETTABLE_PARAMS, (void (*)(void))kw_aead_gettable_params }, \
	{ OSSL_FUNC_CIPHER_GETTABLE_CTX_PARAMS, (void (*)(void))kw_aead_gettable_ctx_params }, \
	{ OSSL_FUNC_CIPHER_SETTABLE_CTX_PARAMS, (void (*)(void))kw_aead_settable_ctx_params }, \
	{ 0, NULL }                                                            \
}

KW_AEAD_DISPATCH(kw_aes128_gcm_functions, kw_aes128_gcm_newctx, kw_aes128_gcm_get_params);
KW_AEAD_DISPATCH(kw_aes256_gcm_functions, kw_aes256_gcm_newctx, kw_aes256_gcm_get_params);
KW_AEAD_DISPATCH(kw_chacha20_functions, kw_chacha20_newctx, kw_chacha20_get_params);

/* -------------------------------------------------------------------------
 * Asymmetric Key Management (X25519, Ed25519, EC P-256, RSA public keys)
 * ------------------------------------------------------------------------- */

enum kw_key_kind {
	KW_KEY_X25519 = 1,
	KW_KEY_ED25519 = 2,
	KW_KEY_EC_P256 = 3,
	KW_KEY_RSA = 4,
};

struct kw_asym_key {
	struct kw_provctx *prov;
	enum kw_key_kind kind;
	uint8_t pub[128];
	size_t pub_len;
	uint8_t priv[64];
	size_t priv_len;
	uint8_t *rsa_n;
	size_t rsa_n_len;
	uint8_t *rsa_e;
	size_t rsa_e_len;
	int is_p256;
};

static void *kw_key_new_common(void *vprov, enum kw_key_kind kind)
{
	struct kw_asym_key *k = calloc(1, sizeof(*k));

	if (!k)
		return NULL;
	k->prov = (struct kw_provctx *)vprov;
	k->kind = kind;
	return k;
}

static void *kw_x25519_key_new(void *vprov)  { return kw_key_new_common(vprov, KW_KEY_X25519); }
static void *kw_ed25519_key_new(void *vprov) { return kw_key_new_common(vprov, KW_KEY_ED25519); }
static void *kw_ec_key_new(void *vprov)      { return kw_key_new_common(vprov, KW_KEY_EC_P256); }
static void *kw_rsa_key_new(void *vprov)     { return kw_key_new_common(vprov, KW_KEY_RSA); }

static void kw_asym_key_free(void *vkey)
{
	struct kw_asym_key *k = (struct kw_asym_key *)vkey;

	if (!k)
		return;
	OPENSSL_cleanse(k->priv, sizeof(k->priv));
	free(k->rsa_n);
	free(k->rsa_e);
	free(k);
}

static int kw_asym_key_has(const void *vkey, int selection)
{
	const struct kw_asym_key *k = (const struct kw_asym_key *)vkey;

	if (!k)
		return 0;
	if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
		if (k->kind == KW_KEY_X25519 || k->kind == KW_KEY_ED25519)
			return k->priv_len == 32;
		return 0; /* EC/RSA private ops delegate to default provider. */
	}
	if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
		if (k->kind == KW_KEY_RSA)
			return k->rsa_n_len >= 256 && k->rsa_e_len > 0;
		return k->pub_len > 0;
	}
	return 1;
}

static int kw_ecx_import(void *vkey, int selection, const OSSL_PARAM params[])
{
	struct kw_asym_key *k = (struct kw_asym_key *)vkey;
	const OSSL_PARAM *p;

	if (!k || !params)
		return 0;
	if (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) {
		p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
		if (p && p->data_type == OSSL_PARAM_OCTET_STRING && p->data && p->data_size == 32) {
			memcpy(k->pub, p->data, 32);
			k->pub_len = 32;
		}
	}
	if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) {
		p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PRIV_KEY);
		if (p && p->data_type == OSSL_PARAM_OCTET_STRING && p->data && p->data_size == 32) {
			memcpy(k->priv, p->data, 32);
			k->priv_len = 32;
		}
	}
	return (k->pub_len == 32 || k->priv_len == 32) ? 1 : 0;
}

static int kw_ec_import(void *vkey, int selection, const OSSL_PARAM params[])
{
	struct kw_asym_key *k = (struct kw_asym_key *)vkey;
	const OSSL_PARAM *p;

	if (!k || !params)
		return 0;
	/* Only accept public P-256 keys (uncompressed 65-byte SEC1); others stay in default. */
	if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
		return 0;
	p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_GROUP_NAME);
	if (p && p->data_type == OSSL_PARAM_UTF8_STRING && p->data) {
		const char *g = (const char *)p->data;

		if (strcmp(g, "prime256v1") == 0 || strcmp(g, "P-256") == 0 ||
		    strcmp(g, "secp256r1") == 0)
			k->is_p256 = 1;
		else
			return 0;
	}
	p = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_PUB_KEY);
	if (p && p->data_type == OSSL_PARAM_OCTET_STRING && p->data &&
	    p->data_size == 65 && ((const uint8_t *)p->data)[0] == 0x04) {
		memcpy(k->pub, p->data, 65);
		k->pub_len = 65;
	}
	return (k->is_p256 && k->pub_len == 65) ? 1 : 0;
}

static int kw_param_to_be_bytes(const OSSL_PARAM *p, uint8_t **out_buf, size_t *out_len,
				size_t max_len)
{
	BIGNUM *bn = NULL;
	int nbytes;
	uint8_t *buf;

	if (!p || !OSSL_PARAM_get_BN(p, &bn) || !bn)
		return 0;
	nbytes = BN_num_bytes(bn);
	if (nbytes <= 0 || (size_t)nbytes > max_len) {
		BN_free(bn);
		return 0;
	}
	buf = malloc((size_t)nbytes);
	if (!buf) {
		BN_free(bn);
		return 0;
	}
	BN_bn2bin(bn, buf);
	BN_free(bn);
	free(*out_buf);
	*out_buf = buf;
	*out_len = (size_t)nbytes;
	return 1;
}

static int kw_rsa_import(void *vkey, int selection, const OSSL_PARAM params[])
{
	struct kw_asym_key *k = (struct kw_asym_key *)vkey;
	const OSSL_PARAM *pn, *pe;

	if (!k || !params)
		return 0;
	/* Only accelerate public RSA verify (2048..8192-bit); private RSA stays in default. */
	if (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY)
		return 0;
	pn = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_N);
	pe = OSSL_PARAM_locate_const(params, OSSL_PKEY_PARAM_RSA_E);
	if (!pn || !pe)
		return 0;
	if (!kw_param_to_be_bytes(pn, &k->rsa_n, &k->rsa_n_len, 1024))
		return 0;
	if (!kw_param_to_be_bytes(pe, &k->rsa_e, &k->rsa_e_len, 16))
		return 0;
	if (k->rsa_n_len < 256)
		return 0;
	return 1;
}

static const OSSL_PARAM *kw_ecx_imexport_types(int selection)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, NULL, 0),
		OSSL_PARAM_END
	};
	(void)selection;
	return table;
}

static const OSSL_PARAM *kw_ec_imexport_types(int selection)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, NULL, 0),
		OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, NULL, 0),
		OSSL_PARAM_END
	};
	(void)selection;
	return table;
}

static const OSSL_PARAM *kw_rsa_imexport_types(int selection)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0),
		OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0),
		OSSL_PARAM_END
	};
	(void)selection;
	return table;
}

static const char *kw_x25519_query_op_name(int op) { (void)op; return "X25519"; }
static const char *kw_ed25519_query_op_name(int op) { (void)op; return "ED25519"; }
static const char *kw_ec_query_op_name(int op) { (void)op; return "ECDSA"; }
static const char *kw_rsa_query_op_name(int op) { (void)op; return "RSA"; }

static const OSSL_DISPATCH kw_x25519_keymgmt_functions[] = {
	{ OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))kw_x25519_key_new },
	{ OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))kw_asym_key_free },
	{ OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))kw_asym_key_has },
	{ OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))kw_ecx_import },
	{ OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))kw_ecx_imexport_types },
	{ OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))kw_x25519_query_op_name },
	{ 0, NULL }
};

static const OSSL_DISPATCH kw_ed25519_keymgmt_functions[] = {
	{ OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))kw_ed25519_key_new },
	{ OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))kw_asym_key_free },
	{ OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))kw_asym_key_has },
	{ OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))kw_ecx_import },
	{ OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))kw_ecx_imexport_types },
	{ OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))kw_ed25519_query_op_name },
	{ 0, NULL }
};

static const OSSL_DISPATCH kw_ec_keymgmt_functions[] = {
	{ OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))kw_ec_key_new },
	{ OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))kw_asym_key_free },
	{ OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))kw_asym_key_has },
	{ OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))kw_ec_import },
	{ OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))kw_ec_imexport_types },
	{ OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))kw_ec_query_op_name },
	{ 0, NULL }
};

static const OSSL_DISPATCH kw_rsa_keymgmt_functions[] = {
	{ OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))kw_rsa_key_new },
	{ OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))kw_asym_key_free },
	{ OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))kw_asym_key_has },
	{ OSSL_FUNC_KEYMGMT_IMPORT, (void (*)(void))kw_rsa_import },
	{ OSSL_FUNC_KEYMGMT_IMPORT_TYPES, (void (*)(void))kw_rsa_imexport_types },
	{ OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, (void (*)(void))kw_rsa_query_op_name },
	{ 0, NULL }
};

/* -------------------------------------------------------------------------
 * X25519 Key Exchange (OSSL_OP_KEYEXCH -> KWACCEL_OP_X25519)
 * ------------------------------------------------------------------------- */

struct kw_x25519_ctx {
	struct kw_provctx *prov;
	uint8_t priv[32];
	int priv_set;
	uint8_t peer_pub[32];
	int peer_set;
};

static void *kw_x25519_newctx(void *vprov)
{
	struct kw_x25519_ctx *ctx = calloc(1, sizeof(*ctx));

	if (ctx)
		ctx->prov = (struct kw_provctx *)vprov;
	return ctx;
}

static void kw_x25519_freectx(void *vctx)
{
	struct kw_x25519_ctx *ctx = (struct kw_x25519_ctx *)vctx;

	if (!ctx)
		return;
	OPENSSL_cleanse(ctx->priv, sizeof(ctx->priv));
	free(ctx);
}

static void *kw_x25519_dupctx(void *vctx)
{
	struct kw_x25519_ctx *src = (struct kw_x25519_ctx *)vctx;
	struct kw_x25519_ctx *dst;

	if (!src)
		return NULL;
	dst = calloc(1, sizeof(*dst));
	if (dst)
		*dst = *src;
	return dst;
}

static int kw_x25519_init(void *vctx, void *vkey, const OSSL_PARAM params[])
{
	struct kw_x25519_ctx *ctx = (struct kw_x25519_ctx *)vctx;
	struct kw_asym_key *k = (struct kw_asym_key *)vkey;

	(void)params;
	if (!ctx || !k || k->kind != KW_KEY_X25519 || k->priv_len != 32)
		return 0;
	memcpy(ctx->priv, k->priv, 32);
	ctx->priv_set = 1;
	return 1;
}

static int kw_x25519_set_peer(void *vctx, void *vpeer)
{
	struct kw_x25519_ctx *ctx = (struct kw_x25519_ctx *)vctx;
	struct kw_asym_key *k = (struct kw_asym_key *)vpeer;

	if (!ctx || !k || k->kind != KW_KEY_X25519 || k->pub_len != 32)
		return 0;
	memcpy(ctx->peer_pub, k->pub, 32);
	ctx->peer_set = 1;
	return 1;
}

static int kw_x25519_derive(void *vctx, unsigned char *secret, size_t *secretlen, size_t outlen)
{
	struct kw_x25519_ctx *ctx = (struct kw_x25519_ctx *)vctx;
	struct kwaccel_ioctl_req req;

	if (!ctx || !secretlen)
		return 0;
	if (!secret) {
		*secretlen = 32;
		return 1;
	}
	if (!ctx->priv_set || !ctx->peer_set || outlen < 32)
		return 0;

	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_X25519;
	req.key_ptr = (uint64_t)(uintptr_t)ctx->priv;
	req.key_len = 32;
	req.nonce_ptr = (uint64_t)(uintptr_t)ctx->peer_pub;
	req.nonce_len = 32;
	req.out_ptr = (uint64_t)(uintptr_t)secret;
	req.out_cap = 32;

	if (kw_ioctl(ctx->prov->fd, &req) < 0 || req.out_len != 32)
		return 0;
	*secretlen = 32;
	return 1;
}

static const OSSL_DISPATCH kw_x25519_keyexch_functions[] = {
	{ OSSL_FUNC_KEYEXCH_NEWCTX, (void (*)(void))kw_x25519_newctx },
	{ OSSL_FUNC_KEYEXCH_INIT, (void (*)(void))kw_x25519_init },
	{ OSSL_FUNC_KEYEXCH_SET_PEER, (void (*)(void))kw_x25519_set_peer },
	{ OSSL_FUNC_KEYEXCH_DERIVE, (void (*)(void))kw_x25519_derive },
	{ OSSL_FUNC_KEYEXCH_FREECTX, (void (*)(void))kw_x25519_freectx },
	{ OSSL_FUNC_KEYEXCH_DUPCTX, (void (*)(void))kw_x25519_dupctx },
	{ 0, NULL }
};

/* -------------------------------------------------------------------------
 * Asymmetric Signatures (Ed25519 verify/sign, ECDSA P-256 verify, RSA verify)
 * ------------------------------------------------------------------------- */

struct kw_sig_ctx {
	struct kw_provctx *prov;
	enum kw_key_kind kind;
	struct kw_asym_key *key; /* borrowed reference during op; owned copy below */
	uint8_t pub[128];
	size_t pub_len;
	uint8_t priv[64];
	size_t priv_len;
	uint8_t *rsa_n;
	size_t rsa_n_len;
	uint8_t *rsa_e;
	size_t rsa_e_len;
	int rsa_alg;     /* KWACCEL_RSA_* */
	int rsa_pad_pss;
	uint8_t *msg;
	size_t msg_len;
	size_t msg_cap;
};

static void *kw_sig_newctx_common(void *vprov, enum kw_key_kind kind)
{
	struct kw_sig_ctx *ctx = calloc(1, sizeof(*ctx));

	if (!ctx)
		return NULL;
	ctx->prov = (struct kw_provctx *)vprov;
	ctx->kind = kind;
	ctx->rsa_alg = KWACCEL_RSA_PKCS1_SHA256;
	return ctx;
}

static void *kw_ed25519_sig_newctx(void *vprov, const char *propq)
{
	(void)propq;
	return kw_sig_newctx_common(vprov, KW_KEY_ED25519);
}

static void *kw_ecdsa_sig_newctx(void *vprov, const char *propq)
{
	(void)propq;
	return kw_sig_newctx_common(vprov, KW_KEY_EC_P256);
}

static void *kw_rsa_sig_newctx(void *vprov, const char *propq)
{
	(void)propq;
	return kw_sig_newctx_common(vprov, KW_KEY_RSA);
}

static void kw_sig_freectx(void *vctx)
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;

	if (!ctx)
		return;
	OPENSSL_cleanse(ctx->priv, sizeof(ctx->priv));
	free(ctx->rsa_n);
	free(ctx->rsa_e);
	free(ctx->msg);
	free(ctx);
}

static int kw_sig_copy_key(struct kw_sig_ctx *ctx, const struct kw_asym_key *k)
{
	if (!ctx || !k || k->kind != ctx->kind)
		return 0;
	ctx->pub_len = k->pub_len;
	if (k->pub_len > 0)
		memcpy(ctx->pub, k->pub, k->pub_len);
	ctx->priv_len = k->priv_len;
	if (k->priv_len > 0)
		memcpy(ctx->priv, k->priv, k->priv_len);
	free(ctx->rsa_n);
	ctx->rsa_n = NULL;
	ctx->rsa_n_len = 0;
	free(ctx->rsa_e);
	ctx->rsa_e = NULL;
	ctx->rsa_e_len = 0;
	if (k->rsa_n_len > 0 && k->rsa_e_len > 0) {
		ctx->rsa_n = malloc(k->rsa_n_len);
		ctx->rsa_e = malloc(k->rsa_e_len);
		if (!ctx->rsa_n || !ctx->rsa_e)
			return 0;
		memcpy(ctx->rsa_n, k->rsa_n, k->rsa_n_len);
		memcpy(ctx->rsa_e, k->rsa_e, k->rsa_e_len);
		ctx->rsa_n_len = k->rsa_n_len;
		ctx->rsa_e_len = k->rsa_e_len;
	}
	ctx->msg_len = 0;
	return 1;
}

static int kw_sig_append_msg(struct kw_sig_ctx *ctx, const unsigned char *data, size_t datalen)
{
	size_t new_len;

	if (datalen == 0)
		return 1;
	if (!data || datalen > ctx->prov->max_op_bytes)
		return 0;
	new_len = ctx->msg_len + datalen;
	if (new_len < ctx->msg_len || new_len > ctx->prov->max_op_bytes)
		return 0;
	if (new_len > ctx->msg_cap) {
		size_t cap = ctx->msg_cap ? ctx->msg_cap * 2 : 4096u;
		uint8_t *nb;

		while (cap < new_len)
			cap *= 2;
		if (cap > ctx->prov->max_op_bytes)
			cap = ctx->prov->max_op_bytes;
		nb = realloc(ctx->msg, cap);
		if (!nb)
			return 0;
		ctx->msg = nb;
		ctx->msg_cap = cap;
	}
	memcpy(ctx->msg + ctx->msg_len, data, datalen);
	ctx->msg_len = new_len;
	return 1;
}

static int kw_ed25519_digest_verify_init(void *vctx, const char *mdname,
					 void *vkey, const OSSL_PARAM params[])
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	const struct kw_asym_key *k = (const struct kw_asym_key *)vkey;

	(void)params;
	if (mdname && mdname[0] != '\0')
		return 0; /* Pure Ed25519 takes NULL/empty mdname. */
	if (!k || k->pub_len != 32)
		return 0;
	return kw_sig_copy_key(ctx, k);
}

static int kw_ed25519_digest_sign_init(void *vctx, const char *mdname,
				       void *vkey, const OSSL_PARAM params[])
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	const struct kw_asym_key *k = (const struct kw_asym_key *)vkey;

	(void)params;
	if (mdname && mdname[0] != '\0')
		return 0;
	if (!k || k->priv_len != 32)
		return 0;
	return kw_sig_copy_key(ctx, k);
}

static int kw_ed25519_digest_verify(void *vctx, const unsigned char *sig, size_t siglen,
				    const unsigned char *tbs, size_t tbslen)
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	struct kwaccel_ioctl_req req;

	if (!ctx || !sig || siglen != 64 || ctx->pub_len != 32)
		return 0;
	if (tbslen > ctx->prov->max_op_bytes)
		return 0;

	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ED25519_VERIFY;
	req.key_ptr = (uint64_t)(uintptr_t)ctx->pub;
	req.key_len = 32;
	req.aad_ptr = (uint64_t)(uintptr_t)sig;
	req.aad_len = 64;
	req.in_ptr = tbslen ? (uint64_t)(uintptr_t)tbs : 0;
	req.in_len = (uint32_t)tbslen;

	return kw_ioctl(ctx->prov->fd, &req) == 0 ? 1 : 0;
}

static int kw_ed25519_digest_sign(void *vctx, unsigned char *sig, size_t *siglen,
				  size_t sigsize, const unsigned char *tbs, size_t tbslen)
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	struct kwaccel_ioctl_req req;

	if (!ctx || !siglen)
		return 0;
	if (!sig) {
		*siglen = 64;
		return 1;
	}
	if (sigsize < 64 || ctx->priv_len != 32 || tbslen > ctx->prov->max_op_bytes)
		return 0;

	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ED25519_SIGN;
	req.key_ptr = (uint64_t)(uintptr_t)ctx->priv;
	req.key_len = 32;
	req.in_ptr = tbslen ? (uint64_t)(uintptr_t)tbs : 0;
	req.in_len = (uint32_t)tbslen;
	req.out_ptr = (uint64_t)(uintptr_t)sig;
	req.out_cap = 64;

	if (kw_ioctl(ctx->prov->fd, &req) < 0 || req.out_len != 64)
		return 0;
	*siglen = 64;
	return 1;
}

static int kw_ecdsa_digest_verify_init(void *vctx, const char *mdname,
				       void *vkey, const OSSL_PARAM params[])
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	const struct kw_asym_key *k = (const struct kw_asym_key *)vkey;

	(void)params;
	if (!mdname || (strcasecmp(mdname, "SHA256") != 0 &&
			strcasecmp(mdname, "SHA2-256") != 0 &&
			strcasecmp(mdname, "SHA-256") != 0))
		return 0;
	if (!k || !k->is_p256 || k->pub_len != 65)
		return 0;
	return kw_sig_copy_key(ctx, k);
}

static int kw_sig_digest_verify_update(void *vctx, const unsigned char *data, size_t datalen)
{
	return kw_sig_append_msg((struct kw_sig_ctx *)vctx, data, datalen);
}

static int kw_ecdsa_do_verify(struct kw_sig_ctx *ctx, const unsigned char *sig, size_t siglen,
			      const unsigned char *msg, size_t msglen)
{
	uint8_t aad[256];
	struct kwaccel_ioctl_req req;
	uint16_t pk_len = (uint16_t)ctx->pub_len;
	uint16_t s_len;

	if (!sig || siglen == 0 || siglen > 128 || ctx->pub_len != 65 ||
	    msglen > ctx->prov->max_op_bytes)
		return 0;
	s_len = (uint16_t)siglen;
	aad[0] = (uint8_t)(pk_len & 0xFFu);
	aad[1] = (uint8_t)(pk_len >> 8);
	aad[2] = (uint8_t)(s_len & 0xFFu);
	aad[3] = (uint8_t)(s_len >> 8);
	memcpy(aad + 4, ctx->pub, pk_len);
	memcpy(aad + 4 + pk_len, sig, s_len);

	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ECDSA_P256_VERIFY;
	req.aad_ptr = (uint64_t)(uintptr_t)aad;
	req.aad_len = (uint32_t)(4u + pk_len + s_len);
	req.in_ptr = msglen ? (uint64_t)(uintptr_t)msg : 0;
	req.in_len = (uint32_t)msglen;
	req.param = KWACCEL_ECDSA_P256_ASN1;

	return kw_ioctl(ctx->prov->fd, &req) == 0 ? 1 : 0;
}

static int kw_ecdsa_digest_verify_final(void *vctx, const unsigned char *sig, size_t siglen)
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;

	if (!ctx)
		return 0;
	return kw_ecdsa_do_verify(ctx, sig, siglen, ctx->msg, ctx->msg_len);
}

static int kw_ecdsa_digest_verify(void *vctx, const unsigned char *sig, size_t siglen,
				  const unsigned char *tbs, size_t tbslen)
{
	return kw_ecdsa_do_verify((struct kw_sig_ctx *)vctx, sig, siglen, tbs, tbslen);
}

static int kw_rsa_parse_md(const char *mdname, int pss, int *out_alg)
{
	if (!mdname)
		return 0;
	if (strcasecmp(mdname, "SHA256") == 0 || strcasecmp(mdname, "SHA2-256") == 0 ||
	    strcasecmp(mdname, "SHA-256") == 0) {
		*out_alg = pss ? KWACCEL_RSA_PSS_SHA256 : KWACCEL_RSA_PKCS1_SHA256;
		return 1;
	}
	if (strcasecmp(mdname, "SHA384") == 0 || strcasecmp(mdname, "SHA2-384") == 0 ||
	    strcasecmp(mdname, "SHA-384") == 0) {
		*out_alg = pss ? KWACCEL_RSA_PSS_SHA384 : KWACCEL_RSA_PKCS1_SHA384;
		return 1;
	}
	if (strcasecmp(mdname, "SHA512") == 0 || strcasecmp(mdname, "SHA2-512") == 0 ||
	    strcasecmp(mdname, "SHA-512") == 0) {
		*out_alg = pss ? KWACCEL_RSA_PSS_SHA512 : KWACCEL_RSA_PKCS1_SHA512;
		return 1;
	}
	return 0;
}

static int kw_rsa_set_ctx_params(void *vctx, const OSSL_PARAM params[])
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	const OSSL_PARAM *p;

	if (!ctx || !params)
		return 1;
	p = OSSL_PARAM_locate_const(params, OSSL_SIGNATURE_PARAM_PAD_MODE);
	if (p) {
		if (p->data_type == OSSL_PARAM_UTF8_STRING && p->data) {
			const char *mode = (const char *)p->data;

			if (strcasecmp(mode, OSSL_PKEY_RSA_PAD_MODE_PSS) == 0) {
				ctx->rsa_pad_pss = 1;
				if (ctx->rsa_alg < 3)
					ctx->rsa_alg += 3;
			} else if (strcasecmp(mode, OSSL_PKEY_RSA_PAD_MODE_PKCSV15) == 0) {
				ctx->rsa_pad_pss = 0;
				if (ctx->rsa_alg >= 3)
					ctx->rsa_alg -= 3;
			} else {
				return 0;
			}
		} else {
			int pad = 0;

			if (!OSSL_PARAM_get_int(p, &pad))
				return 0;
			if (pad == RSA_PKCS1_PSS_PADDING) {
				ctx->rsa_pad_pss = 1;
				if (ctx->rsa_alg < 3)
					ctx->rsa_alg += 3;
			} else if (pad == RSA_PKCS1_PADDING) {
				ctx->rsa_pad_pss = 0;
				if (ctx->rsa_alg >= 3)
					ctx->rsa_alg -= 3;
			} else {
				return 0;
			}
		}
	}
	return 1;
}

static int kw_rsa_digest_verify_init(void *vctx, const char *mdname,
				     void *vkey, const OSSL_PARAM params[])
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;
	const struct kw_asym_key *k = (const struct kw_asym_key *)vkey;

	if (!ctx || !k || k->rsa_n_len < 256 || k->rsa_e_len == 0)
		return 0;
	ctx->rsa_pad_pss = 0;
	if (!kw_rsa_parse_md(mdname, 0, &ctx->rsa_alg))
		return 0;
	if (!kw_sig_copy_key(ctx, k))
		return 0;
	if (params && !kw_rsa_set_ctx_params(ctx, params))
		return 0;
	return 1;
}

static int kw_rsa_do_verify(struct kw_sig_ctx *ctx, const unsigned char *sig, size_t siglen,
			    const unsigned char *msg, size_t msglen)
{
	uint8_t *aad;
	size_t aad_len;
	struct kwaccel_ioctl_req req;
	int rc;

	if (!ctx || !sig || siglen == 0 || siglen > 1024 ||
	    ctx->rsa_n_len < 256 || ctx->rsa_e_len == 0 ||
	    msglen > ctx->prov->max_op_bytes)
		return 0;
	aad_len = 8u + ctx->rsa_n_len + ctx->rsa_e_len + siglen;
	if (aad_len > KWACCEL_MAX_AAD_BYTES)
		return 0;
	aad = malloc(aad_len);
	if (!aad)
		return 0;
	aad[0] = (uint8_t)(ctx->rsa_n_len & 0xFFu);
	aad[1] = (uint8_t)(ctx->rsa_n_len >> 8);
	aad[2] = (uint8_t)(ctx->rsa_e_len & 0xFFu);
	aad[3] = (uint8_t)(ctx->rsa_e_len >> 8);
	aad[4] = (uint8_t)(siglen & 0xFFu);
	aad[5] = (uint8_t)(siglen >> 8);
	aad[6] = 0;
	aad[7] = 0;
	memcpy(aad + 8, ctx->rsa_n, ctx->rsa_n_len);
	memcpy(aad + 8 + ctx->rsa_n_len, ctx->rsa_e, ctx->rsa_e_len);
	memcpy(aad + 8 + ctx->rsa_n_len + ctx->rsa_e_len, sig, siglen);

	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_RSA_VERIFY;
	req.aad_ptr = (uint64_t)(uintptr_t)aad;
	req.aad_len = (uint32_t)aad_len;
	req.in_ptr = msglen ? (uint64_t)(uintptr_t)msg : 0;
	req.in_len = (uint32_t)msglen;
	req.param = ctx->rsa_alg;

	rc = kw_ioctl(ctx->prov->fd, &req);
	free(aad);
	return rc == 0 ? 1 : 0;
}

static int kw_rsa_digest_verify_final(void *vctx, const unsigned char *sig, size_t siglen)
{
	struct kw_sig_ctx *ctx = (struct kw_sig_ctx *)vctx;

	if (!ctx)
		return 0;
	return kw_rsa_do_verify(ctx, sig, siglen, ctx->msg, ctx->msg_len);
}

static int kw_rsa_digest_verify(void *vctx, const unsigned char *sig, size_t siglen,
				const unsigned char *tbs, size_t tbslen)
{
	return kw_rsa_do_verify((struct kw_sig_ctx *)vctx, sig, siglen, tbs, tbslen);
}

static const OSSL_PARAM *kw_rsa_settable_ctx_params(void *vctx, void *vprov)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL, 0),
		OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_PAD_MODE, NULL),
		OSSL_PARAM_END
	};
	(void)vctx;
	(void)vprov;
	return table;
}

static const OSSL_DISPATCH kw_ed25519_sig_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))kw_ed25519_sig_newctx },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))kw_ed25519_digest_verify_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))kw_ed25519_digest_verify },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, (void (*)(void))kw_ed25519_digest_sign_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_SIGN, (void (*)(void))kw_ed25519_digest_sign },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))kw_sig_freectx },
	{ 0, NULL }
};

static const OSSL_DISPATCH kw_ecdsa_sig_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))kw_ecdsa_sig_newctx },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))kw_ecdsa_digest_verify_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))kw_sig_digest_verify_update },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))kw_ecdsa_digest_verify_final },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))kw_ecdsa_digest_verify },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))kw_sig_freectx },
	{ 0, NULL }
};

static const OSSL_DISPATCH kw_rsa_sig_functions[] = {
	{ OSSL_FUNC_SIGNATURE_NEWCTX, (void (*)(void))kw_rsa_sig_newctx },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_INIT, (void (*)(void))kw_rsa_digest_verify_init },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_UPDATE, (void (*)(void))kw_sig_digest_verify_update },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY_FINAL, (void (*)(void))kw_rsa_digest_verify_final },
	{ OSSL_FUNC_SIGNATURE_DIGEST_VERIFY, (void (*)(void))kw_rsa_digest_verify },
	{ OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, (void (*)(void))kw_rsa_set_ctx_params },
	{ OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, (void (*)(void))kw_rsa_settable_ctx_params },
	{ OSSL_FUNC_SIGNATURE_FREECTX, (void (*)(void))kw_sig_freectx },
	{ 0, NULL }
};

/* -------------------------------------------------------------------------
 * Provider lifecycle & dispatch
 * ------------------------------------------------------------------------- */

static const OSSL_PARAM *kw_gettable_params(void *vprov)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
		OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
		OSSL_PARAM_int(OSSL_PROV_PARAM_STATUS, NULL),
		OSSL_PARAM_END
	};
	(void)vprov;
	return table;
}

static int kw_get_params(void *vprov, OSSL_PARAM params[])
{
	OSSL_PARAM *p;

	(void)vprov;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
	if (p && !OSSL_PARAM_set_utf8_ptr(p, "kwcrypto paravirt offload provider"))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
	if (p && !OSSL_PARAM_set_utf8_ptr(p, "1.0.0"))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
	if (p && !OSSL_PARAM_set_int(p, 1))
		return 0;
	return 1;
}

static const OSSL_ALGORITHM *kw_query_operation(void *vprov, int operation_id, int *no_cache)
{
	struct kw_provctx *prov = (struct kw_provctx *)vprov;

	*no_cache = 0;
	if (!prov || prov->fd < 0 || prov->caps == 0)
		return NULL;
	switch (operation_id) {
	case OSSL_OP_DIGEST:
		return prov->digests[0].algorithm_names ? prov->digests : NULL;
	case OSSL_OP_CIPHER:
		return prov->ciphers[0].algorithm_names ? prov->ciphers : NULL;
	case OSSL_OP_KEYMGMT:
		return prov->keymgmts[0].algorithm_names ? prov->keymgmts : NULL;
	case OSSL_OP_KEYEXCH:
		return prov->keyexchs[0].algorithm_names ? prov->keyexchs : NULL;
	case OSSL_OP_SIGNATURE:
		return prov->signatures[0].algorithm_names ? prov->signatures : NULL;
	default:
		return NULL;
	}
}

static void kw_teardown(void *vprov)
{
	struct kw_provctx *prov = (struct kw_provctx *)vprov;

	if (!prov)
		return;
	if (prov->fd >= 0)
		close(prov->fd);
	EVP_MD_free(prov->sw_sha256);
	EVP_MD_free(prov->sw_sha512);
	EVP_CIPHER_free(prov->sw_aes128_gcm);
	EVP_CIPHER_free(prov->sw_aes256_gcm);
	EVP_CIPHER_free(prov->sw_chacha20);
	free(prov);
}

static const OSSL_DISPATCH kw_provider_dispatch[] = {
	{ OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))kw_teardown },
	{ OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))kw_gettable_params },
	{ OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))kw_get_params },
	{ OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))kw_query_operation },
	{ 0, NULL }
};

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle,
		       const OSSL_DISPATCH *in,
		       const OSSL_DISPATCH **out,
		       void **provctx)
{
	struct kw_provctx *ctx;
	OSSL_FUNC_core_get_libctx_fn *c_get_libctx = NULL;
	struct kwaccel_ioctl_req q;
	size_t di = 0, ci = 0, ki = 0, kei = 0, si = 0;

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return 0;
	ctx->core = handle;
	ctx->fd = -1;
	ctx->max_op_bytes = KWACCEL_MAX_OP_BYTES;

	for (; in && in->function_id != 0; in++) {
		if (in->function_id == OSSL_FUNC_CORE_GET_LIBCTX)
			c_get_libctx = OSSL_FUNC_core_get_libctx(in);
	}
	if (c_get_libctx)
		ctx->libctx = (OSSL_LIB_CTX *)c_get_libctx(handle);

	ctx->fd = open(KWACCEL_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (ctx->fd >= 0) {
		memset(&q, 0, sizeof(q));
		q.opcode = KWACCEL_OP_QUERY;
		if (kw_ioctl(ctx->fd, &q) == 0 && q.out_caps != 0) {
			ctx->caps = q.out_caps;
			if (q.out_len > 0 && q.out_len <= KWACCEL_MAX_OP_BYTES)
				ctx->max_op_bytes = q.out_len;
		} else {
			close(ctx->fd);
			ctx->fd = -1;
		}
	}

	if (ctx->fd >= 0 && ctx->caps != 0) {
		/* Fetch default-provider software fallbacks explicitly to avoid recursion. */
		if (ctx->caps & KWACCEL_CAP_SHA256) {
			ctx->sw_sha256 = EVP_MD_fetch(ctx->libctx, "SHA2-256", "provider=default");
			ctx->digests[di++] = (OSSL_ALGORITHM){
				"SHA2-256:SHA256:2.16.840.1.101.3.4.2.1",
				"provider=kwcrypto",
				kw_sha256_functions,
				"kwaccel SHA-256"
			};
		}
		if (ctx->caps & KWACCEL_CAP_SHA512) {
			ctx->sw_sha512 = EVP_MD_fetch(ctx->libctx, "SHA2-512", "provider=default");
			ctx->digests[di++] = (OSSL_ALGORITHM){
				"SHA2-512:SHA512:2.16.840.1.101.3.4.2.3",
				"provider=kwcrypto",
				kw_sha512_functions,
				"kwaccel SHA-512"
			};
		}
		if (ctx->caps & KWACCEL_CAP_AES_128_GCM) {
			ctx->sw_aes128_gcm = EVP_CIPHER_fetch(ctx->libctx, "AES-128-GCM", "provider=default");
			ctx->ciphers[ci++] = (OSSL_ALGORITHM){
				"AES-128-GCM:id-aes128-GCM:2.16.840.1.101.3.4.1.6",
				"provider=kwcrypto",
				kw_aes128_gcm_functions,
				"kwaccel AES-128-GCM"
			};
		}
		if (ctx->caps & KWACCEL_CAP_AES_256_GCM) {
			ctx->sw_aes256_gcm = EVP_CIPHER_fetch(ctx->libctx, "AES-256-GCM", "provider=default");
			ctx->ciphers[ci++] = (OSSL_ALGORITHM){
				"AES-256-GCM:id-aes256-GCM:2.16.840.1.101.3.4.1.46",
				"provider=kwcrypto",
				kw_aes256_gcm_functions,
				"kwaccel AES-256-GCM"
			};
		}
		if (ctx->caps & KWACCEL_CAP_CHACHA20_POLY1305) {
			ctx->sw_chacha20 = EVP_CIPHER_fetch(ctx->libctx, "ChaCha20-Poly1305", "provider=default");
			ctx->ciphers[ci++] = (OSSL_ALGORITHM){
				"ChaCha20-Poly1305:1.2.840.113549.1.9.16.3.18",
				"provider=kwcrypto",
				kw_chacha20_functions,
				"kwaccel ChaCha20-Poly1305"
			};
		}
		if (ctx->caps & KWACCEL_CAP_X25519) {
			ctx->keymgmts[ki++] = (OSSL_ALGORITHM){
				"X25519:1.3.101.110",
				"provider=kwcrypto",
				kw_x25519_keymgmt_functions,
				"kwaccel X25519 keymgmt"
			};
			ctx->keyexchs[kei++] = (OSSL_ALGORITHM){
				"X25519:1.3.101.110",
				"provider=kwcrypto",
				kw_x25519_keyexch_functions,
				"kwaccel X25519 keyexch"
			};
		}
		if (ctx->caps & KWACCEL_CAP_ED25519) {
			ctx->keymgmts[ki++] = (OSSL_ALGORITHM){
				"ED25519:1.3.101.112",
				"provider=kwcrypto",
				kw_ed25519_keymgmt_functions,
				"kwaccel Ed25519 keymgmt"
			};
			ctx->signatures[si++] = (OSSL_ALGORITHM){
				"ED25519:1.3.101.112",
				"provider=kwcrypto",
				kw_ed25519_sig_functions,
				"kwaccel Ed25519 signature"
			};
		}
		if (ctx->caps & KWACCEL_CAP_ECDSA_P256) {
			ctx->keymgmts[ki++] = (OSSL_ALGORITHM){
				"EC:id-ecPublicKey:1.2.840.10045.2.1",
				"provider=kwcrypto",
				kw_ec_keymgmt_functions,
				"kwaccel EC P-256 keymgmt"
			};
			ctx->signatures[si++] = (OSSL_ALGORITHM){
				"ECDSA",
				"provider=kwcrypto",
				kw_ecdsa_sig_functions,
				"kwaccel ECDSA P-256 verify"
			};
		}
		if (ctx->caps & KWACCEL_CAP_RSA_VERIFY) {
			ctx->keymgmts[ki++] = (OSSL_ALGORITHM){
				"RSA:rsaEncryption:1.2.840.113549.1.1.1",
				"provider=kwcrypto",
				kw_rsa_keymgmt_functions,
				"kwaccel RSA public keymgmt"
			};
			ctx->signatures[si++] = (OSSL_ALGORITHM){
				"RSA:rsaEncryption:1.2.840.113549.1.1.1",
				"provider=kwcrypto",
				kw_rsa_sig_functions,
				"kwaccel RSA verify"
			};
		}
	}

	*out = kw_provider_dispatch;
	*provctx = ctx;
	return 1;
}
