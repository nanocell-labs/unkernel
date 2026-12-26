// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Nanocell Labs
/*
 * libkwzstd.c — LD_PRELOAD zstd shim offloading both one-shot and streaming
 * compress / decompress APIs to the host via /dev/kwaccel.
 *
 * Installed at /usr/lib/kw/libkwzstd.so (opt-in via LD_PRELOAD).
 *
 * Intercepted APIs:
 *   One-shot: ZSTD_compress, ZSTD_decompress, ZSTD_compressCCtx, ZSTD_decompressDCtx
 *   Streaming: ZSTD_compressStream2, ZSTD_compressStream, ZSTD_flushStream,
 *              ZSTD_endStream, ZSTD_decompressStream, ZSTD_freeCCtx, ZSTD_freeDCtx,
 *              ZSTD_freeCStream, ZSTD_freeDStream, ZSTD_CCtx_setParameter,
 *              ZSTD_CCtx_loadDictionary, ZSTD_CCtx_refCDict,
 *              ZSTD_DCtx_loadDictionary, ZSTD_DCtx_refDDict,
 *              ZSTD_CCtx_reset, ZSTD_DCtx_reset
 *
 * Custom dictionaries, unsupported parameters, frames with > 8 MiB windows,
 * handle exhaustion (> 64 streams/VM), and environments without /dev/kwaccel
 * fall back transparently to real libzstd via dlsym(RTLD_NEXT, ...).
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "kwaccel_stream.h"

#define KWZSTD_OFFLOAD_THRESHOLD 4096u
#define KWZSTD_ERR_GENERIC       ((size_t)-1)

/* Opaque libzstd context & buffer ABI types (no <zstd.h> dependency). */
typedef struct ZSTD_CCtx_s ZSTD_CCtx;
typedef struct ZSTD_DCtx_s ZSTD_DCtx;
typedef ZSTD_CCtx ZSTD_CStream;
typedef ZSTD_DCtx ZSTD_DStream;
typedef struct ZSTD_CDict_s ZSTD_CDict;
typedef struct ZSTD_DDict_s ZSTD_DDict;

typedef struct ZSTD_inBuffer_s {
	const void *src;
	size_t size;
	size_t pos;
} ZSTD_inBuffer;

typedef struct ZSTD_outBuffer_s {
	void *dst;
	size_t size;
	size_t pos;
} ZSTD_outBuffer;

typedef enum {
	KW_ZSTD_e_continue = 0,
	KW_ZSTD_e_flush = 1,
	KW_ZSTD_e_end = 2
} kw_zstd_end_directive;

/* ZSTD_c_compressionLevel = 100 in libzstd ABI. */
#define KW_ZSTD_C_COMPRESSION_LEVEL 100
/* ZSTD_reset_session_only = 1, ZSTD_reset_parameters = 2, ZSTD_reset_session_and_parameters = 3 */
#define KW_ZSTD_RESET_PARAMETERS    2

typedef size_t (*zstd_compress_fn)(void *, size_t, const void *, size_t, int);
typedef size_t (*zstd_decompress_fn)(void *, size_t, const void *, size_t);
typedef size_t (*zstd_compress_cctx_fn)(ZSTD_CCtx *, void *, size_t, const void *, size_t, int);
typedef size_t (*zstd_decompress_dctx_fn)(ZSTD_DCtx *, void *, size_t, const void *, size_t);

typedef size_t (*zstd_compress_stream2_fn)(ZSTD_CCtx *, ZSTD_outBuffer *, ZSTD_inBuffer *, int);
typedef size_t (*zstd_compress_stream_fn)(ZSTD_CStream *, ZSTD_outBuffer *, ZSTD_inBuffer *);
typedef size_t (*zstd_flush_stream_fn)(ZSTD_CStream *, ZSTD_outBuffer *);
typedef size_t (*zstd_end_stream_fn)(ZSTD_CStream *, ZSTD_outBuffer *);
typedef size_t (*zstd_decompress_stream_fn)(ZSTD_DCtx *, ZSTD_outBuffer *, ZSTD_inBuffer *);
typedef size_t (*zstd_free_cctx_fn)(ZSTD_CCtx *);
typedef size_t (*zstd_free_dctx_fn)(ZSTD_DCtx *);
typedef size_t (*zstd_cctx_set_param_fn)(ZSTD_CCtx *, int, int);
typedef size_t (*zstd_cctx_load_dict_fn)(ZSTD_CCtx *, const void *, size_t);
typedef size_t (*zstd_cctx_ref_cdict_fn)(ZSTD_CCtx *, const ZSTD_CDict *);
typedef size_t (*zstd_dctx_load_dict_fn)(ZSTD_DCtx *, const void *, size_t);
typedef size_t (*zstd_dctx_ref_ddict_fn)(ZSTD_DCtx *, const ZSTD_DDict *);
typedef size_t (*zstd_cctx_reset_fn)(ZSTD_CCtx *, int);
typedef size_t (*zstd_dctx_reset_fn)(ZSTD_DCtx *, int);

enum kwzstd_kind {
	KWZSTD_KIND_COMP = 1,
	KWZSTD_KIND_DECOMP = 2,
};

static pthread_once_t kwzstd_once = PTHREAD_ONCE_INIT;
static int kwzstd_fd = -1;
static int kwzstd_has_oneshot = 0;
static int kwzstd_has_stream = 0;
static uint32_t kwzstd_max_bytes = KWACCEL_MAX_OP_BYTES;
static struct kw_stream_table kwzstd_streams = KW_STREAM_TABLE_INIT;

static zstd_compress_fn real_ZSTD_compress;
static zstd_decompress_fn real_ZSTD_decompress;
static zstd_compress_cctx_fn real_ZSTD_compressCCtx;
static zstd_decompress_dctx_fn real_ZSTD_decompressDCtx;
static zstd_compress_stream2_fn real_ZSTD_compressStream2;
static zstd_compress_stream_fn real_ZSTD_compressStream;
static zstd_flush_stream_fn real_ZSTD_flushStream;
static zstd_end_stream_fn real_ZSTD_endStream;
static zstd_decompress_stream_fn real_ZSTD_decompressStream;
static zstd_free_cctx_fn real_ZSTD_freeCCtx;
static zstd_free_dctx_fn real_ZSTD_freeDCtx;
static zstd_free_cctx_fn real_ZSTD_freeCStream;
static zstd_free_dctx_fn real_ZSTD_freeDStream;
static zstd_cctx_set_param_fn real_ZSTD_CCtx_setParameter;
static zstd_cctx_load_dict_fn real_ZSTD_CCtx_loadDictionary;
static zstd_cctx_ref_cdict_fn real_ZSTD_CCtx_refCDict;
static zstd_dctx_load_dict_fn real_ZSTD_DCtx_loadDictionary;
static zstd_dctx_ref_ddict_fn real_ZSTD_DCtx_refDDict;
static zstd_cctx_reset_fn real_ZSTD_CCtx_reset;
static zstd_dctx_reset_fn real_ZSTD_DCtx_reset;

static void kwzstd_init_once(void)
{
	int saved_errno = errno;
	struct kwaccel_ioctl_req q;

	real_ZSTD_compress = (zstd_compress_fn)dlsym(RTLD_NEXT, "ZSTD_compress");
	real_ZSTD_decompress = (zstd_decompress_fn)dlsym(RTLD_NEXT, "ZSTD_decompress");
	real_ZSTD_compressCCtx = (zstd_compress_cctx_fn)dlsym(RTLD_NEXT, "ZSTD_compressCCtx");
	real_ZSTD_decompressDCtx = (zstd_decompress_dctx_fn)dlsym(RTLD_NEXT, "ZSTD_decompressDCtx");

	real_ZSTD_compressStream2 =
		(zstd_compress_stream2_fn)dlsym(RTLD_NEXT, "ZSTD_compressStream2");
	real_ZSTD_compressStream =
		(zstd_compress_stream_fn)dlsym(RTLD_NEXT, "ZSTD_compressStream");
	real_ZSTD_flushStream = (zstd_flush_stream_fn)dlsym(RTLD_NEXT, "ZSTD_flushStream");
	real_ZSTD_endStream = (zstd_end_stream_fn)dlsym(RTLD_NEXT, "ZSTD_endStream");
	real_ZSTD_decompressStream =
		(zstd_decompress_stream_fn)dlsym(RTLD_NEXT, "ZSTD_decompressStream");
	real_ZSTD_freeCCtx = (zstd_free_cctx_fn)dlsym(RTLD_NEXT, "ZSTD_freeCCtx");
	real_ZSTD_freeDCtx = (zstd_free_dctx_fn)dlsym(RTLD_NEXT, "ZSTD_freeDCtx");
	real_ZSTD_freeCStream = (zstd_free_cctx_fn)dlsym(RTLD_NEXT, "ZSTD_freeCStream");
	real_ZSTD_freeDStream = (zstd_free_dctx_fn)dlsym(RTLD_NEXT, "ZSTD_freeDStream");
	real_ZSTD_CCtx_setParameter =
		(zstd_cctx_set_param_fn)dlsym(RTLD_NEXT, "ZSTD_CCtx_setParameter");
	real_ZSTD_CCtx_loadDictionary =
		(zstd_cctx_load_dict_fn)dlsym(RTLD_NEXT, "ZSTD_CCtx_loadDictionary");
	real_ZSTD_CCtx_refCDict =
		(zstd_cctx_ref_cdict_fn)dlsym(RTLD_NEXT, "ZSTD_CCtx_refCDict");
	real_ZSTD_DCtx_loadDictionary =
		(zstd_dctx_load_dict_fn)dlsym(RTLD_NEXT, "ZSTD_DCtx_loadDictionary");
	real_ZSTD_DCtx_refDDict =
		(zstd_dctx_ref_ddict_fn)dlsym(RTLD_NEXT, "ZSTD_DCtx_refDDict");
	real_ZSTD_CCtx_reset = (zstd_cctx_reset_fn)dlsym(RTLD_NEXT, "ZSTD_CCtx_reset");
	real_ZSTD_DCtx_reset = (zstd_dctx_reset_fn)dlsym(RTLD_NEXT, "ZSTD_DCtx_reset");

	kwzstd_fd = open(KWACCEL_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (kwzstd_fd < 0) {
		errno = saved_errno;
		return;
	}

	memset(&q, 0, sizeof(q));
	q.opcode = KWACCEL_OP_QUERY;
	if (kwaccel_submit_ioctl(kwzstd_fd, &q) == 0 &&
	    (q.out_caps & (KWACCEL_CAP_ZSTD | KWACCEL_CAP_ZSTD_STREAM))) {
		kwzstd_has_oneshot = (q.out_caps & KWACCEL_CAP_ZSTD) != 0;
		kwzstd_has_stream = (q.out_caps & KWACCEL_CAP_ZSTD_STREAM) != 0;
		if (q.out_len > 0 && q.out_len <= KWACCEL_MAX_OP_BYTES)
			kwzstd_max_bytes = q.out_len;
	} else {
		close(kwzstd_fd);
		kwzstd_fd = -1;
	}

	errno = saved_errno;
}

__attribute__((destructor))
static void kwzstd_fini(void)
{
	if (kwzstd_fd >= 0) {
		kw_table_release_all(&kwzstd_streams, kwzstd_fd);
		close(kwzstd_fd);
		kwzstd_fd = -1;
		kwzstd_has_oneshot = 0;
		kwzstd_has_stream = 0;
	}
}

/* -------------------------------------------------------------------------
 * One-shot API offload
 * ------------------------------------------------------------------------- */

static int kwzstd_try_compress(void *dst, size_t dstCapacity,
			       const void *src, size_t srcSize,
			       int compressionLevel, size_t *written)
{
	struct kwaccel_ioctl_req req;
	int saved_errno, rc;

	if (!kwzstd_has_oneshot || !dst || !src)
		return -1;
	if (srcSize < KWZSTD_OFFLOAD_THRESHOLD || srcSize > kwzstd_max_bytes)
		return -1;
	if (dstCapacity == 0 || dstCapacity > kwzstd_max_bytes)
		return -1;
	if (compressionLevel < -7 || compressionLevel > 19)
		return -1;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ZSTD_COMPRESS;
	req.in_ptr = (uint64_t)(uintptr_t)src;
	req.in_len = (uint32_t)srcSize;
	req.out_ptr = (uint64_t)(uintptr_t)dst;
	req.out_cap = (uint32_t)dstCapacity;
	req.param = (int32_t)compressionLevel;

	rc = kwaccel_submit_ioctl(kwzstd_fd, &req);
	errno = saved_errno;
	if (rc < 0)
		return -1;

	*written = (size_t)req.out_len;
	return 0;
}

static int kwzstd_try_decompress(void *dst, size_t dstCapacity,
				 const void *src, size_t srcSize,
				 size_t *written)
{
	struct kwaccel_ioctl_req req;
	int saved_errno, rc;

	if (!kwzstd_has_oneshot || !dst || !src)
		return -1;
	if (srcSize < KWZSTD_OFFLOAD_THRESHOLD && dstCapacity < KWZSTD_OFFLOAD_THRESHOLD)
		return -1;
	if (srcSize == 0 || srcSize > kwzstd_max_bytes)
		return -1;
	if (dstCapacity == 0 || dstCapacity > kwzstd_max_bytes)
		return -1;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ZSTD_DECOMPRESS;
	req.in_ptr = (uint64_t)(uintptr_t)src;
	req.in_len = (uint32_t)srcSize;
	req.out_ptr = (uint64_t)(uintptr_t)dst;
	req.out_cap = (uint32_t)dstCapacity;

	rc = kwaccel_submit_ioctl(kwzstd_fd, &req);
	errno = saved_errno;
	if (rc < 0)
		return -1;

	*written = (size_t)req.out_len;
	return 0;
}

__attribute__((visibility("default")))
size_t ZSTD_compress(void *dst, size_t dstCapacity,
		     const void *src, size_t srcSize,
		     int compressionLevel)
{
	size_t out = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_compress(dst, dstCapacity, src, srcSize, compressionLevel, &out) == 0)
		return out;
	if (!real_ZSTD_compress)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_compress(dst, dstCapacity, src, srcSize, compressionLevel);
}

__attribute__((visibility("default")))
size_t ZSTD_decompress(void *dst, size_t dstCapacity,
		       const void *src, size_t srcSize)
{
	size_t out = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_decompress(dst, dstCapacity, src, srcSize, &out) == 0)
		return out;
	if (!real_ZSTD_decompress)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_decompress(dst, dstCapacity, src, srcSize);
}

__attribute__((visibility("default")))
size_t ZSTD_compressCCtx(ZSTD_CCtx *cctx,
			 void *dst, size_t dstCapacity,
			 const void *src, size_t srcSize,
			 int compressionLevel)
{
	size_t out = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (cctx &&
	    kwzstd_try_compress(dst, dstCapacity, src, srcSize, compressionLevel, &out) == 0)
		return out;
	if (!real_ZSTD_compressCCtx)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_compressCCtx(cctx, dst, dstCapacity, src, srcSize, compressionLevel);
}

__attribute__((visibility("default")))
size_t ZSTD_decompressDCtx(ZSTD_DCtx *dctx,
			   void *dst, size_t dstCapacity,
			   const void *src, size_t srcSize)
{
	size_t out = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (dctx &&
	    kwzstd_try_decompress(dst, dstCapacity, src, srcSize, &out) == 0)
		return out;
	if (!real_ZSTD_decompressDCtx)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_decompressDCtx(dctx, dst, dstCapacity, src, srcSize);
}

/* -------------------------------------------------------------------------
 * Streaming API offload (ZSTD_compressStream2 / ZSTD_decompressStream)
 * ------------------------------------------------------------------------- */

static void kwzstd_mark_bypass(const void *ctx, enum kwzstd_kind kind)
{
	struct kw_stream_slot *slot;
	uint32_t old_handle = 0;

	if (!ctx)
		return;
	pthread_mutex_lock(&kwzstd_streams.lock);
	slot = kw_table_alloc_locked(&kwzstd_streams, ctx);
	if (slot) {
		old_handle = slot->handle;
		slot->handle = 0;
		slot->kind = (uint8_t)kind;
		slot->bypass = 1;
	}
	pthread_mutex_unlock(&kwzstd_streams.lock);
	if (old_handle != 0)
		kwaccel_stream_free_handle(kwzstd_fd, old_handle);
}

static void kwzstd_drop_slot(const void *ctx)
{
	struct kw_stream_slot *slot;
	uint32_t old_handle = 0;

	if (!ctx)
		return;
	pthread_mutex_lock(&kwzstd_streams.lock);
	slot = kw_table_find_locked(&kwzstd_streams, ctx);
	if (slot) {
		old_handle = slot->handle;
		memset(slot, 0, sizeof(*slot));
	}
	pthread_mutex_unlock(&kwzstd_streams.lock);
	if (old_handle != 0)
		kwaccel_stream_free_handle(kwzstd_fd, old_handle);
}

static int kwzstd_try_compress_stream2(ZSTD_CCtx *cctx, ZSTD_outBuffer *output,
				       ZSTD_inBuffer *input, int endOp, size_t *ret_out)
{
	struct kw_stream_slot *slot;
	struct kwaccel_ioctl_req req;
	uint32_t handle = 0;
	int level = 3;
	int started = 0;
	size_t in_rem, out_rem;
	uint32_t in_len, out_cap, consumed, flags;
	int saved_errno, rc;

	if (!kwzstd_has_stream || !cctx || !output || !input)
		return -1;
	if (endOp < KW_ZSTD_e_continue || endOp > KW_ZSTD_e_end)
		return -1;
	if (input->pos > input->size || output->pos > output->size)
		return -1;

	pthread_mutex_lock(&kwzstd_streams.lock);
	slot = kw_table_alloc_locked(&kwzstd_streams, cctx);
	if (!slot || slot->bypass) {
		pthread_mutex_unlock(&kwzstd_streams.lock);
		return -1;
	}
	if (slot->kind == 0) {
		slot->kind = KWZSTD_KIND_COMP;
		slot->param0 = 3;
	}
	handle = slot->handle;
	level = slot->param0;
	started = slot->started;
	pthread_mutex_unlock(&kwzstd_streams.lock);

	if (handle == 0) {
		saved_errno = errno;
		memset(&req, 0, sizeof(req));
		req.opcode = KWACCEL_OP_ZSTD_COMP_INIT;
		req.param = (int32_t)level;
		rc = kwaccel_submit_ioctl(kwzstd_fd, &req);
		errno = saved_errno;
		if (rc < 0 || req.handle == 0)
			return -1;
		handle = req.handle;
		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, cctx);
		if (slot && !slot->bypass) {
			slot->handle = handle;
		} else {
			pthread_mutex_unlock(&kwzstd_streams.lock);
			kwaccel_stream_free_handle(kwzstd_fd, handle);
			return -1;
		}
		pthread_mutex_unlock(&kwzstd_streams.lock);
	}

	in_rem = input->size - input->pos;
	out_rem = output->size - output->pos;
	in_len = (in_rem > kwzstd_max_bytes) ? kwzstd_max_bytes : (uint32_t)in_rem;
	out_cap = (out_rem > kwzstd_max_bytes) ? kwzstd_max_bytes : (uint32_t)out_rem;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = (endOp == KW_ZSTD_e_end) ? KWACCEL_OP_ZSTD_STREAM_FINISH
					      : KWACCEL_OP_ZSTD_STREAM_UPDATE;
	req.handle = handle;
	req.in_ptr = in_len ? (uint64_t)(uintptr_t)((const uint8_t *)input->src + input->pos) : 0;
	req.in_len = in_len;
	req.out_ptr = out_cap ? (uint64_t)(uintptr_t)((uint8_t *)output->dst + output->pos) : 0;
	req.out_cap = out_cap;
	req.param = (int32_t)endOp;

	rc = kwaccel_submit_ioctl(kwzstd_fd, &req);
	errno = saved_errno;
	if (rc < 0) {
		if (!started) {
			kwzstd_mark_bypass(cctx, KWZSTD_KIND_COMP);
			return -1;
		}
		*ret_out = KWZSTD_ERR_GENERIC;
		return 0;
	}

	consumed = kwaccel_stream_in_consumed(req.out_caps);
	flags = kwaccel_stream_flags(req.out_caps);
	if (consumed > in_len || req.out_len > out_cap) {
		*ret_out = KWZSTD_ERR_GENERIC;
		return 0;
	}

	input->pos += consumed;
	output->pos += req.out_len;

	if (flags & KWACCEL_STREAM_EOF) {
		/* Frame finished: release handle so next frame on same CCtx starts fresh. */
		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, cctx);
		if (slot && slot->handle == handle) {
			slot->handle = 0;
			slot->started = 0;
		}
		pthread_mutex_unlock(&kwzstd_streams.lock);
		kwaccel_stream_free_handle(kwzstd_fd, handle);
		*ret_out = 0;
		return 0;
	}

	pthread_mutex_lock(&kwzstd_streams.lock);
	slot = kw_table_find_locked(&kwzstd_streams, cctx);
	if (slot)
		slot->started = 1;
	pthread_mutex_unlock(&kwzstd_streams.lock);

	/* Return remaining hint (non-zero when more output must be drained or input remains). */
	*ret_out = (flags & KWACCEL_STREAM_MORE_OUT) ? 1u
		 : (endOp == KW_ZSTD_e_continue ? 0u : 1u);
	return 0;
}

static int kwzstd_try_decompress_stream(ZSTD_DCtx *dctx, ZSTD_outBuffer *output,
					ZSTD_inBuffer *input, size_t *ret_out)
{
	struct kw_stream_slot *slot;
	struct kwaccel_ioctl_req req;
	uint32_t handle = 0;
	int started = 0;
	size_t in_rem, out_rem;
	uint32_t in_len, out_cap, consumed, flags;
	int saved_errno, rc;

	if (!kwzstd_has_stream || !dctx || !output || !input)
		return -1;
	if (input->pos > input->size || output->pos > output->size)
		return -1;

	pthread_mutex_lock(&kwzstd_streams.lock);
	slot = kw_table_alloc_locked(&kwzstd_streams, dctx);
	if (!slot || slot->bypass) {
		pthread_mutex_unlock(&kwzstd_streams.lock);
		return -1;
	}
	if (slot->kind == 0)
		slot->kind = KWZSTD_KIND_DECOMP;
	handle = slot->handle;
	started = slot->started;
	pthread_mutex_unlock(&kwzstd_streams.lock);

	if (handle == 0) {
		saved_errno = errno;
		memset(&req, 0, sizeof(req));
		req.opcode = KWACCEL_OP_ZSTD_DECOMP_INIT;
		req.param = 0;
		rc = kwaccel_submit_ioctl(kwzstd_fd, &req);
		errno = saved_errno;
		if (rc < 0 || req.handle == 0)
			return -1;
		handle = req.handle;
		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, dctx);
		if (slot && !slot->bypass) {
			slot->handle = handle;
		} else {
			pthread_mutex_unlock(&kwzstd_streams.lock);
			kwaccel_stream_free_handle(kwzstd_fd, handle);
			return -1;
		}
		pthread_mutex_unlock(&kwzstd_streams.lock);
	}

	in_rem = input->size - input->pos;
	out_rem = output->size - output->pos;
	in_len = (in_rem > kwzstd_max_bytes) ? kwzstd_max_bytes : (uint32_t)in_rem;
	out_cap = (out_rem > kwzstd_max_bytes) ? kwzstd_max_bytes : (uint32_t)out_rem;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ZSTD_STREAM_UPDATE;
	req.handle = handle;
	req.in_ptr = in_len ? (uint64_t)(uintptr_t)((const uint8_t *)input->src + input->pos) : 0;
	req.in_len = in_len;
	req.out_ptr = out_cap ? (uint64_t)(uintptr_t)((uint8_t *)output->dst + output->pos) : 0;
	req.out_cap = out_cap;
	req.param = 0;

	rc = kwaccel_submit_ioctl(kwzstd_fd, &req);
	if (rc < 0) {
		int err = errno;
		errno = saved_errno;
		/* Custom dict (-EOPNOTSUPP) or >8 MiB window (-E2BIG) before any output: fall back! */
		if (!started && (err == EOPNOTSUPP || err == E2BIG || err == ESTALE)) {
			kwzstd_mark_bypass(dctx, KWZSTD_KIND_DECOMP);
			return -1;
		}
		*ret_out = KWZSTD_ERR_GENERIC;
		return 0;
	}
	errno = saved_errno;

	consumed = kwaccel_stream_in_consumed(req.out_caps);
	flags = kwaccel_stream_flags(req.out_caps);
	if (consumed > in_len || req.out_len > out_cap) {
		*ret_out = KWZSTD_ERR_GENERIC;
		return 0;
	}

	input->pos += consumed;
	output->pos += req.out_len;

	if (flags & KWACCEL_STREAM_EOF) {
		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, dctx);
		if (slot && slot->handle == handle) {
			slot->handle = 0;
			slot->started = 0;
		}
		pthread_mutex_unlock(&kwzstd_streams.lock);
		kwaccel_stream_free_handle(kwzstd_fd, handle);
		*ret_out = 0;
		return 0;
	}

	if (consumed > 0 || req.out_len > 0) {
		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, dctx);
		if (slot)
			slot->started = 1;
		pthread_mutex_unlock(&kwzstd_streams.lock);
	}

	/* Standard libzstd hint: non-zero bytes desired for next call. */
	*ret_out = 4096u;
	return 0;
}

__attribute__((visibility("default")))
size_t ZSTD_compressStream2(ZSTD_CCtx *cctx, ZSTD_outBuffer *output,
			    ZSTD_inBuffer *input, int endOp)
{
	size_t ret = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_compress_stream2(cctx, output, input, endOp, &ret) == 0)
		return ret;
	if (!real_ZSTD_compressStream2)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_compressStream2(cctx, output, input, endOp);
}

__attribute__((visibility("default")))
size_t ZSTD_compressStream(ZSTD_CStream *zcs, ZSTD_outBuffer *output,
			   ZSTD_inBuffer *input)
{
	size_t ret = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_compress_stream2(zcs, output, input, KW_ZSTD_e_continue, &ret) == 0)
		return ret;
	if (!real_ZSTD_compressStream)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_compressStream(zcs, output, input);
}

__attribute__((visibility("default")))
size_t ZSTD_flushStream(ZSTD_CStream *zcs, ZSTD_outBuffer *output)
{
	ZSTD_inBuffer empty = { NULL, 0, 0 };
	size_t ret = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_compress_stream2(zcs, output, &empty, KW_ZSTD_e_flush, &ret) == 0)
		return ret;
	if (!real_ZSTD_flushStream)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_flushStream(zcs, output);
}

__attribute__((visibility("default")))
size_t ZSTD_endStream(ZSTD_CStream *zcs, ZSTD_outBuffer *output)
{
	ZSTD_inBuffer empty = { NULL, 0, 0 };
	size_t ret = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_compress_stream2(zcs, output, &empty, KW_ZSTD_e_end, &ret) == 0)
		return ret;
	if (!real_ZSTD_endStream)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_endStream(zcs, output);
}

__attribute__((visibility("default")))
size_t ZSTD_decompressStream(ZSTD_DCtx *dctx, ZSTD_outBuffer *output,
			     ZSTD_inBuffer *input)
{
	size_t ret = 0;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (kwzstd_try_decompress_stream(dctx, output, input, &ret) == 0)
		return ret;
	if (!real_ZSTD_decompressStream)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_decompressStream(dctx, output, input);
}

__attribute__((visibility("default")))
size_t ZSTD_freeCCtx(ZSTD_CCtx *cctx)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	kwzstd_drop_slot(cctx);
	if (!real_ZSTD_freeCCtx)
		return 0;
	return real_ZSTD_freeCCtx(cctx);
}

__attribute__((visibility("default")))
size_t ZSTD_freeDCtx(ZSTD_DCtx *dctx)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	kwzstd_drop_slot(dctx);
	if (!real_ZSTD_freeDCtx)
		return 0;
	return real_ZSTD_freeDCtx(dctx);
}

__attribute__((visibility("default")))
size_t ZSTD_freeCStream(ZSTD_CStream *zcs)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	kwzstd_drop_slot(zcs);
	if (real_ZSTD_freeCStream)
		return real_ZSTD_freeCStream(zcs);
	if (real_ZSTD_freeCCtx)
		return real_ZSTD_freeCCtx(zcs);
	return 0;
}

__attribute__((visibility("default")))
size_t ZSTD_freeDStream(ZSTD_DStream *zds)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	kwzstd_drop_slot(zds);
	if (real_ZSTD_freeDStream)
		return real_ZSTD_freeDStream(zds);
	if (real_ZSTD_freeDCtx)
		return real_ZSTD_freeDCtx(zds);
	return 0;
}

__attribute__((visibility("default")))
size_t ZSTD_CCtx_setParameter(ZSTD_CCtx *cctx, int param, int value)
{
	struct kw_stream_slot *slot;

	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (cctx) {
		if (param == KW_ZSTD_C_COMPRESSION_LEVEL && value >= -7 && value <= 19) {
			pthread_mutex_lock(&kwzstd_streams.lock);
			slot = kw_table_alloc_locked(&kwzstd_streams, cctx);
			if (slot) {
				slot->kind = KWZSTD_KIND_COMP;
				slot->param0 = value;
			}
			pthread_mutex_unlock(&kwzstd_streams.lock);
		} else {
			/* Custom parameters (windowLog, checksum, workers, etc.): fall back safely. */
			kwzstd_mark_bypass(cctx, KWZSTD_KIND_COMP);
		}
	}
	if (!real_ZSTD_CCtx_setParameter)
		return 0;
	return real_ZSTD_CCtx_setParameter(cctx, param, value);
}

__attribute__((visibility("default")))
size_t ZSTD_CCtx_loadDictionary(ZSTD_CCtx *cctx, const void *dict, size_t dictSize)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (dict && dictSize > 0)
		kwzstd_mark_bypass(cctx, KWZSTD_KIND_COMP);
	if (!real_ZSTD_CCtx_loadDictionary)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_CCtx_loadDictionary(cctx, dict, dictSize);
}

__attribute__((visibility("default")))
size_t ZSTD_CCtx_refCDict(ZSTD_CCtx *cctx, const ZSTD_CDict *cdict)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (cdict)
		kwzstd_mark_bypass(cctx, KWZSTD_KIND_COMP);
	if (!real_ZSTD_CCtx_refCDict)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_CCtx_refCDict(cctx, cdict);
}

__attribute__((visibility("default")))
size_t ZSTD_DCtx_loadDictionary(ZSTD_DCtx *dctx, const void *dict, size_t dictSize)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (dict && dictSize > 0)
		kwzstd_mark_bypass(dctx, KWZSTD_KIND_DECOMP);
	if (!real_ZSTD_DCtx_loadDictionary)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_DCtx_loadDictionary(dctx, dict, dictSize);
}

__attribute__((visibility("default")))
size_t ZSTD_DCtx_refDDict(ZSTD_DCtx *dctx, const ZSTD_DDict *ddict)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (ddict)
		kwzstd_mark_bypass(dctx, KWZSTD_KIND_DECOMP);
	if (!real_ZSTD_DCtx_refDDict)
		return KWZSTD_ERR_GENERIC;
	return real_ZSTD_DCtx_refDDict(dctx, ddict);
}

__attribute__((visibility("default")))
size_t ZSTD_CCtx_reset(ZSTD_CCtx *cctx, int reset)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (reset >= KW_ZSTD_RESET_PARAMETERS) {
		kwzstd_drop_slot(cctx);
	} else if (cctx) {
		struct kw_stream_slot *slot;
		uint32_t old_handle = 0;

		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, cctx);
		if (slot) {
			old_handle = slot->handle;
			slot->handle = 0;
			slot->started = 0;
		}
		pthread_mutex_unlock(&kwzstd_streams.lock);
		if (old_handle != 0)
			kwaccel_stream_free_handle(kwzstd_fd, old_handle);
	}
	if (!real_ZSTD_CCtx_reset)
		return 0;
	return real_ZSTD_CCtx_reset(cctx, reset);
}

__attribute__((visibility("default")))
size_t ZSTD_DCtx_reset(ZSTD_DCtx *dctx, int reset)
{
	pthread_once(&kwzstd_once, kwzstd_init_once);
	if (reset >= KW_ZSTD_RESET_PARAMETERS) {
		kwzstd_drop_slot(dctx);
	} else if (dctx) {
		struct kw_stream_slot *slot;
		uint32_t old_handle = 0;

		pthread_mutex_lock(&kwzstd_streams.lock);
		slot = kw_table_find_locked(&kwzstd_streams, dctx);
		if (slot) {
			old_handle = slot->handle;
			slot->handle = 0;
			slot->started = 0;
		}
		pthread_mutex_unlock(&kwzstd_streams.lock);
		if (old_handle != 0)
			kwaccel_stream_free_handle(kwzstd_fd, old_handle);
	}
	if (!real_ZSTD_DCtx_reset)
		return 0;
	return real_ZSTD_DCtx_reset(dctx, reset);
}
