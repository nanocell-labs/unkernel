// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Nanocell Labs
/*
 * libkwlz4.c — LD_PRELOAD LZ4 shim offloading both one-shot block APIs
 * (LZ4_compress_default, LZ4_compress_fast, LZ4_decompress_safe) and streaming
 * LZ4 Frame APIs (LZ4F_compressBegin/Update/flush/End, LZ4F_decompress) to the
 * host via /dev/kwaccel.
 *
 * Installed at /usr/lib/kw/libkwlz4.so (opt-in via LD_PRELOAD).
 *
 * Custom dictionaries, unsupported preferences, handle exhaustion (> 64 streams/VM),
 * and environments without /dev/kwaccel fall back transparently to real liblz4
 * via dlsym(RTLD_NEXT, ...).
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "kwaccel_stream.h"

#define KWLZ4_OFFLOAD_THRESHOLD    4096u
#define KWLZ4_ACCEL_DEFAULT        1
#define KWLZ4_ACCEL_MAX            65537
#define KWLZ4F_ERR_GENERIC         ((size_t)-1)

/* Opaque liblz4 frame ABI types (no <lz4.h> / <lz4frame.h> dependency). */
typedef struct LZ4F_cctx_s LZ4F_cctx;
typedef struct LZ4F_dctx_s LZ4F_dctx;

struct kw_lz4f_frame_info {
	uint32_t blockSizeID;
	uint32_t blockMode;
	uint32_t contentChecksumFlag;
	uint32_t frameType;
	uint64_t contentSize;
	uint32_t dictID;
	uint32_t blockChecksumFlag;
};

struct kw_lz4f_preferences {
	struct kw_lz4f_frame_info frameInfo;
	int compressionLevel;
	unsigned autoFlush;
	unsigned favorDecSpeed;
	unsigned reserved[3];
};

typedef int (*lz4_compress_default_fn)(const char *, char *, int, int);
typedef int (*lz4_compress_fast_fn)(const char *, char *, int, int, int);
typedef int (*lz4_decompress_safe_fn)(const char *, char *, int, int);

typedef size_t (*lz4f_free_cctx_fn)(LZ4F_cctx *);
typedef size_t (*lz4f_compress_begin_fn)(LZ4F_cctx *, void *, size_t,
					 const struct kw_lz4f_preferences *);
typedef size_t (*lz4f_compress_update_fn)(LZ4F_cctx *, void *, size_t,
					  const void *, size_t, const void *);
typedef size_t (*lz4f_flush_fn)(LZ4F_cctx *, void *, size_t, const void *);
typedef size_t (*lz4f_compress_end_fn)(LZ4F_cctx *, void *, size_t, const void *);
typedef size_t (*lz4f_free_dctx_fn)(LZ4F_dctx *);
typedef size_t (*lz4f_decompress_fn)(LZ4F_dctx *, void *, size_t *,
				     const void *, size_t *, const void *);

enum kwlz4_kind {
	KWLZ4_KIND_COMP = 1,
	KWLZ4_KIND_DECOMP = 2,
};

static pthread_once_t kwlz4_once = PTHREAD_ONCE_INIT;
static int kwlz4_fd = -1;
static int kwlz4_has_oneshot = 0;
static int kwlz4_has_stream = 0;
static uint32_t kwlz4_max_bytes = KWACCEL_MAX_OP_BYTES;
static struct kw_stream_table kwlz4_streams = KW_STREAM_TABLE_INIT;

static lz4_compress_default_fn real_LZ4_compress_default;
static lz4_compress_fast_fn real_LZ4_compress_fast;
static lz4_decompress_safe_fn real_LZ4_decompress_safe;

static lz4f_free_cctx_fn real_LZ4F_freeCompressionContext;
static lz4f_compress_begin_fn real_LZ4F_compressBegin;
static lz4f_compress_update_fn real_LZ4F_compressUpdate;
static lz4f_flush_fn real_LZ4F_flush;
static lz4f_compress_end_fn real_LZ4F_compressEnd;
static lz4f_free_dctx_fn real_LZ4F_freeDecompressionContext;
static lz4f_decompress_fn real_LZ4F_decompress;

static void kwlz4_init_once(void)
{
	int saved_errno = errno;
	struct kwaccel_ioctl_req q;

	real_LZ4_compress_default =
		(lz4_compress_default_fn)dlsym(RTLD_NEXT, "LZ4_compress_default");
	real_LZ4_compress_fast =
		(lz4_compress_fast_fn)dlsym(RTLD_NEXT, "LZ4_compress_fast");
	real_LZ4_decompress_safe =
		(lz4_decompress_safe_fn)dlsym(RTLD_NEXT, "LZ4_decompress_safe");

	real_LZ4F_freeCompressionContext =
		(lz4f_free_cctx_fn)dlsym(RTLD_NEXT, "LZ4F_freeCompressionContext");
	real_LZ4F_compressBegin =
		(lz4f_compress_begin_fn)dlsym(RTLD_NEXT, "LZ4F_compressBegin");
	real_LZ4F_compressUpdate =
		(lz4f_compress_update_fn)dlsym(RTLD_NEXT, "LZ4F_compressUpdate");
	real_LZ4F_flush = (lz4f_flush_fn)dlsym(RTLD_NEXT, "LZ4F_flush");
	real_LZ4F_compressEnd = (lz4f_compress_end_fn)dlsym(RTLD_NEXT, "LZ4F_compressEnd");
	real_LZ4F_freeDecompressionContext =
		(lz4f_free_dctx_fn)dlsym(RTLD_NEXT, "LZ4F_freeDecompressionContext");
	real_LZ4F_decompress = (lz4f_decompress_fn)dlsym(RTLD_NEXT, "LZ4F_decompress");

	kwlz4_fd = open(KWACCEL_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (kwlz4_fd < 0) {
		errno = saved_errno;
		return;
	}

	memset(&q, 0, sizeof(q));
	q.opcode = KWACCEL_OP_QUERY;
	if (kwaccel_submit_ioctl(kwlz4_fd, &q) == 0 &&
	    (q.out_caps & (KWACCEL_CAP_LZ4 | KWACCEL_CAP_LZ4_STREAM))) {
		kwlz4_has_oneshot = (q.out_caps & KWACCEL_CAP_LZ4) != 0;
		kwlz4_has_stream = (q.out_caps & KWACCEL_CAP_LZ4_STREAM) != 0;
		if (q.out_len > 0 && q.out_len <= KWACCEL_MAX_OP_BYTES)
			kwlz4_max_bytes = q.out_len;
	} else {
		close(kwlz4_fd);
		kwlz4_fd = -1;
	}

	errno = saved_errno;
}

__attribute__((destructor))
static void kwlz4_fini(void)
{
	if (kwlz4_fd >= 0) {
		kw_table_release_all(&kwlz4_streams, kwlz4_fd);
		close(kwlz4_fd);
		kwlz4_fd = -1;
		kwlz4_has_oneshot = 0;
		kwlz4_has_stream = 0;
	}
}

/* -------------------------------------------------------------------------
 * One-shot block API offload
 * ------------------------------------------------------------------------- */

static int kwlz4_try_compress(const char *src, char *dst,
			      int srcSize, int dstCapacity,
			      int acceleration, int *written)
{
	struct kwaccel_ioctl_req req;
	uint32_t in_len, out_cap;
	int accel, saved_errno, rc;

	if (!kwlz4_has_oneshot || !src || !dst)
		return -1;
	if (srcSize < (int)KWLZ4_OFFLOAD_THRESHOLD || dstCapacity <= 0)
		return -1;

	in_len = (uint32_t)srcSize;
	if (in_len > kwlz4_max_bytes)
		return -1;

	out_cap = (uint32_t)dstCapacity;
	if (out_cap > kwlz4_max_bytes)
		out_cap = kwlz4_max_bytes;

	accel = (acceleration <= 0) ? KWLZ4_ACCEL_DEFAULT : acceleration;
	if (accel > KWLZ4_ACCEL_MAX)
		accel = KWLZ4_ACCEL_MAX;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_LZ4_COMPRESS;
	req.in_ptr = (uint64_t)(uintptr_t)src;
	req.in_len = in_len;
	req.out_ptr = (uint64_t)(uintptr_t)dst;
	req.out_cap = out_cap;
	req.param = (int32_t)accel;

	rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
	errno = saved_errno;
	if (rc < 0 || req.out_len == 0 || req.out_len > out_cap ||
	    req.out_len > (uint32_t)INT_MAX)
		return -1;

	*written = (int)req.out_len;
	return 0;
}

static int kwlz4_try_decompress(const char *src, char *dst,
				int compressedSize, int dstCapacity,
				int *written)
{
	struct kwaccel_ioctl_req req;
	uint32_t in_len, out_cap;
	int saved_errno, rc;

	if (!kwlz4_has_oneshot || !src || !dst)
		return -1;
	if (compressedSize <= 0 || dstCapacity <= 0)
		return -1;

	in_len = (uint32_t)compressedSize;
	out_cap = (uint32_t)dstCapacity;
	if (in_len < KWLZ4_OFFLOAD_THRESHOLD && out_cap < KWLZ4_OFFLOAD_THRESHOLD)
		return -1;
	if (in_len > kwlz4_max_bytes)
		return -1;
	if (out_cap > kwlz4_max_bytes)
		out_cap = kwlz4_max_bytes;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_LZ4_DECOMPRESS;
	req.in_ptr = (uint64_t)(uintptr_t)src;
	req.in_len = in_len;
	req.out_ptr = (uint64_t)(uintptr_t)dst;
	req.out_cap = out_cap;
	req.param = 0;

	rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
	errno = saved_errno;
	if (rc < 0 || req.out_len > out_cap || req.out_len > (uint32_t)INT_MAX)
		return -1;

	*written = (int)req.out_len;
	return 0;
}

__attribute__((visibility("default")))
int LZ4_compress_default(const char *src, char *dst,
			 int srcSize, int dstCapacity)
{
	int out = 0;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	if (kwlz4_try_compress(src, dst, srcSize, dstCapacity,
			       KWLZ4_ACCEL_DEFAULT, &out) == 0)
		return out;
	if (real_LZ4_compress_default)
		return real_LZ4_compress_default(src, dst, srcSize, dstCapacity);
	if (real_LZ4_compress_fast)
		return real_LZ4_compress_fast(src, dst, srcSize, dstCapacity,
					      KWLZ4_ACCEL_DEFAULT);
	return 0;
}

__attribute__((visibility("default")))
int LZ4_compress_fast(const char *src, char *dst,
		      int srcSize, int dstCapacity, int acceleration)
{
	int out = 0;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	if (kwlz4_try_compress(src, dst, srcSize, dstCapacity,
			       acceleration, &out) == 0)
		return out;
	if (real_LZ4_compress_fast)
		return real_LZ4_compress_fast(src, dst, srcSize, dstCapacity,
					      acceleration);
	if (acceleration <= KWLZ4_ACCEL_DEFAULT && real_LZ4_compress_default)
		return real_LZ4_compress_default(src, dst, srcSize, dstCapacity);
	return 0;
}

__attribute__((visibility("default")))
int LZ4_decompress_safe(const char *src, char *dst,
			int compressedSize, int dstCapacity)
{
	int out = 0;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	if (kwlz4_try_decompress(src, dst, compressedSize, dstCapacity,
				 &out) == 0)
		return out;
	if (real_LZ4_decompress_safe)
		return real_LZ4_decompress_safe(src, dst, compressedSize,
						dstCapacity);
	return -1;
}

/* -------------------------------------------------------------------------
 * Streaming LZ4 Frame (LZ4F_*) offload
 * ------------------------------------------------------------------------- */

static void kwlz4_drop_slot(const void *ctx)
{
	struct kw_stream_slot *slot;
	uint32_t old_handle = 0;

	if (!ctx)
		return;
	pthread_mutex_lock(&kwlz4_streams.lock);
	slot = kw_table_find_locked(&kwlz4_streams, ctx);
	if (slot) {
		old_handle = slot->handle;
		memset(slot, 0, sizeof(*slot));
	}
	pthread_mutex_unlock(&kwlz4_streams.lock);
	if (old_handle != 0)
		kwaccel_stream_free_handle(kwlz4_fd, old_handle);
}

static uint32_t kwlz4_lookup_handle(const void *ctx, enum kwlz4_kind kind)
{
	struct kw_stream_slot *slot;
	uint32_t h = 0;

	pthread_mutex_lock(&kwlz4_streams.lock);
	slot = kw_table_find_locked(&kwlz4_streams, ctx);
	if (slot && slot->kind == (uint8_t)kind && !slot->bypass)
		h = slot->handle;
	pthread_mutex_unlock(&kwlz4_streams.lock);
	return h;
}

__attribute__((visibility("default")))
size_t LZ4F_compressBegin(LZ4F_cctx *cctx, void *dstBuffer, size_t dstCapacity,
			  const struct kw_lz4f_preferences *prefsPtr)
{
	uint32_t bsid = 4;
	int content_csum = 0;
	int block_csum = 0;
	struct kwaccel_ioctl_req req;
	struct kw_stream_slot *slot;
	int saved_errno, rc;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	if (kwlz4_has_stream && cctx && dstBuffer && dstCapacity >= 7) {
		int ok = 1;

		if (prefsPtr) {
			/* Reject custom dictID, linked blocks, explicit contentSize, or HC levels. */
			if (prefsPtr->frameInfo.dictID != 0 ||
			    prefsPtr->frameInfo.blockMode != 0 ||
			    prefsPtr->frameInfo.frameType != 0 ||
			    prefsPtr->frameInfo.contentSize != 0 ||
			    prefsPtr->compressionLevel > 2) {
				ok = 0;
			}
			bsid = prefsPtr->frameInfo.blockSizeID ? prefsPtr->frameInfo.blockSizeID : 4u;
			if (bsid < 4u || bsid > 7u)
				ok = 0;
			content_csum = prefsPtr->frameInfo.contentChecksumFlag != 0;
			block_csum = prefsPtr->frameInfo.blockChecksumFlag != 0;
		}
		if (ok) {
			saved_errno = errno;
			memset(&req, 0, sizeof(req));
			req.opcode = KWACCEL_OP_LZ4F_COMP_INIT;
			req.param = kwaccel_lz4f_pack_param(bsid, content_csum, block_csum);
			rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
			if (rc == 0 && req.handle != 0) {
				uint32_t handle = req.handle;
				uint32_t cap = dstCapacity > kwlz4_max_bytes
						   ? kwlz4_max_bytes
						   : (uint32_t)dstCapacity;

				/* Emit the 7-byte LZ4F header immediately via 0-input UPDATE. */
				memset(&req, 0, sizeof(req));
				req.opcode = KWACCEL_OP_LZ4F_STREAM_UPDATE;
				req.handle = handle;
				req.out_ptr = (uint64_t)(uintptr_t)dstBuffer;
				req.out_cap = cap;
				req.param = 0;
				rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
				errno = saved_errno;
				if (rc == 0 && req.out_len > 0) {
					pthread_mutex_lock(&kwlz4_streams.lock);
					slot = kw_table_alloc_locked(&kwlz4_streams, cctx);
					if (slot) {
						if (slot->handle != 0)
							kwaccel_stream_free_handle(kwlz4_fd, slot->handle);
						slot->handle = handle;
						slot->kind = KWLZ4_KIND_COMP;
						slot->bypass = 0;
						pthread_mutex_unlock(&kwlz4_streams.lock);
						return (size_t)req.out_len;
					}
					pthread_mutex_unlock(&kwlz4_streams.lock);
				}
				kwaccel_stream_free_handle(kwlz4_fd, handle);
			} else {
				errno = saved_errno;
			}
		}
	}

	kwlz4_drop_slot(cctx);
	if (!real_LZ4F_compressBegin)
		return KWLZ4F_ERR_GENERIC;
	return real_LZ4F_compressBegin(cctx, dstBuffer, dstCapacity, prefsPtr);
}

__attribute__((visibility("default")))
size_t LZ4F_compressUpdate(LZ4F_cctx *cctx, void *dstBuffer, size_t dstCapacity,
			   const void *srcBuffer, size_t srcSize,
			   const void *cOptPtr)
{
	uint32_t handle;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	handle = kwlz4_lookup_handle(cctx, KWLZ4_KIND_COMP);
	if (handle != 0) {
		size_t in_pos = 0, out_pos = 0;
		int saved_errno = errno;

		(void)cOptPtr;
		while (in_pos < srcSize || (srcSize == 0 && out_pos == 0)) {
			struct kwaccel_ioctl_req req;
			uint32_t in_len = (srcSize - in_pos > kwlz4_max_bytes)
					      ? kwlz4_max_bytes
					      : (uint32_t)(srcSize - in_pos);
			uint32_t out_cap = (dstCapacity - out_pos > kwlz4_max_bytes)
					       ? kwlz4_max_bytes
					       : (uint32_t)(dstCapacity - out_pos);
			uint32_t consumed;

			memset(&req, 0, sizeof(req));
			req.opcode = KWACCEL_OP_LZ4F_STREAM_UPDATE;
			req.handle = handle;
			req.in_ptr = in_len ? (uint64_t)(uintptr_t)((const uint8_t *)srcBuffer + in_pos) : 0;
			req.in_len = in_len;
			req.out_ptr = out_cap ? (uint64_t)(uintptr_t)((uint8_t *)dstBuffer + out_pos) : 0;
			req.out_cap = out_cap;
			req.param = 0;
			if (kwaccel_submit_ioctl(kwlz4_fd, &req) < 0) {
				errno = saved_errno;
				return KWLZ4F_ERR_GENERIC;
			}
			consumed = kwaccel_stream_in_consumed(req.out_caps);
			in_pos += consumed;
			out_pos += req.out_len;
			if (srcSize == 0)
				break;
			if (consumed == 0 && req.out_len == 0)
				break;
		}
		errno = saved_errno;
		return out_pos;
	}
	if (!real_LZ4F_compressUpdate)
		return KWLZ4F_ERR_GENERIC;
	return real_LZ4F_compressUpdate(cctx, dstBuffer, dstCapacity, srcBuffer, srcSize, cOptPtr);
}

__attribute__((visibility("default")))
size_t LZ4F_flush(LZ4F_cctx *cctx, void *dstBuffer, size_t dstCapacity, const void *cOptPtr)
{
	uint32_t handle;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	handle = kwlz4_lookup_handle(cctx, KWLZ4_KIND_COMP);
	if (handle != 0) {
		struct kwaccel_ioctl_req req;
		uint32_t out_cap = dstCapacity > kwlz4_max_bytes
				       ? kwlz4_max_bytes
				       : (uint32_t)dstCapacity;
		int saved_errno = errno;
		int rc;

		(void)cOptPtr;
		memset(&req, 0, sizeof(req));
		req.opcode = KWACCEL_OP_LZ4F_STREAM_UPDATE;
		req.handle = handle;
		req.out_ptr = out_cap ? (uint64_t)(uintptr_t)dstBuffer : 0;
		req.out_cap = out_cap;
		req.param = 1;
		rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
		errno = saved_errno;
		return (rc == 0) ? (size_t)req.out_len : KWLZ4F_ERR_GENERIC;
	}
	if (!real_LZ4F_flush)
		return KWLZ4F_ERR_GENERIC;
	return real_LZ4F_flush(cctx, dstBuffer, dstCapacity, cOptPtr);
}

__attribute__((visibility("default")))
size_t LZ4F_compressEnd(LZ4F_cctx *cctx, void *dstBuffer, size_t dstCapacity, const void *cOptPtr)
{
	uint32_t handle;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	handle = kwlz4_lookup_handle(cctx, KWLZ4_KIND_COMP);
	if (handle != 0) {
		struct kwaccel_ioctl_req req;
		uint32_t out_cap = dstCapacity > kwlz4_max_bytes
				       ? kwlz4_max_bytes
				       : (uint32_t)dstCapacity;
		int saved_errno = errno;
		int rc;

		(void)cOptPtr;
		memset(&req, 0, sizeof(req));
		req.opcode = KWACCEL_OP_LZ4F_STREAM_FINISH;
		req.handle = handle;
		req.out_ptr = out_cap ? (uint64_t)(uintptr_t)dstBuffer : 0;
		req.out_cap = out_cap;
		req.param = 2;
		rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
		errno = saved_errno;
		kwlz4_drop_slot(cctx);
		if (rc < 0 || !(kwaccel_stream_flags(req.out_caps) & KWACCEL_STREAM_EOF))
			return KWLZ4F_ERR_GENERIC;
		return (size_t)req.out_len;
	}
	if (!real_LZ4F_compressEnd)
		return KWLZ4F_ERR_GENERIC;
	return real_LZ4F_compressEnd(cctx, dstBuffer, dstCapacity, cOptPtr);
}

__attribute__((visibility("default")))
size_t LZ4F_freeCompressionContext(LZ4F_cctx *cctx)
{
	pthread_once(&kwlz4_once, kwlz4_init_once);
	kwlz4_drop_slot(cctx);
	if (!real_LZ4F_freeCompressionContext)
		return 0;
	return real_LZ4F_freeCompressionContext(cctx);
}

__attribute__((visibility("default")))
size_t LZ4F_decompress(LZ4F_dctx *dctx, void *dstBuffer, size_t *dstSizePtr,
		       const void *srcBuffer, size_t *srcSizePtr,
		       const void *dOptPtr)
{
	struct kw_stream_slot *slot;
	uint32_t handle = 0;
	int started = 0;

	pthread_once(&kwlz4_once, kwlz4_init_once);
	if (kwlz4_has_stream && dctx && dstSizePtr && srcSizePtr) {
		struct kwaccel_ioctl_req req;
		uint32_t in_len, out_cap, consumed, flags;
		int saved_errno, rc;

		pthread_mutex_lock(&kwlz4_streams.lock);
		slot = kw_table_alloc_locked(&kwlz4_streams, dctx);
		if (slot && !slot->bypass) {
			if (slot->kind == 0)
				slot->kind = KWLZ4_KIND_DECOMP;
			handle = slot->handle;
			started = slot->started;
		}
		pthread_mutex_unlock(&kwlz4_streams.lock);

		if (slot && !slot->bypass) {
			if (handle == 0) {
				saved_errno = errno;
				memset(&req, 0, sizeof(req));
				req.opcode = KWACCEL_OP_LZ4F_DECOMP_INIT;
				rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
				errno = saved_errno;
				if (rc == 0 && req.handle != 0) {
					handle = req.handle;
					pthread_mutex_lock(&kwlz4_streams.lock);
					slot = kw_table_find_locked(&kwlz4_streams, dctx);
					if (slot && !slot->bypass) {
						slot->handle = handle;
					} else {
						pthread_mutex_unlock(&kwlz4_streams.lock);
						kwaccel_stream_free_handle(kwlz4_fd, handle);
						handle = 0;
					}
					pthread_mutex_unlock(&kwlz4_streams.lock);
				}
			}

			if (handle != 0) {
				in_len = (*srcSizePtr > kwlz4_max_bytes)
					     ? kwlz4_max_bytes
					     : (uint32_t)(*srcSizePtr);
				out_cap = (*dstSizePtr > kwlz4_max_bytes)
					      ? kwlz4_max_bytes
					      : (uint32_t)(*dstSizePtr);

				saved_errno = errno;
				memset(&req, 0, sizeof(req));
				req.opcode = KWACCEL_OP_LZ4F_STREAM_UPDATE;
				req.handle = handle;
				req.in_ptr = in_len ? (uint64_t)(uintptr_t)srcBuffer : 0;
				req.in_len = in_len;
				req.out_ptr = out_cap ? (uint64_t)(uintptr_t)dstBuffer : 0;
				req.out_cap = out_cap;
				rc = kwaccel_submit_ioctl(kwlz4_fd, &req);
				if (rc < 0) {
					int err = errno;
					errno = saved_errno;
					if (!started && (err == EOPNOTSUPP || err == ESTALE)) {
						pthread_mutex_lock(&kwlz4_streams.lock);
						slot = kw_table_find_locked(&kwlz4_streams, dctx);
						if (slot) {
							slot->handle = 0;
							slot->bypass = 1;
						}
						pthread_mutex_unlock(&kwlz4_streams.lock);
						kwaccel_stream_free_handle(kwlz4_fd, handle);
						goto fallback;
					}
					*srcSizePtr = 0;
					*dstSizePtr = 0;
					return KWLZ4F_ERR_GENERIC;
				}
				errno = saved_errno;

				consumed = kwaccel_stream_in_consumed(req.out_caps);
				flags = kwaccel_stream_flags(req.out_caps);
				*srcSizePtr = (size_t)consumed;
				*dstSizePtr = (size_t)req.out_len;

				if (flags & KWACCEL_STREAM_EOF) {
					kwlz4_drop_slot(dctx);
					return 0;
				}
				if (consumed > 0 || req.out_len > 0) {
					pthread_mutex_lock(&kwlz4_streams.lock);
					slot = kw_table_find_locked(&kwlz4_streams, dctx);
					if (slot)
						slot->started = 1;
					pthread_mutex_unlock(&kwlz4_streams.lock);
				}
				return 4u; /* Hint: more input bytes expected. */
			}
		}
	}

fallback:
	if (!real_LZ4F_decompress)
		return KWLZ4F_ERR_GENERIC;
	return real_LZ4F_decompress(dctx, dstBuffer, dstSizePtr, srcBuffer, srcSizePtr, dOptPtr);
}

__attribute__((visibility("default")))
size_t LZ4F_freeDecompressionContext(LZ4F_dctx *dctx)
{
	pthread_once(&kwlz4_once, kwlz4_init_once);
	kwlz4_drop_slot(dctx);
	if (!real_LZ4F_freeDecompressionContext)
		return 0;
	return real_LZ4F_freeDecompressionContext(dctx);
}
