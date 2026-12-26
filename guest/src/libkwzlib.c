// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 Nanocell Labs
/*
 * libkwzlib.c — LD_PRELOAD zlib shim offloading both one-shot (compress/uncompress)
 * and streaming (deflate/inflate with raw, zlib, gzip, and auto-detect windowBits)
 * APIs to the host via /dev/kwaccel.
 *
 * Installed at /usr/lib/kw/libkwzlib.so (opt-in via LD_PRELOAD).
 *
 * Intercepted APIs:
 *   One-shot: compress, compress2, uncompress, uncompress2
 *   Streaming: deflateInit_, deflateInit2_, deflate, deflateEnd, deflateReset,
 *              inflateInit_, inflateInit2_, inflate, inflateEnd,
 *              inflateReset, inflateReset2
 *
 * Unsupported parameters (custom strategies, non-default methods, custom
 * dictionaries), handle exhaustion (> 64 streams/VM), -ESTALE after snapshot
 * restore, and environments without /dev/kwaccel fall back transparently to
 * the real libz via dlsym(RTLD_NEXT, ...).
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

#define KWZLIB_OFFLOAD_THRESHOLD    4096u

/* Standard zlib ABI types & constants (no compile-time <zlib.h> dependency). */
typedef unsigned char kwz_bytef;
typedef unsigned int kwz_uint;
typedef unsigned long kwz_ulong;
typedef unsigned long kwz_ulongf;

#define KWZ_NO_FLUSH             0
#define KWZ_PARTIAL_FLUSH        1
#define KWZ_SYNC_FLUSH           2
#define KWZ_FULL_FLUSH           3
#define KWZ_FINISH               4

#define KWZ_OK                   0
#define KWZ_STREAM_END           1
#define KWZ_STREAM_ERROR        (-2)
#define KWZ_DATA_ERROR          (-3)
#define KWZ_BUF_ERROR           (-5)

#define KWZ_DEFAULT_COMPRESSION (-1)
#define KWZ_DEFLATED             8
#define KWZ_DEFAULT_STRATEGY     0

/* Exact 64-bit Linux zlib z_stream layout (verified at runtime via stream_size). */
struct kwz_stream {
	const kwz_bytef *next_in;
	kwz_uint avail_in;
	kwz_ulong total_in;
	kwz_bytef *next_out;
	kwz_uint avail_out;
	kwz_ulong total_out;
	const char *msg;
	void *state;
	void *(*zalloc)(void *, kwz_uint, kwz_uint);
	void (*zfree)(void *, void *);
	void *opaque;
	int data_type;
	kwz_ulong adler;
	kwz_ulong reserved;
};

typedef int (*zlib_compress_fn)(kwz_bytef *, kwz_ulongf *, const kwz_bytef *, kwz_ulong);
typedef int (*zlib_compress2_fn)(kwz_bytef *, kwz_ulongf *, const kwz_bytef *, kwz_ulong, int);
typedef int (*zlib_uncompress_fn)(kwz_bytef *, kwz_ulongf *, const kwz_bytef *, kwz_ulong);
typedef int (*zlib_uncompress2_fn)(kwz_bytef *, kwz_ulongf *, const kwz_bytef *, kwz_ulong *);

typedef int (*zlib_deflate_init_fn)(struct kwz_stream *, int, const char *, int);
typedef int (*zlib_deflate_init2_fn)(struct kwz_stream *, int, int, int, int, int, const char *, int);
typedef int (*zlib_deflate_fn)(struct kwz_stream *, int);
typedef int (*zlib_deflate_end_fn)(struct kwz_stream *);
typedef int (*zlib_deflate_reset_fn)(struct kwz_stream *);

typedef int (*zlib_inflate_init_fn)(struct kwz_stream *, const char *, int);
typedef int (*zlib_inflate_init2_fn)(struct kwz_stream *, int, const char *, int);
typedef int (*zlib_inflate_fn)(struct kwz_stream *, int);
typedef int (*zlib_inflate_end_fn)(struct kwz_stream *);
typedef int (*zlib_inflate_reset_fn)(struct kwz_stream *);
typedef int (*zlib_inflate_reset2_fn)(struct kwz_stream *, int);

enum kwz_kind {
	KWZ_KIND_DEFLATE = 1,
	KWZ_KIND_INFLATE = 2,
};

static pthread_once_t kwzlib_once = PTHREAD_ONCE_INIT;
static int kwzlib_fd = -1;
static int kwzlib_has_oneshot = 0;
static int kwzlib_has_stream = 0;
static uint32_t kwzlib_max_bytes = KWACCEL_MAX_OP_BYTES;
static struct kw_stream_table kwzlib_streams = KW_STREAM_TABLE_INIT;

/* Unique non-NULL sentinel stored in strm->state for host-offloaded streams. */
static char kwzlib_state_sentinel;

static zlib_compress_fn real_compress;
static zlib_compress2_fn real_compress2;
static zlib_uncompress_fn real_uncompress;
static zlib_uncompress2_fn real_uncompress2;

static zlib_deflate_init_fn real_deflateInit_;
static zlib_deflate_init2_fn real_deflateInit2_;
static zlib_deflate_fn real_deflate;
static zlib_deflate_end_fn real_deflateEnd;
static zlib_deflate_reset_fn real_deflateReset;

static zlib_inflate_init_fn real_inflateInit_;
static zlib_inflate_init2_fn real_inflateInit2_;
static zlib_inflate_fn real_inflate;
static zlib_inflate_end_fn real_inflateEnd;
static zlib_inflate_reset_fn real_inflateReset;
static zlib_inflate_reset2_fn real_inflateReset2;

static void kwzlib_init_once(void)
{
	int saved_errno = errno;
	struct kwaccel_ioctl_req q;

	real_compress = (zlib_compress_fn)dlsym(RTLD_NEXT, "compress");
	real_compress2 = (zlib_compress2_fn)dlsym(RTLD_NEXT, "compress2");
	real_uncompress = (zlib_uncompress_fn)dlsym(RTLD_NEXT, "uncompress");
	real_uncompress2 = (zlib_uncompress2_fn)dlsym(RTLD_NEXT, "uncompress2");

	real_deflateInit_ = (zlib_deflate_init_fn)dlsym(RTLD_NEXT, "deflateInit_");
	real_deflateInit2_ = (zlib_deflate_init2_fn)dlsym(RTLD_NEXT, "deflateInit2_");
	real_deflate = (zlib_deflate_fn)dlsym(RTLD_NEXT, "deflate");
	real_deflateEnd = (zlib_deflate_end_fn)dlsym(RTLD_NEXT, "deflateEnd");
	real_deflateReset = (zlib_deflate_reset_fn)dlsym(RTLD_NEXT, "deflateReset");

	real_inflateInit_ = (zlib_inflate_init_fn)dlsym(RTLD_NEXT, "inflateInit_");
	real_inflateInit2_ = (zlib_inflate_init2_fn)dlsym(RTLD_NEXT, "inflateInit2_");
	real_inflate = (zlib_inflate_fn)dlsym(RTLD_NEXT, "inflate");
	real_inflateEnd = (zlib_inflate_end_fn)dlsym(RTLD_NEXT, "inflateEnd");
	real_inflateReset = (zlib_inflate_reset_fn)dlsym(RTLD_NEXT, "inflateReset");
	real_inflateReset2 = (zlib_inflate_reset2_fn)dlsym(RTLD_NEXT, "inflateReset2");

	kwzlib_fd = open(KWACCEL_DEV_PATH, O_RDWR | O_CLOEXEC);
	if (kwzlib_fd < 0) {
		errno = saved_errno;
		return;
	}

	memset(&q, 0, sizeof(q));
	q.opcode = KWACCEL_OP_QUERY;
	if (kwaccel_submit_ioctl(kwzlib_fd, &q) == 0 &&
	    (q.out_caps & (KWACCEL_CAP_ZLIB | KWACCEL_CAP_ZLIB_STREAM))) {
		kwzlib_has_oneshot = (q.out_caps & KWACCEL_CAP_ZLIB) != 0;
		kwzlib_has_stream = (q.out_caps & KWACCEL_CAP_ZLIB_STREAM) != 0;
		if (q.out_len > 0 && q.out_len <= KWACCEL_MAX_OP_BYTES)
			kwzlib_max_bytes = q.out_len;
	} else {
		close(kwzlib_fd);
		kwzlib_fd = -1;
	}

	errno = saved_errno;
}

__attribute__((destructor))
static void kwzlib_fini(void)
{
	if (kwzlib_fd >= 0) {
		kw_table_release_all(&kwzlib_streams, kwzlib_fd);
		close(kwzlib_fd);
		kwzlib_fd = -1;
		kwzlib_has_oneshot = 0;
		kwzlib_has_stream = 0;
	}
}

/* -------------------------------------------------------------------------
 * One-shot API offload
 * ------------------------------------------------------------------------- */

static int kwzlib_try_compress(kwz_bytef *dest, kwz_ulongf *destLen,
			       const kwz_bytef *source, kwz_ulong sourceLen,
			       int level)
{
	struct kwaccel_ioctl_req req;
	int saved_errno;
	int rc;

	if (!kwzlib_has_oneshot || !dest || !destLen || !source)
		return -1;
	if (sourceLen < KWZLIB_OFFLOAD_THRESHOLD || sourceLen > (kwz_ulong)kwzlib_max_bytes)
		return -1;
	if (*destLen == 0 || *destLen > (kwz_ulongf)kwzlib_max_bytes)
		return -1;
	if (level != KWZ_DEFAULT_COMPRESSION && (level < 0 || level > 9))
		return -1;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ZLIB_COMPRESS;
	req.in_ptr = (uint64_t)(uintptr_t)source;
	req.in_len = (uint32_t)sourceLen;
	req.out_ptr = (uint64_t)(uintptr_t)dest;
	req.out_cap = (uint32_t)(*destLen);
	req.param = (int32_t)level;

	rc = kwaccel_submit_ioctl(kwzlib_fd, &req);
	errno = saved_errno;
	if (rc < 0 || (kwz_ulongf)req.out_len > *destLen)
		return -1;

	*destLen = (kwz_ulongf)req.out_len;
	return 0;
}

static int kwzlib_try_uncompress(kwz_bytef *dest, kwz_ulongf *destLen,
				 const kwz_bytef *source, kwz_ulong sourceLen)
{
	struct kwaccel_ioctl_req req;
	int saved_errno;
	int rc;

	if (!kwzlib_has_oneshot || !dest || !destLen || !source)
		return -1;
	if (sourceLen < KWZLIB_OFFLOAD_THRESHOLD && *destLen < KWZLIB_OFFLOAD_THRESHOLD)
		return -1;
	if (sourceLen == 0 || sourceLen > (kwz_ulong)kwzlib_max_bytes)
		return -1;
	if (*destLen == 0 || *destLen > (kwz_ulongf)kwzlib_max_bytes)
		return -1;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = KWACCEL_OP_ZLIB_DECOMPRESS;
	req.in_ptr = (uint64_t)(uintptr_t)source;
	req.in_len = (uint32_t)sourceLen;
	req.out_ptr = (uint64_t)(uintptr_t)dest;
	req.out_cap = (uint32_t)(*destLen);
	req.param = 0;

	rc = kwaccel_submit_ioctl(kwzlib_fd, &req);
	errno = saved_errno;
	if (rc < 0 || (kwz_ulongf)req.out_len > *destLen)
		return -1;

	*destLen = (kwz_ulongf)req.out_len;
	return 0;
}

__attribute__((visibility("default")))
int compress(kwz_bytef *dest, kwz_ulongf *destLen,
	     const kwz_bytef *source, kwz_ulong sourceLen)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (kwzlib_try_compress(dest, destLen, source, sourceLen, KWZ_DEFAULT_COMPRESSION) == 0)
		return KWZ_OK;
	if (real_compress)
		return real_compress(dest, destLen, source, sourceLen);
	if (real_compress2)
		return real_compress2(dest, destLen, source, sourceLen, KWZ_DEFAULT_COMPRESSION);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int compress2(kwz_bytef *dest, kwz_ulongf *destLen,
	      const kwz_bytef *source, kwz_ulong sourceLen, int level)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (kwzlib_try_compress(dest, destLen, source, sourceLen, level) == 0)
		return KWZ_OK;
	if (real_compress2)
		return real_compress2(dest, destLen, source, sourceLen, level);
	if (level == KWZ_DEFAULT_COMPRESSION && real_compress)
		return real_compress(dest, destLen, source, sourceLen);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int uncompress(kwz_bytef *dest, kwz_ulongf *destLen,
	       const kwz_bytef *source, kwz_ulong sourceLen)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (kwzlib_try_uncompress(dest, destLen, source, sourceLen) == 0)
		return KWZ_OK;
	if (real_uncompress)
		return real_uncompress(dest, destLen, source, sourceLen);
	if (real_uncompress2) {
		kwz_ulong len = sourceLen;
		return real_uncompress2(dest, destLen, source, &len);
	}
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int uncompress2(kwz_bytef *dest, kwz_ulongf *destLen,
		const kwz_bytef *source, kwz_ulong *sourceLen)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (sourceLen && kwzlib_try_uncompress(dest, destLen, source, *sourceLen) == 0)
		return KWZ_OK;
	if (real_uncompress2)
		return real_uncompress2(dest, destLen, source, sourceLen);
	return KWZ_STREAM_ERROR;
}

/* -------------------------------------------------------------------------
 * Streaming deflate / inflate offload (raw, zlib, gzip, auto-detect)
 * ------------------------------------------------------------------------- */

static int kwzlib_deflate_wbits_ok(int wbits)
{
	return (wbits >= -15 && wbits <= -8) ||
	       (wbits >= 8 && wbits <= 15) ||
	       (wbits >= 24 && wbits <= 31);
}

static int kwzlib_inflate_wbits_ok(int wbits)
{
	return wbits == 0 ||
	       (wbits >= -15 && wbits <= -8) ||
	       (wbits >= 8 && wbits <= 15) ||
	       (wbits >= 24 && wbits <= 31) ||
	       (wbits >= 40 && wbits <= 47);
}

static int kwzlib_try_stream_init(struct kwz_stream *strm, enum kwz_kind kind,
				  int level, int wbits, int stream_size)
{
	struct kwaccel_ioctl_req req;
	struct kw_stream_slot *slot;
	int saved_errno;
	int rc;

	if (!kwzlib_has_stream || !strm)
		return -1;
	if (stream_size != (int)sizeof(struct kwz_stream))
		return -1;
	if (kind == KWZ_KIND_DEFLATE) {
		if (level != KWZ_DEFAULT_COMPRESSION && (level < 0 || level > 9))
			return -1;
		if (!kwzlib_deflate_wbits_ok(wbits))
			return -1;
	} else {
		if (!kwzlib_inflate_wbits_ok(wbits))
			return -1;
	}

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	if (kind == KWZ_KIND_DEFLATE) {
		req.opcode = KWACCEL_OP_ZLIB_DEFLATE_INIT;
		req.param = kwaccel_zlib_pack_param(level, wbits);
	} else {
		req.opcode = KWACCEL_OP_ZLIB_INFLATE_INIT;
		req.param = (int32_t)wbits;
	}

	rc = kwaccel_submit_ioctl(kwzlib_fd, &req);
	errno = saved_errno;
	if (rc < 0 || req.handle == 0)
		return -1;

	pthread_mutex_lock(&kwzlib_streams.lock);
	slot = kw_table_alloc_locked(&kwzlib_streams, strm);
	if (!slot) {
		pthread_mutex_unlock(&kwzlib_streams.lock);
		kwaccel_stream_free_handle(kwzlib_fd, req.handle);
		return -1;
	}
	if (slot->handle != 0)
		kwaccel_stream_free_handle(kwzlib_fd, slot->handle);
	slot->handle = req.handle;
	slot->kind = (uint8_t)kind;
	slot->param0 = level;
	slot->param1 = wbits;
	slot->ended = 0;
	pthread_mutex_unlock(&kwzlib_streams.lock);

	strm->total_in = 0;
	strm->total_out = 0;
	strm->msg = NULL;
	strm->state = &kwzlib_state_sentinel;
	strm->data_type = 0;
	strm->adler = 1;
	return 0;
}

static int kwzlib_stream_step(struct kwz_stream *strm, enum kwz_kind kind, int flush)
{
	uint32_t handle = 0;
	struct kw_stream_slot *slot;
	struct kwaccel_ioctl_req req;
	uint32_t in_len, out_cap, consumed, flags;
	int saved_errno;
	int rc;

	if (!strm)
		return KWZ_STREAM_ERROR;
	if (flush < KWZ_NO_FLUSH || flush > KWZ_FINISH)
		return KWZ_STREAM_ERROR;

	pthread_mutex_lock(&kwzlib_streams.lock);
	slot = kw_table_find_locked(&kwzlib_streams, strm);
	if (slot && slot->kind == (uint8_t)kind)
		handle = slot->handle;
	pthread_mutex_unlock(&kwzlib_streams.lock);

	if (handle == 0)
		return KWZ_STREAM_ERROR;

	in_len = strm->avail_in;
	if (in_len > kwzlib_max_bytes)
		in_len = kwzlib_max_bytes;
	out_cap = strm->avail_out;
	if (out_cap > kwzlib_max_bytes)
		out_cap = kwzlib_max_bytes;
	if ((in_len > 0 && !strm->next_in) || (out_cap > 0 && !strm->next_out))
		return KWZ_STREAM_ERROR;

	saved_errno = errno;
	memset(&req, 0, sizeof(req));
	req.opcode = (flush == KWZ_FINISH) ? KWACCEL_OP_ZLIB_STREAM_FINISH
					   : KWACCEL_OP_ZLIB_STREAM_UPDATE;
	req.handle = handle;
	req.in_ptr = in_len ? (uint64_t)(uintptr_t)strm->next_in : 0;
	req.in_len = in_len;
	req.out_ptr = out_cap ? (uint64_t)(uintptr_t)strm->next_out : 0;
	req.out_cap = out_cap;
	req.param = (int32_t)flush;

	rc = kwaccel_submit_ioctl(kwzlib_fd, &req);
	if (rc < 0) {
		int err = errno;
		errno = saved_errno;
		if (err == EBADMSG)
			return KWZ_DATA_ERROR;
		return KWZ_STREAM_ERROR;
	}
	errno = saved_errno;

	consumed = kwaccel_stream_in_consumed(req.out_caps);
	flags = kwaccel_stream_flags(req.out_caps);
	if (consumed > in_len || req.out_len > out_cap)
		return KWZ_STREAM_ERROR;

	if (consumed > 0) {
		strm->next_in += consumed;
		strm->avail_in -= consumed;
		strm->total_in += consumed;
	}
	if (req.out_len > 0) {
		strm->next_out += req.out_len;
		strm->avail_out -= req.out_len;
		strm->total_out += req.out_len;
	}

	if (flags & KWACCEL_STREAM_EOF)
		return KWZ_STREAM_END;
	if (consumed == 0 && req.out_len == 0)
		return KWZ_BUF_ERROR;
	return KWZ_OK;
}

static int kwzlib_stream_end(struct kwz_stream *strm, enum kwz_kind kind)
{
	uint32_t handle = 0;
	struct kw_stream_slot *slot;

	if (!strm)
		return KWZ_STREAM_ERROR;

	pthread_mutex_lock(&kwzlib_streams.lock);
	slot = kw_table_find_locked(&kwzlib_streams, strm);
	if (slot && slot->kind == (uint8_t)kind) {
		handle = slot->handle;
		memset(slot, 0, sizeof(*slot));
	}
	pthread_mutex_unlock(&kwzlib_streams.lock);

	if (handle != 0) {
		kwaccel_stream_free_handle(kwzlib_fd, handle);
		strm->state = NULL;
		return KWZ_OK;
	}
	return -999; /* Not owned by kwzlib; forward to real libz. */
}

__attribute__((visibility("default")))
int deflateInit2_(struct kwz_stream *strm, int level, int method,
		  int windowBits, int memLevel, int strategy,
		  const char *version, int stream_size)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (method == KWZ_DEFLATED && strategy == KWZ_DEFAULT_STRATEGY &&
	    memLevel >= 1 && memLevel <= 9 &&
	    kwzlib_try_stream_init(strm, KWZ_KIND_DEFLATE, level, windowBits, stream_size) == 0)
		return KWZ_OK;
	if (real_deflateInit2_)
		return real_deflateInit2_(strm, level, method, windowBits, memLevel,
					  strategy, version, stream_size);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int deflateInit_(struct kwz_stream *strm, int level,
		 const char *version, int stream_size)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (kwzlib_try_stream_init(strm, KWZ_KIND_DEFLATE, level, 15, stream_size) == 0)
		return KWZ_OK;
	if (real_deflateInit_)
		return real_deflateInit_(strm, level, version, stream_size);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int deflate(struct kwz_stream *strm, int flush)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel)
		return kwzlib_stream_step(strm, KWZ_KIND_DEFLATE, flush);
	if (real_deflate)
		return real_deflate(strm, flush);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int deflateEnd(struct kwz_stream *strm)
{
	int rc;

	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel) {
		rc = kwzlib_stream_end(strm, KWZ_KIND_DEFLATE);
		if (rc != -999)
			return rc;
	}
	if (real_deflateEnd)
		return real_deflateEnd(strm);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int deflateReset(struct kwz_stream *strm)
{
	int level = KWZ_DEFAULT_COMPRESSION;
	int wbits = 15;
	int found = 0;
	struct kw_stream_slot *slot;

	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel) {
		pthread_mutex_lock(&kwzlib_streams.lock);
		slot = kw_table_find_locked(&kwzlib_streams, strm);
		if (slot && slot->kind == KWZ_KIND_DEFLATE) {
			level = slot->param0;
			wbits = slot->param1;
			found = 1;
		}
		pthread_mutex_unlock(&kwzlib_streams.lock);
		if (found) {
			if (kwzlib_try_stream_init(strm, KWZ_KIND_DEFLATE, level, wbits,
						   (int)sizeof(struct kwz_stream)) == 0)
				return KWZ_OK;
			return KWZ_STREAM_ERROR;
		}
	}
	if (real_deflateReset)
		return real_deflateReset(strm);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int inflateInit2_(struct kwz_stream *strm, int windowBits,
		  const char *version, int stream_size)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (kwzlib_try_stream_init(strm, KWZ_KIND_INFLATE, 0, windowBits, stream_size) == 0)
		return KWZ_OK;
	if (real_inflateInit2_)
		return real_inflateInit2_(strm, windowBits, version, stream_size);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int inflateInit_(struct kwz_stream *strm, const char *version, int stream_size)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (kwzlib_try_stream_init(strm, KWZ_KIND_INFLATE, 0, 15, stream_size) == 0)
		return KWZ_OK;
	if (real_inflateInit_)
		return real_inflateInit_(strm, version, stream_size);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int inflate(struct kwz_stream *strm, int flush)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel)
		return kwzlib_stream_step(strm, KWZ_KIND_INFLATE, flush);
	if (real_inflate)
		return real_inflate(strm, flush);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int inflateEnd(struct kwz_stream *strm)
{
	int rc;

	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel) {
		rc = kwzlib_stream_end(strm, KWZ_KIND_INFLATE);
		if (rc != -999)
			return rc;
	}
	if (real_inflateEnd)
		return real_inflateEnd(strm);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int inflateReset2(struct kwz_stream *strm, int windowBits)
{
	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel) {
		if (kwzlib_try_stream_init(strm, KWZ_KIND_INFLATE, 0, windowBits,
					   (int)sizeof(struct kwz_stream)) == 0)
			return KWZ_OK;
		return KWZ_STREAM_ERROR;
	}
	if (real_inflateReset2)
		return real_inflateReset2(strm, windowBits);
	return KWZ_STREAM_ERROR;
}

__attribute__((visibility("default")))
int inflateReset(struct kwz_stream *strm)
{
	int wbits = 15;
	int found = 0;
	struct kw_stream_slot *slot;

	pthread_once(&kwzlib_once, kwzlib_init_once);
	if (strm && strm->state == &kwzlib_state_sentinel) {
		pthread_mutex_lock(&kwzlib_streams.lock);
		slot = kw_table_find_locked(&kwzlib_streams, strm);
		if (slot && slot->kind == KWZ_KIND_INFLATE) {
			wbits = slot->param1;
			found = 1;
		}
		pthread_mutex_unlock(&kwzlib_streams.lock);
		if (found)
			return inflateReset2(strm, wbits);
	}
	if (real_inflateReset)
		return real_inflateReset(strm);
	return KWZ_STREAM_ERROR;
}
