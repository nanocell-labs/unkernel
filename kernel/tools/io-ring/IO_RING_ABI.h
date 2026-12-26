/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Shared-memory lock-free SPSC I/O ring ABI v1 between the unkernel Wasm Linux
 * guest and the host runtime (Block / Net / Vsock).
 *
 * Copyright (C) 2026 Nanocell Labs
 *
 * Memory layout inside guest wasm64 linear memory (`memory 0`), little-endian,
 * zero implicit padding, 128-byte cache-line separated producer/consumer lines
 * (aligned to both 64 B x86_64/ARM64 server lines and 128 B Apple Silicon lines):
 *
 *   Offset  Size    Section
 *   ------  ------  ----------------------------------------------------------
 *        0     128  struct kw_io_ring_hdr   (read-mostly geometry & features)
 *      128     128  SqRing producer line    (guest-written: sq_tail, kicks)
 *      256     128  SqRing consumer line    (host-written:  sq_head, flags)
 *      384     128  CqRing producer line    (host-written:  cq_tail, overflow)
 *      512     128  CqRing consumer line    (guest-written: cq_head, flags)
 *      640  sq*32   struct kw_io_sqe[sq_cap]
 *   cq_off  cq*16   struct kw_io_cqe[cq_cap]
 *
 * For sq_cap = cq_cap = 64, total region size is 3,712 bytes (fits in one 4 KiB
 * kernel page). For sq_cap = cq_cap = 256, total size is 12,928 bytes (4 pages).
 *
 * Host security invariant:
 *   The host caches geometry at registration time and NEVER trusts guest-owned
 *   head/tail/lengths/addresses at runtime: indices are masked by power-of-2
 *   capacity, batches are clamped to <= sq_cap, and out-of-bounds guest buffers
 *   complete with res = -EFAULT (-14) per CQE without panicking.
 */

#ifndef KW_IO_RING_ABI_H
#define KW_IO_RING_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/build_bug.h>
#define KW_IO_RING_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define KW_IO_RING_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#if defined(__GNUC__) || defined(__clang__)
#define KW_IO_RING_INLINE static inline __attribute__((unused))
#else
#define KW_IO_RING_INLINE static inline
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Ring identification, version, and geometry bounds. */
#define KW_IO_RING_MAGIC		0x4B574952U	/* "KWIR" */
#define KW_IO_RING_ABI_VERSION		1U
#define KW_IO_RING_CACHE_LINE		128U		/* covers 64 B & 128 B */
#define KW_IO_RING_MIN_CAP		64U
#define KW_IO_RING_MAX_CAP		256U
#define KW_IO_RING_MAX_BATCH		64U
#define KW_IO_RING_CTRL_BYTES		640U

/* Fixed protocol constants shared with kwblk / kwnet / kwvsock. */
#define KW_IO_RING_MAX_IO_BYTES		(16U << 20)	/* 16 MiB block cap */
#define KW_IO_RING_MAX_PACKET_BYTES	65560U		/* ETH + 64 KiB LRO/TSO */
#define KW_IO_RING_VSOCK_HDR_BYTES	44U		/* sizeof(virtio_vsock_hdr) */

/* Negotiated feature bits in kw_io_ring_hdr.features. */
#define KW_IO_RING_F_BLOCK		(1U << 0)
#define KW_IO_RING_F_NET		(1U << 1)
#define KW_IO_RING_F_VSOCK		(1U << 2)
#define KW_IO_RING_F_IRQ_SUPPRESS	(1U << 3)

/*
 * Lock-free wakeup suppression flags (Dekker SeqCst protocol):
 *   - RING_F_HOST_POLLING:   written by host in SqRing.flags while actively
 *                            draining; guest suppresses wasm_io_ring_kick()
 *                            when observed set after publishing sq_tail.
 *   - RING_F_GUEST_NEED_IRQ: written by guest in CqRing.flags when going idle;
 *                            host raises WASM_IRQ_IO_RING only when observed
 *                            set after publishing cq_tail.
 */
#define RING_F_HOST_POLLING		(1U << 0)
#define RING_F_GUEST_NEED_IRQ		(1U << 1)
#define RING_F_EVENT_IDX		(1U << 2)	/* adaptive cq.event_idx threshold */

/* Dedicated arch/wasm IRQ bit (next free after WASM_IRQ_BT = 14). */
#define WASM_IRQ_IO_RING		15U

/* Unified SQE opcodes (uint8_t). */
enum kw_io_ring_opcode {
	KW_IORING_OP_NOP		= 0x00,

	/* Block I/O (dev_id = 0: wda, 1: wdb, ...) */
	KW_IORING_OP_BLK_READ		= 0x10,
	KW_IORING_OP_BLK_WRITE		= 0x11,
	KW_IORING_OP_BLK_FLUSH		= 0x12,
	KW_IORING_OP_BLK_DISCARD	= 0x13,
	KW_IORING_OP_BLK_WRITE_ZEROES	= 0x14,

	/* Network (Ethernet frames via SLiRP NAT) */
	KW_IORING_OP_NET_TX_FRAME	= 0x20,
	KW_IORING_OP_NET_RX_BUF		= 0x21,

	/* AF_VSOCK (44-byte virtio_vsock_hdr + payload) */
	KW_IORING_OP_VSOCK_TX_PKT	= 0x30,
	KW_IORING_OP_VSOCK_RX_BUF	= 0x31,
};

/* Per-SQE flags (uint8_t). */
#define KW_IORING_SQE_F_NONE		0x00U
#define KW_IORING_SQE_F_OFFSET_SECTORS	(1U << 0)	/* block offset in 512 B sectors */
#define KW_IORING_SQE_F_SKIP_CQE_ON_OK	(1U << 1)	/* omit CQE when res >= 0 */
#define KW_IORING_SQE_F_DRAIN		(1U << 2)	/* barrier before this SQE */

/* Per-CQE flags (uint32_t). */
#define KW_IORING_CQE_F_NONE		0x00000000U
#define KW_IORING_CQE_F_MORE		(1U << 0)	/* more host RX items queued */
#define KW_IORING_CQE_F_ZERO_FILLED	(1U << 1)	/* block read hit sparse hole */
#define KW_IORING_CQE_F_SUBSYS_BLK	(1U << 8)
#define KW_IORING_CQE_F_SUBSYS_NET	(1U << 9)
#define KW_IORING_CQE_F_SUBSYS_VSOCK	(1U << 10)

/* Standard Linux negated errnos returned in kw_io_cqe.res. */
#define KW_IORING_EIO			5
#define KW_IORING_EAGAIN		11
#define KW_IORING_EFAULT		14
#define KW_IORING_ENODEV		19
#define KW_IORING_EINVAL		22
#define KW_IORING_ENOSPC		28
#define KW_IORING_EROFS			30
#define KW_IORING_EMSGSIZE		90
#define KW_IORING_EOPNOTSUPP		95

/*
 * Cache Line 0 (offset 0..128): Read-mostly geometry and feature header.
 * Written once by guest before wasm_io_ring_register(); cached by host.
 */
struct kw_io_ring_hdr {
	uint32_t magic;			/*   0: KW_IO_RING_MAGIC */
	uint32_t version;		/*   4: KW_IO_RING_ABI_VERSION (1) */
	uint32_t sq_cap;		/*   8: power-of-2 in [64, 256] */
	uint32_t cq_cap;		/*  12: power-of-2 in [64, 256] */
	uint32_t sq_mask;		/*  16: sq_cap - 1 */
	uint32_t cq_mask;		/*  20: cq_cap - 1 */
	uint32_t sq_off;		/*  24: byte offset to SQE array (640) */
	uint32_t cq_off;		/*  28: byte offset to CQE array */
	uint32_t region_bytes;		/*  32: total ring allocation bytes */
	uint32_t features;		/*  36: KW_IO_RING_F_* bitmask */
	uint8_t  _pad0[88];		/*  40: zero padding to 128 B */
};

/*
 * Cache Lines 1 & 2 (offset 128..384): Submission Queue Ring (SqRing).
 * Producer (guest) and consumer (host) occupy distinct 128-byte cache lines
 * to prevent false sharing on both 64 B and 128 B cache-line CPUs.
 */
struct kw_io_sq_ring {
	/* Cache Line 1 (offset 128..256): guest-written producer state */
	uint32_t tail;			/*   0: free-running u32 (Release) */
	uint32_t kicks;			/*   4: telemetry: host kicks issued */
	uint32_t kicks_suppressed;	/*   8: telemetry: kicks skipped */
	uint32_t _reserved_prod;	/*  12: must be 0 */
	uint8_t  _pad_prod[112];	/*  16: zero padding to 128 B */

	/* Cache Line 2 (offset 256..384): host-written consumer state */
	uint32_t head;			/* 128: free-running u32 (Release) */
	uint32_t flags;			/* 132: RING_F_HOST_POLLING */
	uint32_t dropped;		/* 136: telemetry: clamped/invalid SQ */
	uint32_t _reserved_cons;	/* 140: must be 0 */
	uint8_t  _pad_cons[112];	/* 144: zero padding to 128 B */
};

/*
 * Cache Lines 3 & 4 (offset 384..640): Completion Queue Ring (CqRing).
 * Producer (host) and consumer (guest) occupy distinct 128-byte cache lines.
 */
struct kw_io_cq_ring {
	/* Cache Line 3 (offset 384..512): host-written producer state */
	uint32_t tail;			/*   0: free-running u32 (Release) */
	uint32_t overflow;		/*   4: telemetry: CQ full stalls */
	uint32_t irqs_raised;		/*   8: telemetry: guest IRQs raised */
	uint32_t irqs_suppressed;	/*  12: telemetry: guest IRQs skipped */
	uint8_t  _pad_prod[112];	/*  16: zero padding to 128 B */

	/* Cache Line 4 (offset 512..640): guest-written consumer state */
	uint32_t head;			/* 128: free-running u32 (Release) */
	uint32_t flags;			/* 132: RING_F_GUEST_NEED_IRQ | RING_F_EVENT_IDX */
	uint32_t event_idx;		/* 136: (ctrl+520) VirtIO adaptive IRQ threshold */
	uint32_t _reserved_cons1;	/* 140: must be 0 */
	uint8_t  _pad_cons[112];	/* 144: zero padding to 128 B */
};

/*
 * Fixed 640-byte control header preceding the SQE and CQE descriptor arrays.
 */
struct kw_io_ring_ctrl {
	struct kw_io_ring_hdr hdr;	/*   0..128 */
	struct kw_io_sq_ring  sq;	/* 128..384 */
	struct kw_io_cq_ring  cq;	/* 384..640 */
};

/*
 * Unified Submission Queue Entry (32 bytes, exact zero-padding little-endian).
 */
struct kw_io_sqe {
	uint8_t  opcode;		/*  0: enum kw_io_ring_opcode */
	uint8_t  flags;			/*  1: KW_IORING_SQE_F_* */
	uint16_t dev_id;		/*  2: disk / nic / vsock device id */
	uint32_t len;			/*  4: byte length or RX buf capacity */
	uint64_t user_data;		/*  8: opaque guest request cookie */
	uint64_t guest_addr;		/* 16: linear address in memory 0 */
	uint64_t offset_or_port;	/* 24: block byte/sector off or ports */
};

/*
 * Unified Completion Queue Entry (16 bytes, exact zero-padding little-endian).
 */
struct kw_io_cqe {
	uint64_t user_data;		/*  0: echoed from kw_io_sqe.user_data */
	int32_t  res;			/*  8: >= 0 bytes/ok, < 0 -errno */
	uint32_t flags;			/* 12: KW_IORING_CQE_F_* */
};

/* Compile-time ABI size and exact field-offset assertions (zero padding). */
KW_IO_RING_STATIC_ASSERT(sizeof(struct kw_io_ring_hdr) == 128,
			 "kw_io_ring_hdr must be 128 bytes");
KW_IO_RING_STATIC_ASSERT(sizeof(struct kw_io_sq_ring) == 256,
			 "kw_io_sq_ring must be 256 bytes");
KW_IO_RING_STATIC_ASSERT(sizeof(struct kw_io_cq_ring) == 256,
			 "kw_io_cq_ring must be 256 bytes");
KW_IO_RING_STATIC_ASSERT(sizeof(struct kw_io_ring_ctrl) == 640,
			 "kw_io_ring_ctrl must be 640 bytes");
KW_IO_RING_STATIC_ASSERT(sizeof(struct kw_io_sqe) == 32,
			 "kw_io_sqe must be 32 bytes");
KW_IO_RING_STATIC_ASSERT(sizeof(struct kw_io_cqe) == 16,
			 "kw_io_cqe must be 16 bytes");

KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, magic) == 0, "hdr.magic");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, version) == 4, "hdr.version");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, sq_cap) == 8, "hdr.sq_cap");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, cq_cap) == 12, "hdr.cq_cap");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, sq_mask) == 16, "hdr.sq_mask");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, cq_mask) == 20, "hdr.cq_mask");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, sq_off) == 24, "hdr.sq_off");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, cq_off) == 28, "hdr.cq_off");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, region_bytes) == 32, "hdr.region_bytes");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_hdr, features) == 36, "hdr.features");

KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_ctrl, sq) == 128, "ctrl.sq");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sq_ring, tail) == 0, "sq.tail");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sq_ring, head) == 128, "sq.head");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sq_ring, flags) == 132, "sq.flags");

KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_ctrl, cq) == 384, "ctrl.cq");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cq_ring, tail) == 0, "cq.tail");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cq_ring, head) == 128, "cq.head");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cq_ring, flags) == 132, "cq.flags");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cq_ring, event_idx) == 136, "cq.event_idx");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_ring_ctrl, cq) +
			 offsetof(struct kw_io_cq_ring, event_idx) == 520,
			 "ctrl.cq.event_idx must be at byte offset 520");

KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, opcode) == 0, "sqe.opcode");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, flags) == 1, "sqe.flags");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, dev_id) == 2, "sqe.dev_id");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, len) == 4, "sqe.len");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, user_data) == 8, "sqe.user_data");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, guest_addr) == 16, "sqe.guest_addr");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_sqe, offset_or_port) == 24, "sqe.offset_or_port");

KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cqe, user_data) == 0, "cqe.user_data");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cqe, res) == 8, "cqe.res");
KW_IO_RING_STATIC_ASSERT(offsetof(struct kw_io_cqe, flags) == 12, "cqe.flags");

/* Geometry helpers (128-byte aligned SQE/CQE arrays). */
KW_IO_RING_INLINE uint32_t kw_io_ring_sq_offset(void)
{
	return KW_IO_RING_CTRL_BYTES;
}

KW_IO_RING_INLINE uint32_t kw_io_ring_cq_offset(uint32_t sq_cap)
{
	uint32_t raw = KW_IO_RING_CTRL_BYTES + sq_cap * (uint32_t)sizeof(struct kw_io_sqe);

	return (raw + (KW_IO_RING_CACHE_LINE - 1U)) & ~(KW_IO_RING_CACHE_LINE - 1U);
}

KW_IO_RING_INLINE uint32_t kw_io_ring_region_size(uint32_t sq_cap, uint32_t cq_cap)
{
	uint32_t raw = kw_io_ring_cq_offset(sq_cap) +
		       cq_cap * (uint32_t)sizeof(struct kw_io_cqe);

	return (raw + (KW_IO_RING_CACHE_LINE - 1U)) & ~(KW_IO_RING_CACHE_LINE - 1U);
}

KW_IO_RING_INLINE struct kw_io_sqe *kw_io_ring_sqes(struct kw_io_ring_ctrl *ctrl)
{
	return (struct kw_io_sqe *)((uint8_t *)ctrl + ctrl->hdr.sq_off);
}

KW_IO_RING_INLINE struct kw_io_cqe *kw_io_ring_cqes(struct kw_io_ring_ctrl *ctrl)
{
	return (struct kw_io_cqe *)((uint8_t *)ctrl + ctrl->hdr.cq_off);
}

/*
 * Initialise a zeroed 128-byte-aligned ring allocation prior to registration.
 * Returns 0 on success or -KW_IORING_EINVAL if sq_cap/cq_cap are out of range.
 */
KW_IO_RING_INLINE int kw_io_ring_init_ctrl(struct kw_io_ring_ctrl *ctrl,
					   uint32_t sq_cap,
					   uint32_t cq_cap,
					   uint32_t features)
{
	if (sq_cap < KW_IO_RING_MIN_CAP || sq_cap > KW_IO_RING_MAX_CAP ||
	    (sq_cap & (sq_cap - 1U)) != 0U)
		return -KW_IORING_EINVAL;
	if (cq_cap < KW_IO_RING_MIN_CAP || cq_cap > KW_IO_RING_MAX_CAP ||
	    (cq_cap & (cq_cap - 1U)) != 0U)
		return -KW_IORING_EINVAL;

	ctrl->hdr.magic = KW_IO_RING_MAGIC;
	ctrl->hdr.version = KW_IO_RING_ABI_VERSION;
	ctrl->hdr.sq_cap = sq_cap;
	ctrl->hdr.cq_cap = cq_cap;
	ctrl->hdr.sq_mask = sq_cap - 1U;
	ctrl->hdr.cq_mask = cq_cap - 1U;
	ctrl->hdr.sq_off = kw_io_ring_sq_offset();
	ctrl->hdr.cq_off = kw_io_ring_cq_offset(sq_cap);
	ctrl->hdr.region_bytes = kw_io_ring_region_size(sq_cap, cq_cap);
	ctrl->hdr.features = features;
	return 0;
}

/*
 * Guest-side lock-free SPSC submission helper:
 * Publishes @new_tail with Release semantics, executes a SeqCst fence, and
 * checks RING_F_HOST_POLLING to decide whether the guest must invoke
 * wasm_io_ring_kick().
 */
KW_IO_RING_INLINE bool kw_io_ring_submit_need_kick(struct kw_io_ring_ctrl *ctrl,
						   uint32_t new_tail)
{
	uint32_t hflags;

	__atomic_store_n(&ctrl->sq.tail, new_tail, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	hflags = __atomic_load_n(&ctrl->sq.flags, __ATOMIC_ACQUIRE);
	if (hflags & RING_F_HOST_POLLING) {
		ctrl->sq.kicks_suppressed++;
		return false;
	}
	ctrl->sq.kicks++;
	return true;
}

/*
 * Guest-side lock-free SPSC IRQ arm helper (Dekker re-check):
 * Sets RING_F_GUEST_NEED_IRQ, issues a SeqCst fence, and re-checks cq.tail.
 * Returns true if the CQ is genuinely empty and the guest may sleep waiting
 * for WASM_IRQ_IO_RING; returns false if a CQE arrived concurrently (and
 * clears RING_F_GUEST_NEED_IRQ so the caller can drain immediately).
 */
KW_IO_RING_INLINE bool kw_io_ring_cq_arm_irq(struct kw_io_ring_ctrl *ctrl,
					     uint32_t local_cq_head)
{
	uint32_t cq_tail;

	__atomic_store_n(&ctrl->cq.flags, RING_F_GUEST_NEED_IRQ, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	cq_tail = __atomic_load_n(&ctrl->cq.tail, __ATOMIC_ACQUIRE);
	if (cq_tail != local_cq_head) {
		__atomic_store_n(&ctrl->cq.flags, 0U, __ATOMIC_RELEASE);
		return false;
	}
	return true;
}

/*
 * VirtIO wraparound-safe vring_need_event(event_idx, new_idx, old_idx) predicate:
 * returns true iff advancing producer cursor from @old_idx to @new_idx crossed
 * past @event_idx (byte-for-byte parity with nanocell-os io_ring::vring_need_event).
 */
KW_IO_RING_INLINE bool kw_io_ring_vring_need_event(uint32_t event_idx,
						   uint32_t new_idx,
						   uint32_t old_idx)
{
	return (uint32_t)(new_idx - event_idx - 1U) < (uint32_t)(new_idx - old_idx);
}

/*
 * Guest-side adaptive VirtIO event_idx IRQ arm helper (Dekker SeqCst re-check):
 * Suppresses host IRQs until cq.tail crosses past @event_idx (for example
 * local_cq_head + batch_threshold - 1). Returns true if @event_idx has not yet
 * been reached (safe to sleep); returns false if completions already crossed
 * @event_idx (and clears cq.flags so the caller drains immediately).
 */
KW_IO_RING_INLINE bool kw_io_ring_cq_arm_event_idx(struct kw_io_ring_ctrl *ctrl,
						   uint32_t local_cq_head,
						   uint32_t event_idx)
{
	uint32_t cq_tail, avail, needed;

	__atomic_store_n(&ctrl->cq.event_idx, event_idx, __ATOMIC_RELEASE);
	__atomic_store_n(&ctrl->cq.flags,
			 RING_F_GUEST_NEED_IRQ | RING_F_EVENT_IDX,
			 __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	cq_tail = __atomic_load_n(&ctrl->cq.tail, __ATOMIC_ACQUIRE);
	avail = (uint32_t)(cq_tail - local_cq_head);
	needed = (uint32_t)(event_idx - local_cq_head);
	if (needed >= ctrl->hdr.cq_cap || avail > needed) {
		__atomic_store_n(&ctrl->cq.flags, 0U, __ATOMIC_RELEASE);
		return false;
	}
	return true;
}

#ifdef __cplusplus
}
#endif

#endif /* KW_IO_RING_ABI_H */
