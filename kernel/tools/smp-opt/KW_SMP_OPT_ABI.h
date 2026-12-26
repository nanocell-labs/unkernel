/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Wave 17-SMP kernel<->host ABI definitions and geometry helpers for:
 *   1. Host-granularity 16 KiB / 64 KiB fault_around (anon + file/EROFS/.so)
 *      with single contiguous MMU_OP_MAP prefill.
 *   2. SMP multi-queue device IRQ routing (kwnet / kwblk / kwvsock / io_ring)
 *      across all vCPUs' kw_irq_words[cpu].
 *   3. Host-advertised cross-vCPU Send fiber migration
 *      (KWACCEL_CAP_SMP_MIGRATE = 1ULL << 20, 0 new Wasm imports).
 *   4. Coalesced dynamic-linker RELRO mprotect + MMU_OP_SWITCH_ASID = 6.
 *
 * Copyright (C) 2026 Nanocell Labs
 *
 * Backward-compatibility guarantees:
 *   - KW_ABI_VERSION remains 9 (include/kw_emu.h untouched).
 *   - 0 new mandatory Wasm imports (multiplexed over existing
 *     unkernel.wasm_driver_accel_op and unkernel.kw_host_jit_mmu).
 *   - Legacy Node/browser JSPI hosts advertise none of bits 20..22 and keep
 *     100% strict CPU pinning, CPU-0 device routing, and 0 runtime overhead.
 */

#ifndef KW_SMP_OPT_ABI_H
#define KW_SMP_OPT_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/build_bug.h>
#define KW_SMP_OPT_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define KW_SMP_OPT_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Existing kw_host_ext capability bits (bits 16..19) for non-overlap checks. */
#ifndef KWACCEL_CAP_IO_RING
#define KWACCEL_CAP_IO_RING		(1ULL << 16)
#define KWACCEL_CAP_ELF_BUILDID		(1ULL << 17)
#define KWACCEL_CAP_DAX_RO		(1ULL << 18)
#define KWACCEL_CAP_MM_ORACLE		(1ULL << 19)
#endif

/* Wave 17-SMP capability bits in kwaccel_desc.out_caps (KW_HOST_EXT_OP_QUERY). */
#define KWACCEL_CAP_SMP_MIGRATE		(1ULL << 20)	/* Send cross-vCPU TaskFiber resume */
#define KWACCEL_CAP_SMP_IRQ_ROUTING	(1ULL << 21)	/* Multi-vCPU device IRQ delivery */
#define KWACCEL_CAP_ASID_MMU		(1ULL << 22)	/* Multi-ASID switch_mm + coalesced MMU */

/* Wave 17-SMP zero-import host_ext control opcode (wasm_driver_accel_op). */
#define KWACCEL_OP_SMP_IRQ_TABLE	0x53U		/* publish kw_irq_words[0..NR_CPUS-1] */

/* Existing & Wave 17-SMP kw_host_jit_mmu(op, a, b, c) operation codes. */
#define KW_MMU_OP_GRANULARITY		0U
#define KW_MMU_OP_MAP			1U
#define KW_MMU_OP_UNMAP			2U
#define KW_MMU_OP_PROTECT		3U
#define KW_MMU_OP_RESET			4U
#define KW_MMU_OP_DISCARD		5U
#define KW_MMU_OP_SWITCH_ASID		6U		/* a=new_pgd, b=old_pgd, c=flags */
#define KW_MMU_OP_BATCH			7U		/* a=entries_ptr, b=count, c=flags */
#define KW_MMU_OP_EVICT_ASID		8U		/* a=pgd, b=0, c=0 */

/* Flags for KW_MMU_OP_SWITCH_ASID (argument c, locked with asid_cache.rs #525). */
#define KW_ASID_SWITCH_F_NONE		0ULL		/* default minimal-diff LazyDemand */
#define KW_ASID_SWITCH_F_EVICT_OLD	(1ULL << 0)	/* evict old_pgd (new_pgd==0: evict only) */
#define KW_ASID_SWITCH_F_EAGER		(1ULL << 1)	/* EagerRemap (budget in c>>16) */
#define KW_ASID_SWITCH_F_LAZY		(1ULL << 2)	/* explicit LazyDemand */

/* Flags for KW_MMU_OP_BATCH (argument c, locked with asid_cache.rs #525). */
#define KW_MMU_BATCH_F_FLUSH		0ULL		/* flush batch immediately */
#define KW_MMU_BATCH_F_DEFER		1ULL		/* defer flush until barrier/exit */
#define KW_MMU_BATCH_MAX_COUNT		1024U

/* Hardware protection levels matching hw_mmu.rs / kwemu.zig. */
#define KW_MMU_PROT_NONE		0U
#define KW_MMU_PROT_R			1U
#define KW_MMU_PROT_RW			2U

/* Page and host-granule geometry constants. */
#define KW_PAGE_SHIFT			12U
#define KW_PAGE_SIZE			(1ULL << KW_PAGE_SHIFT)
#define KW_PMD_SHIFT			21U
#define KW_PMD_SIZE			(1ULL << KW_PMD_SHIFT)
#define KW_HW_VA_LIMIT_4G		(1ULL << 32)
#define KW_GRAN_16K			(16ULL << 10)
#define KW_GRAN_64K			(64ULL << 10)
#define KW_IRQ_WORD_STRIDE		128U

/* Device IRQ numbers matching arch/wasm/include/asm/irq.h. */
#define KW_WASM_IRQ_NET			2U
#define KW_WASM_IRQ_BLOCK		3U
#define KW_WASM_IRQ_VSOCK		6U
#define KW_WASM_IRQ_IO_RING		15U
#define KW_SMP_ROUTABLE_IRQ_MASK	((1U << KW_WASM_IRQ_NET) | \
					 (1U << KW_WASM_IRQ_BLOCK) | \
					 (1U << KW_WASM_IRQ_VSOCK) | \
					 (1U << KW_WASM_IRQ_IO_RING))

/*
 * Published once at boot (and after snapshot restore) via
 * wasm_driver_accel_op(KWACCEL_OP_SMP_IRQ_TABLE) when the host advertises
 * KWACCEL_CAP_SMP_IRQ_ROUTING. Gives the host's DeviceIrqRouter the exact
 * guest linear addresses of every vCPU's 128-byte-aligned pending-IRQ word.
 *
 * Fixed 80 bytes, zero implicit padding, naturally aligned, little-endian.
 */
#define KW_SMP_IRQ_TABLE_MAGIC		0x4B574951U	/* "KWIQ" */
#define KW_SMP_IRQ_TABLE_VERSION	1U
#define KW_SMP_IRQ_MAX_CPUS		16U

#define KW_SMP_IRQ_F_PERCPU_NAPI	(1U << 0)	/* kwnet supports per-vCPU NAPI */
#define KW_SMP_IRQ_F_ANY_CPU_IORING	(1U << 1)	/* io_ring handlers are SMP-safe */

struct kw_smp_irq_table {
	uint32_t magic;				/*  0: KW_SMP_IRQ_TABLE_MAGIC ("KWIQ") */
	uint16_t version;			/*  4: KW_SMP_IRQ_TABLE_VERSION (1) */
	uint16_t nr_cpus;			/*  6: possible CPUs (1..16) */
	uint32_t routable_irq_mask;		/*  8: KW_SMP_ROUTABLE_IRQ_MASK */
	uint32_t flags;				/* 12: KW_SMP_IRQ_F_* */
	uint32_t irq_word_addr[KW_SMP_IRQ_MAX_CPUS]; /* 16..80: linear addr per vCPU */
};

/*
 * Exact 32-byte batch entry for KW_MMU_OP_BATCH (op=7, a=mem0_buf_ptr, b=count).
 * Byte-for-byte mirror of nanocell-os/src/wasm_os/asid_cache.rs (#525).
 * Naturally aligned, zero implicit padding, little-endian.
 */
#define KW_MMU_BATCH_MAX_ENTRIES	16U

struct kw_mmu_batch_entry {
	uint32_t op;				/*  0: 1=MAP, 2=UNMAP, 3=PROTECT, 5=DISCARD */
	uint32_t prot;				/*  4: KW_MMU_PROT_{NONE,R,RW} */
	uint64_t guest_va;			/*  8: aligned guest VA in [0, 4 GiB) */
	uint64_t mem0_off;			/* 16: aligned mem0 offset (0 for UNMAP/PROTECT) */
	uint64_t len;				/* 24: aligned byte length */
};

/*
 * Host-granularity fault_around window descriptor (used to validate exact
 * VMA / PMD / file_end clamping before batch PTE population).
 */
struct kw_fault_around_win {
	uint64_t base_va;
	uint32_t nr_pages;
};

/*
 * Inward-aligned coalesced mprotect span: only full host granules completely
 * contained inside [start, end) are eligible for a single contiguous
 * MMU_OP_PROTECT/UNMAP call; partial head/tail 4 KiB sub-pages are handled by
 * exact 4 KiB hwInspectSlot() reconciliation so mixed sub-page permissions
 * never leak across 16 KiB / 64 KiB host granules.
 */
struct kw_coalesced_span {
	uint64_t lo;
	uint64_t hi;
	uint32_t granules;
};

static inline uint32_t kw_fault_around_window_bytes(uint32_t hw_gran)
{
	if (hw_gran >= (uint32_t)KW_GRAN_64K)
		return (uint32_t)KW_GRAN_64K;
	if (hw_gran >= (uint32_t)KW_GRAN_16K)
		return (uint32_t)KW_GRAN_16K;
	return (uint32_t)KW_GRAN_16K;
}

static inline struct kw_fault_around_win
kw_calc_fault_around_win(uint64_t fault_va, uint64_t vma_start, uint64_t vma_end,
			 uint32_t win_bytes)
{
	struct kw_fault_around_win w = { 0, 0 };
	uint64_t page_va = fault_va & ~(KW_PAGE_SIZE - 1ULL);
	uint64_t pmd_lo = page_va & ~(KW_PMD_SIZE - 1ULL);
	uint64_t pmd_hi = pmd_lo + KW_PMD_SIZE;
	uint64_t lo, hi;

	if (win_bytes < KW_PAGE_SIZE || (win_bytes & (win_bytes - 1U)) != 0U)
		win_bytes = (uint32_t)KW_GRAN_16K;
	if (vma_end <= vma_start || page_va < vma_start || page_va >= vma_end)
		return w;

	lo = page_va & ~((uint64_t)win_bytes - 1ULL);
	hi = lo + (uint64_t)win_bytes;
	if (lo < vma_start)
		lo = vma_start;
	if (lo < pmd_lo)
		lo = pmd_lo;
	if (hi > vma_end)
		hi = vma_end;
	if (hi > pmd_hi)
		hi = pmd_hi;
	if (hi <= lo)
		return w;

	w.base_va = lo;
	w.nr_pages = (uint32_t)((hi - lo) >> KW_PAGE_SHIFT);
	return w;
}

static inline struct kw_coalesced_span
kw_calc_inward_granule_span(uint64_t start, uint64_t end, uint32_t hw_gran)
{
	struct kw_coalesced_span s = { 0, 0, 0 };
	uint64_t g = hw_gran;
	uint64_t eff_end, lo, hi;

	if (g < KW_PAGE_SIZE || (g & (g - 1ULL)) != 0ULL)
		return s;
	if (start >= KW_HW_VA_LIMIT_4G || end <= start)
		return s;

	eff_end = end < KW_HW_VA_LIMIT_4G ? end : KW_HW_VA_LIMIT_4G;
	lo = (start + g - 1ULL) & ~(g - 1ULL);
	hi = eff_end & ~(g - 1ULL);
	if (hi <= lo)
		return s;

	s.lo = lo;
	s.hi = hi;
	s.granules = (uint32_t)((hi - lo) / g);
	return s;
}

static inline uint64_t kw_mmu_map_arg_c(uint64_t len_bytes, uint32_t prot)
{
	return (len_bytes << 8) | (uint64_t)(prot & 0xFFU);
}

/* Compile-time ABI assertions (zero implicit padding, zero bit/opcode collisions). */
KW_SMP_OPT_STATIC_ASSERT(KWACCEL_CAP_SMP_MIGRATE == (1ULL << 20),
			 "KWACCEL_CAP_SMP_MIGRATE must be bit 20");
KW_SMP_OPT_STATIC_ASSERT(KWACCEL_CAP_SMP_IRQ_ROUTING == (1ULL << 21),
			 "KWACCEL_CAP_SMP_IRQ_ROUTING must be bit 21");
KW_SMP_OPT_STATIC_ASSERT(KWACCEL_CAP_ASID_MMU == (1ULL << 22),
			 "KWACCEL_CAP_ASID_MMU must be bit 22");
KW_SMP_OPT_STATIC_ASSERT((KWACCEL_CAP_SMP_MIGRATE &
			  (KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID |
			   KWACCEL_CAP_DAX_RO | KWACCEL_CAP_MM_ORACLE)) == 0ULL,
			 "SMP capability bits must not collide with bits 16..19");
KW_SMP_OPT_STATIC_ASSERT(KWACCEL_OP_SMP_IRQ_TABLE == 0x53U,
			 "KWACCEL_OP_SMP_IRQ_TABLE must be 0x53");
KW_SMP_OPT_STATIC_ASSERT(KW_MMU_OP_SWITCH_ASID == 6U,
			 "KW_MMU_OP_SWITCH_ASID must be 6");
KW_SMP_OPT_STATIC_ASSERT(KW_MMU_OP_BATCH == 7U,
			 "KW_MMU_OP_BATCH must be 7");
KW_SMP_OPT_STATIC_ASSERT(KW_MMU_OP_EVICT_ASID == 8U,
			 "KW_MMU_OP_EVICT_ASID must be 8");
KW_SMP_OPT_STATIC_ASSERT(KW_SMP_ROUTABLE_IRQ_MASK == 0x0000804CU,
			 "Routable mask must be NET(2)|BLOCK(3)|VSOCK(6)|IO_RING(15)");

KW_SMP_OPT_STATIC_ASSERT(sizeof(struct kw_smp_irq_table) == 80,
			 "kw_smp_irq_table must be 80 bytes");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_smp_irq_table, magic) == 0, "irq_table.magic");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_smp_irq_table, version) == 4, "irq_table.version");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_smp_irq_table, nr_cpus) == 6, "irq_table.nr_cpus");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_smp_irq_table, routable_irq_mask) == 8, "irq_table.mask");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_smp_irq_table, flags) == 12, "irq_table.flags");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_smp_irq_table, irq_word_addr) == 16, "irq_table.addrs");

KW_SMP_OPT_STATIC_ASSERT(sizeof(struct kw_mmu_batch_entry) == 32,
			 "kw_mmu_batch_entry must be 32 bytes (matches asid_cache.rs #525)");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_mmu_batch_entry, op) == 0, "batch.op");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_mmu_batch_entry, prot) == 4, "batch.prot");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_mmu_batch_entry, guest_va) == 8, "batch.guest_va");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_mmu_batch_entry, mem0_off) == 16, "batch.mem0_off");
KW_SMP_OPT_STATIC_ASSERT(offsetof(struct kw_mmu_batch_entry, len) == 24, "batch.len");

#ifdef __cplusplus
}
#endif

#endif /* KW_SMP_OPT_ABI_H */
