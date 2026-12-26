/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 Nanocell Labs
 *
 * Host-side C11 ABI, alignment, and behavioral verification suite for
 * Wave 17-SMP Track 4 (KW_SMP_OPT_ABI.h):
 *   1. Host-granularity 16 KiB / 64 KiB fault_around windowing & fault drop
 *   2. SMP multi-queue device IRQ table & 128-byte cache-line isolation
 *   3. KWACCEL_CAP_SMP_MIGRATE Send-fiber vs JSPI-pinning state machine
 *   4. Dynamic linker .so RELRO inward-aligned coalesced mprotect & ASID ops
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "../io-ring/KW_HOST_EXT_ABI.h"
#include "KW_SMP_OPT_ABI.h"

static void test_abi_constants_and_non_collision(void)
{
	/* Verify zero collision with existing host_ext bits (16..19) & opcodes. */
	uint64_t existing = KWACCEL_CAP_IO_RING | KWACCEL_CAP_ELF_BUILDID |
			    KWACCEL_CAP_DAX_RO | KWACCEL_CAP_MM_ORACLE;
	uint64_t w17smp = KWACCEL_CAP_SMP_MIGRATE |
			  KWACCEL_CAP_SMP_IRQ_ROUTING |
			  KWACCEL_CAP_ASID_MMU;

	assert((existing & w17smp) == 0ULL);
	assert(KWACCEL_CAP_SMP_MIGRATE == (1ULL << 20));
	assert(KWACCEL_CAP_SMP_IRQ_ROUTING == (1ULL << 21));
	assert(KWACCEL_CAP_ASID_MMU == (1ULL << 22));
	assert(KWACCEL_OP_SMP_IRQ_TABLE != KWACCEL_OP_MM_ORACLE_UPDATE);
	assert(KWACCEL_OP_SMP_IRQ_TABLE == 0x53U);
	assert(KW_MMU_OP_SWITCH_ASID == 6U);
	assert(KW_MMU_OP_BATCH == 7U);
	assert(KW_MMU_OP_EVICT_ASID == 8U);

	/* Verify MMU_OP_MAP c-argument wire packing matches hw_mmu.rs (len<<8|prot). */
	assert(kw_mmu_map_arg_c(16384ULL, KW_MMU_PROT_R) == ((16384ULL << 8) | 1ULL));
	assert(kw_mmu_map_arg_c(65536ULL, KW_MMU_PROT_RW) == ((65536ULL << 8) | 2ULL));
}

static void test_fault_around_window_and_drop(void)
{
	/* Apple Silicon 16 KiB host granule: aligned VMA populates 4 pages in 1 fault. */
	struct kw_fault_around_win w16 =
		kw_calc_fault_around_win(0x10005000ULL, 0x10000000ULL, 0x10040000ULL,
					 kw_fault_around_window_bytes(16384U));
	assert(w16.base_va == 0x10004000ULL);
	assert(w16.nr_pages == 4U);

	/* Windows 64 KiB host granule: aligned VMA populates 16 pages in 1 fault. */
	struct kw_fault_around_win w64 =
		kw_calc_fault_around_win(0x10015000ULL, 0x10000000ULL, 0x10080000ULL,
					 kw_fault_around_window_bytes(65536U));
	assert(w64.base_va == 0x10010000ULL);
	assert(w64.nr_pages == 16U);

	/* VMA boundary clamping: small 12 KiB .so segment never escapes VMA. */
	struct kw_fault_around_win w_vma =
		kw_calc_fault_around_win(0x10002000ULL, 0x10001000ULL, 0x10004000ULL,
					 16384U);
	assert(w_vma.base_va == 0x10001000ULL);
	assert(w_vma.nr_pages == 3U);

	/* PMD (2 MiB) boundary clamping: window stays inside single PTE page. */
	struct kw_fault_around_win w_pmd =
		kw_calc_fault_around_win(0x001ff000ULL, 0x00000000ULL, 0x00400000ULL,
					 65536U);
	assert(w_pmd.base_va == 0x001f0000ULL);
	assert(w_pmd.nr_pages == 16U);
	assert(w_pmd.base_va + ((uint64_t)w_pmd.nr_pages << 12) == 0x00200000ULL);

	/* Simulate sequential 256 KiB .so cold read: 64 x 4 KiB pages. */
	uint32_t faults_4k = 0, faults_16k = 0, faults_64k = 0;
	bool mapped_16k[64] = { false };
	bool mapped_64k[64] = { false };
	uint64_t vma_start = 0x20000000ULL, vma_end = 0x20040000ULL;

	for (uint32_t i = 0; i < 64; i++) {
		uint64_t va = vma_start + ((uint64_t)i << 12);

		faults_4k++;
		if (!mapped_16k[i]) {
			struct kw_fault_around_win w =
				kw_calc_fault_around_win(va, vma_start, vma_end, 16384U);
			uint32_t b = (uint32_t)((w.base_va - vma_start) >> 12);
			faults_16k++;
			for (uint32_t k = 0; k < w.nr_pages; k++)
				mapped_16k[b + k] = true;
		}
		if (!mapped_64k[i]) {
			struct kw_fault_around_win w =
				kw_calc_fault_around_win(va, vma_start, vma_end, 65536U);
			uint32_t b = (uint32_t)((w.base_va - vma_start) >> 12);
			faults_64k++;
			for (uint32_t k = 0; k < w.nr_pages; k++)
				mapped_64k[b + k] = true;
		}
	}
	assert(faults_4k == 64U);
	assert(faults_16k == 16U); /* 4.0x fault drop */
	assert(faults_64k == 4U);  /* 16.0x fault drop */
}

static void test_smp_irq_table_layout(void)
{
	struct kw_smp_irq_table tbl;
	struct kw_host_ext_desc d;

	memset(&tbl, 0, sizeof(tbl));
	tbl.magic = KW_SMP_IRQ_TABLE_MAGIC;
	tbl.version = KW_SMP_IRQ_TABLE_VERSION;
	tbl.nr_cpus = 4U;
	tbl.routable_irq_mask = KW_SMP_ROUTABLE_IRQ_MASK;
	tbl.flags = KW_SMP_IRQ_F_PERCPU_NAPI | KW_SMP_IRQ_F_ANY_CPU_IORING;
	for (uint32_t c = 0; c < tbl.nr_cpus; c++) {
		tbl.irq_word_addr[c] = 0x00100000U + c * KW_IRQ_WORD_STRIDE;
		/* Every vCPU's IRQ word must sit on its own 128 B cache line. */
		assert((tbl.irq_word_addr[c] & (KW_IRQ_WORD_STRIDE - 1U)) == 0U);
		if (c > 0)
			assert(tbl.irq_word_addr[c] - tbl.irq_word_addr[c - 1] >= KW_IRQ_WORD_STRIDE);
	}

	assert((tbl.routable_irq_mask & (1U << KW_WASM_IRQ_NET)) != 0U);
	assert((tbl.routable_irq_mask & (1U << KW_WASM_IRQ_BLOCK)) != 0U);
	assert((tbl.routable_irq_mask & (1U << KW_WASM_IRQ_VSOCK)) != 0U);
	assert((tbl.routable_irq_mask & (1U << KW_WASM_IRQ_IO_RING)) != 0U);
	/* Console (1), Sync (4), Snapshot (8), Drop-caches (11) stay on CPU 0. */
	assert((tbl.routable_irq_mask & (1U << 1)) == 0U);
	assert((tbl.routable_irq_mask & (1U << 8)) == 0U);

	memset(&d, 0, sizeof(d));
	d.abi_version = KW_HOST_EXT_ABI_VERSION;
	d.opcode = KWACCEL_OP_SMP_IRQ_TABLE;
	d.in_sg_addr = (uint64_t)(uintptr_t)&tbl;
	d.in_len = (uint32_t)sizeof(tbl);
	assert(d.in_len == 80U);
}

/* Model of kernel kw_smp_migrate_enabled() and snapshot reconciliation. */
enum kw_migrate_mode {
	KW_MIGRATE_AUTO = -1,
	KW_MIGRATE_OFF  = 0,
	KW_MIGRATE_ON   = 1,
};

static bool eval_smp_migrate(enum kw_migrate_mode param, uint64_t host_caps)
{
	if (param == KW_MIGRATE_OFF)
		return false;
	return (host_caps & KWACCEL_CAP_SMP_MIGRATE) != 0ULL;
}

static uint32_t reconcile_park_migration_disabled(uint32_t cur_mig_dis,
						  bool new_host_migrate)
{
	if (new_host_migrate && cur_mig_dis > 0U)
		return cur_mig_dis - 1U;
	if (!new_host_migrate && cur_mig_dis == 0U)
		return 1U;
	return cur_mig_dis;
}

static void test_smp_migrate_state_machine(void)
{
	/* Legacy JSPI host (caps = 0): NEVER enables Send migration even if kw.smp_migrate=1. */
	assert(eval_smp_migrate(KW_MIGRATE_AUTO, 0ULL) == false);
	assert(eval_smp_migrate(KW_MIGRATE_ON, 0ULL) == false);
	assert(eval_smp_migrate(KW_MIGRATE_OFF, 0ULL) == false);

	/* Rust Wasmtime host advertising KWACCEL_CAP_SMP_MIGRATE: enabled in auto/1, off in 0. */
	assert(eval_smp_migrate(KW_MIGRATE_AUTO, KWACCEL_CAP_SMP_MIGRATE) == true);
	assert(eval_smp_migrate(KW_MIGRATE_ON, KWACCEL_CAP_SMP_MIGRATE) == true);
	assert(eval_smp_migrate(KW_MIGRATE_OFF, KWACCEL_CAP_SMP_MIGRATE) == false);

	/* Cross-host snapshot restore: Send->JSPI re-pins (0->1); JSPI->Send unpins (1->0). */
	assert(reconcile_park_migration_disabled(0U, false) == 1U);
	assert(reconcile_park_migration_disabled(1U, true) == 0U);
	assert(reconcile_park_migration_disabled(1U, false) == 1U);
	assert(reconcile_park_migration_disabled(0U, true) == 0U);
}

static void test_relro_mprotect_coalescing_safety(void)
{
	/* Aligned 64 KiB RELRO range on 16 KiB Apple Silicon: 4 granules -> 1 MMU_OP_PROTECT. */
	struct kw_coalesced_span s1 =
		kw_calc_inward_granule_span(0x30000000ULL, 0x30010000ULL, 16384U);
	assert(s1.lo == 0x30000000ULL && s1.hi == 0x30010000ULL && s1.granules == 4U);

	/* Unaligned 4 KiB single-page mprotect inside a 16 KiB granule: MUST NOT coalesce
	 * (inward span is empty -> exact 4 KiB hwInspectSlot() preserves sibling sub-pages!). */
	struct kw_coalesced_span s2 =
		kw_calc_inward_granule_span(0x30001000ULL, 0x30002000ULL, 16384U);
	assert(s2.granules == 0U);

	/* Unaligned head (4 KiB) + 2 full 16 KiB granules + unaligned tail (8 KiB) = 44 KiB:
	 * only the exact interior [0x30004000, 0x3000c000) is coalesced! */
	struct kw_coalesced_span s3 =
		kw_calc_inward_granule_span(0x30003000ULL, 0x3000e000ULL, 16384U);
	assert(s3.lo == 0x30004000ULL && s3.hi == 0x3000c000ULL && s3.granules == 2U);

	/* High VA >= 4 GiB: outside memory-1 aperture -> skipped cleanly (soft-TLB fallback). */
	struct kw_coalesced_span s4 =
		kw_calc_inward_granule_span(0x7fff00000000ULL, 0x7fff00040000ULL, 16384U);
	assert(s4.granules == 0U);

	/* Batch entry wire sanity (32-byte entry locked with asid_cache.rs #525). */
	struct kw_mmu_batch_entry e;
	memset(&e, 0, sizeof(e));
	e.op = KW_MMU_OP_PROTECT;
	e.prot = KW_MMU_PROT_R;
	e.guest_va = s1.lo;
	e.mem0_off = 0ULL;
	e.len = s1.hi - s1.lo;
	assert(sizeof(e) == 32U);
	assert(e.len == 65536ULL);
}

int main(void)
{
	test_abi_constants_and_non_collision();
	test_fault_around_window_and_drop();
	test_smp_irq_table_layout();
	test_smp_migrate_state_machine();
	test_relro_mprotect_coalescing_safety();
	printf("verify_smp_abi: ALL 5 SUITES PASS "
	       "(CAP_SMP_MIGRATE=1<<20, CAP_SMP_IRQ_ROUTING=1<<21, CAP_ASID_MMU=1<<22, "
	       "IRQ_TABLE=80B, BATCH=32B, EVICT_ASID=8, fault_around 4x/16x drop, RELRO inward-safe)\n");
	return 0;
}
