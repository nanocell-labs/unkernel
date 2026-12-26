<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Nanocell Labs -->

# Wave 17-SMP Track 4: Kernel SMP & MMU Optimization Spec

Zero new mandatory Wasm imports, `KW_ABI_VERSION == 9`, `include/kw_emu.h` untouched,
0 `Signed-off-by` lines, 100% backwards-compatible with Node/browser JSPI hosts.

## ABI Extensions (`KW_SMP_OPT_ABI.h`, multiplexed over `wasm_driver_accel_op` & `kw_host_jit_mmu`)

| Symbol | Value | Purpose |
| --- | --- | --- |
| `KWACCEL_CAP_SMP_MIGRATE` | `1ULL << 20` | Host supports `Send` cross-vCPU `TaskFiber` resume (`is_new=0`) |
| `KWACCEL_CAP_SMP_IRQ_ROUTING` | `1ULL << 21` | Host routes `NET`/`BLOCK`/`VSOCK`/`IO_RING` IRQs to any vCPU's `kw_irq_words[cpu]` |
| `KWACCEL_CAP_ASID_MMU` | `1ULL << 22` | Host `HwMmuAperture` handles `MMU_OP_SWITCH_ASID = 6` & coalesced ranges |
| `KWACCEL_OP_SMP_IRQ_TABLE` | `0x53U` | Guest publishes 80-byte `struct kw_smp_irq_table` (`"KWIQ"`) |
| `KW_MMU_OP_SWITCH_ASID` | `6U` | `kw_host_jit_mmu(6, new_pgd, old_pgd, flags)` differential ASID switch (locked #525) |
| `KW_MMU_OP_BATCH` | `7U` | `kw_host_jit_mmu(7, entries_ptr, count, flags)` 32B entries (locked #525) |
| `KW_MMU_OP_EVICT_ASID` | `8U` | `kw_host_jit_mmu(8, pgd, 0, 0)` standalone ASID eviction on `kw_mm_release` |

## Four Kernel Patches (Applied in Phase B after `@w17os-kernel-9p-vdso` completes)

1. **`mm: host-granularity fault_around for file and anonymous pages on arch/wasm`**
   - Aligns `fault_around_pages` with host granularity (`kw_hw_mmu_gran`: 16 KiB on Apple Silicon, 64 KiB on Windows; tunable via `kw.fault_around=BYTES`).
   - Adds `kw_post_read_fault_around()` in `do_read_fault()` right after `finish_fault()` + `folio_unlock()` so cold `.so`/`erofs`/`ext4` reads immediately map all newly readahead uptodate pages in the 16 KiB / 64 KiB window in 1 PTL lock (4x–16x fewer `KW_EV_FAULT` crossings).
   - Issues a single contiguous `kw_host_jit_mmu(MMU_OP_MAP, ...)` prefill via `kw_hw_mmu_prefill_range()` when `kw_hw_mmu_gran > 0` for contiguous anon/WP/file fault-around spans, tracking `kw_hw_mmu_kernel_mapped` per CPU so `switch_mm`/`flush_tlb_*` never leave stale `memory 1` mappings.
   - Exposes `/proc/kwfault` per-CPU counters for deterministic measurement.

2. **`arch/wasm: enable SMP multi-queue device IRQ routing across vCPUs`**
   - Publishes `struct kw_smp_irq_table` via `KWACCEL_OP_SMP_IRQ_TABLE` at boot and snapshot restore when `KWACCEL_CAP_SMP_IRQ_ROUTING` is set.
   - Adds `wasm_handle_multiqueue_irq()` in `arch/wasm/kernel/irq.c` so concurrent delivery of `WASM_IRQ_{NET,BLOCK,VSOCK,IO_RING}` on multiple vCPUs never drops an in-progress IRQ, plus `.irq_set_affinity` and affinity-aware `wasm_irq_retrigger()`.
   - Makes `kwblk` (`kwblk_ring.lock`, multi-vCPU `io_ring` submit/reap, `nr_hw_queues = num_possible_cpus()`), `kwnet` (per-CPU `napi_struct` + locked ring/TX direct send on any vCPU), and `kwvsock` (unbound workers + any-CPU inline RX/TX) scale across all online vCPUs when `KWACCEL_CAP_SMP_IRQ_ROUTING` is advertised, keeping 100% CPU-0 legacy behavior otherwise.

3. **`arch/wasm: lift ARCH_TASKS_STAY_ON_CPU pinning when host advertises KWACCEL_CAP_SMP_MIGRATE`**
   - Probed from `KWACCEL_OP_QUERY` bit 20 (overridable via `kw.smp_migrate=auto|0|1`).
   - When active: skips `migrate_disable()` in `__ret_from_fork()`, resumes migrated fibers directly (`is_new = 0`, no `wasm_stack_drop`) in `__switch_to()`, refreshes Wasm global `kw_irq_word` immediately after `wasm_arch_switch()` returns, reloads `cpu = wasm_kw_cpu` every iteration of `user_mode_loop()`, guards `kw_host_call()` CPU-0 fast path with `migrate_disable()`/`migrate_enable()`, and reconciles `migration_disabled` across snapshot restore in `kw_park_resume()`.
   - When absent (Node/browser JSPI): 100% strict CPU pinning unchanged.

4. **`arch/wasm: coalesce RELRO mprotect TLB updates and wire MMU_OP_SWITCH_ASID`**
   - Selects `MMU_GATHER_MERGE_VMAS` and `MMU_GATHER_NO_FLUSH_CACHE` in `arch/wasm/Kconfig` so multi-VMA `mprotect`/`munmap` flushes coalesce into a single range flush while preserving `kw_elf_notify_unmap()` on `VM_EXEC` VMAs.
   - Adds `kw_hw_mmu_protect_range()` using strict inward-aligned full host granules (`[ALIGN(start, gran), ALIGN_DOWN(end, gran))`) to issue 1 single contiguous `MMU_OP_PROTECT` / `MMU_OP_UNMAP` for dynamic-linker `.so` RELRO ranges while preserving exact 4 KiB sub-page protection on partial head/tail granules.
   - Wires `MMU_OP_SWITCH_ASID = 6` in `switch_mm()` and `kw_mm_release()` (with `KW_ASID_SWITCH_F_EVICT_OLD`) when `KWACCEL_CAP_ASID_MMU` is advertised.
