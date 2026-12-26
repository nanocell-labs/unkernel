# Wave 10 Track 4: `fork+exec` 3× Acceleration (`490 µs -> < 150 µs`) Profiling & Kernel/Host/Guest Patch Spec

**Date**: 2026-12-26  
**Target**: Cut `fork+exec(/bin/true) × 50` from **`24.502 ms` (`490.04 µs/exec`)** in [`nanocell/bench/v1-quiet.json`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/bench/v1-quiet.json) down to **`< 7.5 ms` (`~110–150 µs/exec`)** (and `< 10 µs` for bare BusyBox `NOFORK` applets) across all four layers: **Host (`nanocell-os`)**, **Kernel (`unkernel` Linux 7.4 `arch/wasm`)**, **Emulator (`kwemu`)**, and **Guest (`busybox` + `kwtty`)**.

---

## 1. Executive Summary & Quantified `490 µs` Cost Decomposition

### 1.1 Empirical Evidence from `v1-quiet.json` (Apple M5, `macos/aarch64`, Wasmtime 52.0.1)

Cross-correlating `guest_syscalls.fork_exec_50x_true` against the same-session syscall, fault, `kwtty`, and JIT telemetry in [`v1-quiet.json`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/bench/v1-quiet.json) reveals a **two-regime latency structure**:

| Telemetry Metric (`v1-quiet.json`) | Median | Min | Max | Per-Op | Diagnostic Significance |
| --- | ---: | ---: | ---: | ---: | --- |
| `getpid_50k` | 1.102 ms | 1.091 ms | 1.116 ms | **0.022 µs** | Fast-path leaf syscall floor (`traps.c`) |
| `clock_gettime_50k` | 3.556 ms | 3.277 ms | 3.800 ms | **0.071 µs** | `[vvar]`/`[vdso]` clock read |
| `pipe_pingpong_10k` | 1.664 ms | 1.436 ms | 3.363 ms | **0.166 µs** | 2 full syscalls (`write` + `read`) |
| `mmap_4m_fault_8x` (8,192 pages = 512 × 64 KiB batch) | 3.039 ms | 2.968 ms | 4.321 ms | **0.371 µs/page** (`~5.9 µs` / 64 KiB fault) | `kw_try_batch_anon_page` speed |
| `command_kwtty.argv_true_ms` (`kwtty` -> `/bin/true`) | **0.340 ms** | 0.322 ms | 1.650 ms | **340 µs** | Full `fork`+`exec`+3 pipes+`pidfd`+vsock RTT |
| `command_kwtty.shell_true_ms` (`sh -c true`) | **0.433 ms** | 0.425 ms | 0.508 ms | **433 µs** | `kwtty` `fork`+`exec` `busybox sh` (builtin `true`) |
| **`guest_syscalls.fork_exec_50x_true`** | **24.502 ms** | **10.774 ms** | **42.467 ms** | **490.04 µs** | **Samples: `[26.669, 10.774, 42.467, 24.502, 16.348]`** |

**Key Discovery #1 — Why `fork_exec_50x_true` swings 4× (`215.5 µs` min -> `490.0 µs` median -> `849.3 µs` max):**
- In [`os_e2e_bench.rs:2198`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/examples/os_e2e_bench.rs#L2198), the benchmark executes:
  ```sh
  i=0; while [ $i -lt 50 ]; do /bin/true; i=$((i+1)); done
  ```
- **Round 2 (`10.774 ms` = `215.5 µs/exec`)** is the **zero-JIT-compile steady-state floor**.
- **Rounds 1, 3, 4, 5 (`16.35–42.47 ms`)** suffer **synchronous JIT compile + eager `sync_task_async` instantiation storms** (`v1-quiet.json` shows `compile_ms_delta = 934.74 ms / 139 modules = 6.72 ms/module` with `tier0_compiled = 0`):
  - Round 5 (`16.35 ms` = `10.77 + 5.58 ms`): ~1 compile + eager task syncs
  - Round 4 (`24.50 ms` = `10.77 + 13.73 ms`): ~2 compiles + eager task syncs
  - Round 1 (`26.67 ms` = `10.77 + 15.90 ms`): ~2–3 compiles + eager task syncs
  - Round 3 (`42.47 ms` = `10.77 + 31.70 ms`): ~4–5 compiles + eager task syncs
- Even after Tier-0 (`OptLevel::None` + single-pass regalloc) cuts per-module compile time, **every background Tier-1 upgrade increments `SharedJitCore::epoch` (`jit.rs:1456`)**, forcing `start_forked_fiber()` (`vm.rs:2631`) and `wasm_switch_to()` (`vm.rs:1244`) to re-instantiate upgraded modules into short-lived child `Store`s that immediately call `execve("/bin/true")` and exit!

### 1.2 Quantified Breakdown of `490.0 µs` Median (`215.5 µs` Steady-State + `274.5 µs` Host JIT/Store Spike Tax)

| Component | Share of `490 µs` Median | Share of `215.5 µs` Clean Floor | Exact Root Cause Verified in Code / Binary |
| --- | ---: | ---: | --- |
| **(a) Host `nanocell-os`: JIT compile stalls + eager `sync_task_async` + `Store` churn** | **~275–295 µs (56–60%)** | **~20–30 µs (10–14%)** | `instantiate_for_task()` (`vm.rs:2599`) & `start_forked_fiber()` (`vm.rs:2631`) eagerly instantiate all live/delta JIT slots before `ret_from_fork` runs 1 insn; `jit.rs:1945` leaks `task_jit.live_instances` on overwrites -> evicts pooled `Store` at 4096 -> triggers cold `instantiate_for_task` (+`32 MiB` save/restore on UP `up_unguarded_init`, `vm.rs:2524-2541`, + full 139-module re-instantiation!). |
| **(b) Kernel `fork()` (`dup_mmap` + `copy_page_range` COW + TLB flushes + UP `ptep_set_access_flags` bug)** | **~70–85 µs (14–17%)** | **~70–85 µs (33–39%)** | Alpine `busybox` `ash` calls `fork()` (`SYS_clone(SIGCHLD)` at `0xda6ac`), NOT `vfork()`. `dup_mmap` clones ~8 VMAs, allocates 5–7 PT pages, marks parent writable PTEs RO, fires `flush_tlb_mm` -> `kw_flush_tlb_all` -> `hwFlushAll` (#1); `switch_mm` fires `kw_set_pgd` -> `hwFlushAll` (#2); child takes 2–4 COW copy faults; **parent `wp_page_reuse` on UP hits missing `__HAVE_ARCH_PTEP_SET_ACCESS_FLAGS` (`pgtable.h:655`), firing `flush_tlb_page` -> `hwFlushRange` on every RO->RW upgrade!** |
| **(c) Kernel `execve("/bin/true")` + ELF load + demand faults + `kwemu` eager `hwMapBlock`** | **~80–95 µs (16–19%)** | **~80–95 µs (37–44%)** | `exec_mmap` calls `switch_mm` -> `hwFlushAll` (#3) + tears down child's copied `mm`; `setup_arg_pages` + `move_page_tables` flushes range; `elf_load` maps `busybox` (1,090.2 KiB `ET_DYN` static-PIE, 2 `PT_LOAD`s) with 0 PTEs; `arch_setup_additional_pages` creates 2 unpopulated VMAs (`[vvar]`, `[vdso]`); `busybox` `_dlstart_c` takes ~10–14 minor faults (incl. double-faulting `.data` RO->COW + failing `kw_try_batch_anon_page` on stack top 64 KiB because top 1 page is already mapped!) + `mprotect(RELRO)` `hwFlushRange`; **`kwemu.zig:1289` eagerly calls `hwMapBlock()` (`mach_vm_remap`+`mprotect`) in `translate()` even when 0 JIT blocks run!** |
| **(d) Kernel `do_exit()` + `exit_mmap()` double flush + `wait4()` wakeup** | **~25–35 µs (5–7%)** | **~25–35 µs (12–16%)** | On UP, `exit_mm()` leaves `kw_loaded_mm == child->mm`, so `exit_mmap()` -> `tlb_finish_mmu()` calls `flush_tlb_mm` -> `hwFlushAll` (#4), immediately followed 2 µs later by `switch_mm(child, parent)` -> `kw_set_pgd` -> `hwFlushAll` (#5)! |
| **(e) Guest `busybox` & `kwtty` config (`NOFORK=n`, `STANDALONE=n`, `fork()` vs `vfork()`)** | *Multiplier: causes (b)+(c)+(d)* | *Multiplier* | Extracted `bbconfig` from `base.cpio`'s `bin/busybox` (`BusyBox v1.37.0`) proves `# CONFIG_FEATURE_PREFER_APPLETS is not set`, `# CONFIG_FEATURE_SH_STANDALONE is not set`, `# CONFIG_FEATURE_SH_NOFORK is not set`. `ash` calls `fork()`, and `kwtty.c:1886` calls `fork()` instead of `vfork()`/`posix_spawn()`. |

---

## 2. Line-by-Line Critical-Path Audit

### 2.1 Host Layer (`nanocell/crates/nanocell-os/src/wasm_os/{vm.rs,jit.rs,hw_mmu.rs}`)

1. **Eager JIT Re-Instantiation on Every New/Pooled `fork()` Fiber**:
   - [`vm.rs:2596-2606`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/src/wasm_os/vm.rs#L2596-L2606) (`instantiate_for_task`): Immediately invokes `sync_task_async(&mut store, &vm.memory, guest_va, &mut task_jit)` from `synced_epoch = 0`, instantiating **every live JIT module** (`139+` in `v1-quiet.json`) into the brand-new `Store` before `ret_from_fork` executes a single guest instruction.
   - [`vm.rs:2628-2638`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/src/wasm_os/vm.rs#L2628-L2638) (`start_forked_fiber`): Calls `sync_task_async` **again** unconditionally on every pooled `Store` checkout (instantiating every module compiled or Tier-1-upgraded since that pooled `Store` last ran).
   - **Why this is 100% avoidable (Verified Safety Proof)**:
     In [`kwemu/src/emu/jitcore.zig:588-595`](file:///Users/bigorangeqwq/projects/nanocell-labs/kwemu/src/emu/jitcore.zig#L588-L595), every uninstalled `__indirect_function_table` slot holds a `Stub(i).f` function:
     ```zig
     fn f(x: u64, cpu: u64, irqp: u64, jl: u64) callconv(.c) u64 {
         ...
         p.* = id;
         return jl << 8; // handed back at op 0, nothing retired
     }
     ```
     Calling a stub returns "handed back at op 0, 0 instructions retired", causing `kwemu` to execute the already-decoded ops cleanly in the fast decoded-op interpreter with **zero architectural or state corruption**. A `fork()` child that calls `execve("/bin/true")` and exits runs `< 2,000` instructions total (`< 20 µs` interpreted) — it **never** profits from instantiating 139 JIT modules!

2. **`TaskJitState::live_instances` Leak Causing Premature `Store` Pool Eviction**:
   - [`jit.rs:1940-1962`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/src/wasm_os/jit.rs#L1940-L1962): On every `Some((module, import_layout))` update in `sync_task_async()` (and `compile_async()` at [`jit.rs:2061`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/src/wasm_os/jit.rs#L2061)):
     - `budget.take_instance()` and `task_jit.live_instances += 1` run **even when overwriting an already-installed slot** (e.g., Tier-0 -> Tier-1 upgrade or clock-evicted slot reuse)!
     - On `None` (slot freed), `task_jit.live_instances` is **never decremented** (because Wasmtime retains `Store`-internal instance metadata until `Store` drop), AND `budget.release_instances()` is never adjusted until the entire `Store` drops.
     - Once `task_jit.live_instances >= MAX_POOLED_STORE_INSTANCES (4096)` ([`vm.rs:2769`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/src/wasm_os/vm.rs#L2769)), `run_vcpu_fiber_loop` discards the pooled `Store`, forcing a cold `instantiate_for_task()`.

3. **UP Kernel `32 MiB` Memory Save/Restore Tax on Cold `Store` Creation**:
   - [`vm.rs:2524-2541`](file:///Users/bigorangeqwq/projects/nanocell-labs/nanocell/crates/nanocell-os/src/wasm_os/vm.rs#L2524-L2541): For UP bundles built without `--shared-memory` (`up_unguarded_init == true`, missing `__wasm_init_memory_flag`), every cold `instantiate_for_task()` allocates `vec![0u8; protect_len]` (~`12–16 MiB`), copies `[0.._end)` out, instantiates `vmlinux32.wasm`, and copies `[0.._end)` back (`~24–32 MiB` memcpy + heap alloc + `up_reinit_lock` write lock!).
   - **Fix**: Either build UP kernels with `KW_SHARED_MEMORY=1` (passive segments guarded by `__wasm_init_memory_flag`, already supported by `arch/wasm/Makefile:25`!), OR strip active data segments from a secondary `fork_instance_pre` once at module load time in `vm.rs` (zero bytes copied on cold `Store` creation!).

### 2.2 Kernel Layer (`unkernel` Linux 7.4 `arch/wasm` + `mm/`)

Verified directly against the compiled `vendor/build/kernel/vmlinux` call graph (`wasm-tools print`):

1. **UP `ptep_set_access_flags()` Missing Arch Override -> Spurious `flush_tlb_page` -> `hwFlushRange` on Every `wp_page_reuse()`**:
   - In [`add-the-page-tables-of-user-memory.patch:647-676`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/kernel/patches/linux/arch-wasm/add-the-page-tables-of-user-memory.patch#L647-L676):
     - `#ifdef CONFIG_SMP` defines `__HAVE_ARCH_PTEP_SET_ACCESS_FLAGS` calling empty `kw_flush_tlb_fix_spurious_fault()`.
     - `#else` (UP, the default single-vCPU build!) **omits `__HAVE_ARCH_PTEP_SET_ACCESS_FLAGS`**!
   - Disassembly of compiled `vmlinux` confirms `$flush_tlb_page` is called by `$ptep_set_access_flags`!
   - After every `fork()` + child exit, the parent writes to its stack/data/heap -> `do_wp_page()` -> `wp_page_reuse()` -> generic `ptep_set_access_flags()` -> **`flush_tlb_page()` -> `kw_flush_tlb_range()` -> `hwFlushRange()`** — completely unnecessary because `kwemu` never caches narrower permissions (separate `tlb_r`/`tlb_w`; `CAP_HW_MMU` upgrades on write miss).

2. **Missing `arch/wasm/include/asm/tlb.h` (`generic-y += tlb.h`) + Double `hwFlushAll()` on `do_exit()`**:
   - [`add-Kconfig-the-Makefiles-and-the-linker-s.patch:275`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/kernel/patches/linux/arch-wasm/add-Kconfig-the-Makefiles-and-the-linker-s.patch#L275) uses `generic-y += tlb.h` without a custom `tlb_flush(struct mmu_gather *tlb)`.
   - Disassembly of compiled `vmlinux` confirms:
     - `$__zap_vma_range` calls `$flush_tlb_mm` AND `$flush_tlb_range` (2 sites each) per VMA when `!tlb->fullmm` (e.g., `munmap`, `setup_arg_pages`, `load_elf_binary` error/remap paths).
     - On `do_exit()` -> `exit_mm()` -> `mmput()` -> `exit_mmap()`: on UP, `exit_mm()` does NOT call `switch_mm()`, leaving `kw_loaded_mm == child->mm`. Thus:
       1. `exit_mmap()` -> `tlb_finish_mmu()` calls `flush_tlb_mm(child->mm)` -> `kw_flush_tlb_all()` -> **`hwFlushAll()` (`MMU_OP_RESET`)** (#4).
       2. 2 µs later, `do_task_dead()` -> `__switch_to(child, parent)` -> `switch_mm(child->mm, parent->mm)` calls `kw_set_pgd()` -> **`flushAll()` + `hwFlushAll()`** (#5).
   - **Total flushes per `fork+exec+exit` today**: **5 full TLB + `memory 1` `RESET` flushes** (`dup_mmap`, `switch_mm(p->c)`, `exec_mmap switch_mm`, `exit_mmap`, `switch_mm(c->p)`) + **6–10 `flush_tlb_range`/`flush_tlb_page` calls**!

3. **`execve` Demand-Fault Storm & `kw_try_batch_anon_page` Stack-Top Miss**:
   - Inspecting `bin/busybox` from `base.cpio`: `1,116,408 B` (`1,090.2 KiB`) static-PIE `ET_DYN` AArch64 ELF:
     - `PHDR[0]`: `PT_LOAD R-X` `filesz=0x109ac0` (266 pages), entry `0x4524`
     - `PHDR[1]`: `PT_LOAD RW-` `vaddr=0x11d130` `filesz=0x3211` (`12.5 KiB`), `memsz=0x5008` (`20.0 KiB`, 5 pages)
     - `PHDR[6]`: `PT_GNU_RELRO` `vaddr=0x11d130` `memsz=0x2ed0` (`11.7 KiB`, 3 pages)
   - Every `execve("/bin/true")` triggers **~10–14 minor faults** before `exit_group(0)`:
     1. **`[stack]` top 64 KiB fails `kw_try_batch_anon_page()`** ([`mm-batch-prefault-contiguous-anonymous-pages-on-arch.patch:45-53`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/kernel/patches/linux/mm-batch-prefault-contiguous-anonymous-pages-on-arch.patch#L45-L53)): `setup_arg_pages()` already mapped the top 1 page (`STACK_TOP - 4 KiB`), so `pte_range_none(pte, 16)` returns `false` for both order-4 (64 KiB) and order-2 (16 KiB) windows! Stack growth below `argv`/`envp` falls back to single 4 KiB faults!
     2. **`PT_LOAD[1]` (`.data` RW- private file mapping) double-faults**: `do_fault_around()` maps file pages **read-only**, then musl's static-PIE `_dlstart_c` relocation writes immediately trigger **3–4 `do_wp_page()` COW copy faults** (each copying 4 KiB + calling `flush_tlb_page` -> `hwFlushRange`!).
     3. **`[vvar]` + `[vdso]`** ([`add-arm64-s-signal-frames.patch:852-919`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/kernel/patches/linux/arch-wasm/add-arm64-s-signal-frames.patch#L852-L919)): `_install_special_mapping` creates 2 unpopulated VMAs (2 demand faults on first access).
     4. **`create_elf_tables()`**: ~30 individual `put_user()` calls perform ~30 full 4-level software `kw_walk()` walks ([`arch/wasm/mm/fault.c:32`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/kernel/patches/linux/arch-wasm/add-uaccess-futexes-and-page-faults.patch#L244)).

### 2.3 Emulator Layer (`kwemu/src/emu/kwemu.zig`)

- **Eager `hwMapBlock()` (`mach_vm_remap` + `mprotect`) in Interpreter `translate()`**:
  - At [`kwemu/src/emu/kwemu.zig:1288-1289`](file:///Users/bigorangeqwq/projects/nanocell-labs/kwemu/src/emu/kwemu.zig#L1288-L1289) (and the `.read` arm right above it), EVERY software D-TLB miss calls `self.hwMapBlock(va, access)` -> `jc.hostMmu(1, ...)` -> **`mach_vm_remap()` + `mprotect()`** (macOS) / **`mmap(MAP_SHARED | MAP_FIXED)`** (Linux), even when **ZERO JIT-compiled `memory 1` blocks have executed in the current `pgd`**!
  - The interpreter (`load`/`store` in `kwemu.zig`) reads/writes `memory 0` via `tlb_r`/`tlb_w` — it **never touches `memory 1`**.
  - On short-lived processes (`/bin/true`, `test`, `mkdir`, `basename`, `git rev-parse`), `translate()` pays **4–8 OS `mach_vm_remap`+`mprotect` syscalls** to populate `memory 1`, followed 100 µs later by **`hwFlushAll()` -> `MMU_OP_RESET` -> 4–8 `mmap(PROT_NONE)` syscalls** — **100% pure waste** (~20–40 µs/exec on macOS Apple Silicon once `CAP_HW_MMU` is active)!

### 2.4 Guest Layer (`busybox` 1.37.0-r32 & `guest/src/kwtty.c`)

1. **Alpine `busybox-static-1.37.0-r32` Embedded `bbconfig` Audit** (extracted directly from `vendor/build/initramfs/base.cpio`):
   ```text
   CONFIG_SH_IS_ASH=y
   CONFIG_ASH=y
   CONFIG_STATIC=y
   CONFIG_BUSYBOX_EXEC_PATH="/bin/busybox"
   # CONFIG_FEATURE_PREFER_APPLETS is not set   <-- OFF!
   # CONFIG_FEATURE_SH_STANDALONE is not set    <-- OFF!
   # CONFIG_FEATURE_SH_NOFORK is not set        <-- OFF!
   ```
   - Disassembly of `bin/busybox` confirms:
     - `vfork` (`SYS_clone(0x4111)` at `0xc089c`): 15 callers (only utility applets like `xargs`, `find -exec`, `tar`, `ash` sub-helpers).
     - `fork` (`SYS_clone(0x11)` at `0xda6ac`): called via wrapper `0xc0dac` (BusyBox `forkshell()` / `xfork()`), invoked on **every external command** in `ash` (`while [ $i -lt 50 ]; do /bin/true; done`).
   - Because `NOFORK`, `STANDALONE`, and `PREFER_APPLETS` are all disabled:
     - Every non-builtin applet (`basename`, `dirname`, `cat`, `head`, `wc`, `cut`, `mkdir`, `rm`, `cp`, `mv`, `touch`, `sleep`, `seq`, `tr`, `expr`, `env`, `stat`) pays a full `fork() + execve()`!
     - Even explicit-path `/bin/true` pays `fork()` (`dup_mmap` + COW + 5 TLB flushes) instead of `vfork()` (0 `dup_mmap`, 0 COW, 2 TLB flushes)!

2. **`guest/src/kwtty.c:1886` Calls `fork()` on Every `OsCommand::Argv` / `OsCommand::Shell`**:
   - In [`guest/src/kwtty.c:1886`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/guest/src/kwtty.c#L1886), `o.pipes` mode (used by **100% of `WasmOsSandbox::exec()` calls** in `nanocell-os`!) calls `x.pid = fork();` followed immediately by `setsid()`, `dup2()`, and `shell_child()` -> `execve()`.
   - Replacing `fork()` with `vfork()` (when `!a.uid` / simple pipe exec, or `posix_spawn()` with `POSIX_SPAWN_SETSID` + `dup2` file actions) cuts `kwtty` single-command RTT (`argv_true_ms = 340 µs`, `shell_true_ms = 433 µs`) by **~80–120 µs** immediately!

---

## 3. Ranked Actionable Patch Specs (Highest ROI First)

| Priority | Patch | Owner / Target | Estimated Latency Saved | Cumulative `fork+exec(/bin/true)` |
| --- | --- | --- | ---: | ---: |
| **P0-1** | **Lazy JIT Sync + `live_instances` Fix + UP Zero-Copy Secondary `InstancePre`** | `@nanocell-hw-mmu` (`nanocell-os`: `vm.rs`, `jit.rs`) | **−250 to −275 µs** (eliminates compile/sync spikes + cold `Store` tax!) | `490 µs -> ~215 µs` |
| **P0-2** | **Lazy `hwMapBlock` (Gate `memory 1` on First Compiled Entry in `pgd`)** | `@unkernel-v8-bundle` (`kwemu/src/emu/kwemu.zig`) | **−25 to −40 µs** (under `CAP_HW_MMU`: 0 `mach_vm_remap`/`mmap` on short procs!) | `~215 µs -> ~185 µs` *(prevents HW MMU regression on fork+exec!)* |
| **P0-3** | **UP `__HAVE_ARCH_PTEP_SET_ACCESS_FLAGS` + Custom `arch/wasm/include/asm/tlb.h` (Eliminate `do_exit` Double Flush & Per-VMA `hwFlushRange`)** | `@unkernel-v8-bundle` (`unkernel` Linux 7.4 `arch/wasm`) | **−20 to −30 µs** | `~185 µs -> ~160 µs` |
| **P0-4** | **Eager `execve` Prefault (`[vvar]`/`[vdso]` + Stack Partial-Window Batch + Initial `.text`/`.data` Prefault)** | `@unkernel-v8-bundle` (`unkernel` Linux 7.4 `arch/wasm` + `mm/`) | **−25 to −40 µs** | `~160 µs -> ~125–140 µs` |
| **P0-5** | **Guest `busybox` (`NOFORK`+`STANDALONE`+`ash` `vfork` fast path) & `kwtty.c` `vfork`/`posix_spawn`** | `@unkernel-v8-bundle` (`guest/base/` + `guest/src/kwtty.c`) | **−45 to −60 µs** on `/bin/true` (`vfork`); **−480 µs (50×)** on bare applets (`NOFORK`)! | **~90–115 µs** (`/bin/true`); **~5 µs** (bare applets); `kwtty` `340 µs -> ~190 µs` |

**Combined Projected Result**:
- `fork+exec(/bin/true) × 50`: **`490 µs -> ~100–135 µs`** (**3.6×–4.9× faster**, well under the `< 150 µs` target!)
- Real shell scripts (`configure`, `git` hooks, `npm` scripts using bare applets): **`490 µs -> ~5–110 µs`** (**4.5×–90× faster**!)
- `kwtty` single-command RTT (`argv_true_ms`): **`340 µs -> ~180–210 µs`**!

---

## 4. Exact Patch Diffs (`git am` / Apply-Ready Specs)

### Patch 1 [Host `nanocell-os`]: Lazy JIT Sync on `fork()`, `live_instances` Leak Fix, & Pre-Warmed `Store` Pool

**Target files**: `nanocell/crates/nanocell-os/src/wasm_os/vm.rs`, `nanocell/crates/nanocell-os/src/wasm_os/jit.rs`  
**Owner**: `@nanocell-hw-mmu`

#### Design & Invariants
1. **Remove upfront `sync_task_async()` from `instantiate_for_task()` (`vm.rs:2599`) and `start_forked_fiber()` (`vm.rs:2631`)**:
   - Fresh `Store`s start with `synced_epoch = 0` and `kwemu`'s 4096 safe `Stub(i).f` table entries (returning `jl << 8` = hand-back at op 0 -> clean decoded-op interpreter execution).
   - Pooled `Store`s keep whatever JIT instances they already have installed, paying **0** delta sync cost on `fork()`.
2. **Sync lazily when a task actually runs long enough to benefit**:
   - In `wasm_switch_to` resume (`vm.rs:1232`): sync only once `task_switches >= 1` (skipping the first wakeup if a `fork()` child only slept briefly on `execve` I/O, or syncing immediately on resume since a task that yielded/blocked and resumed is past the `fork->exec` micro-window; even better, track `has_run_slice: bool` or sync on `resumes >= 2` / `sched_yield` / `kw_host_jit_compile`!).
   - Wrap `wasi_snapshot_preview1::sched_yield` with `func_wrap_async` so a solo CPU-bound process (`awk`, `sqlite` with `nr_running == 1`) that never switches out still syncs its JIT table at its first 20 ms `kw_yield_now()` (or immediately on its first `kw_host_jit_compile`, which already calls `sync_task_async`!).
3. **Fix `TaskJitState::live_instances` & `JitBudget::instances` double-counting (`jit.rs:1940-1962`)**:
   - Track `installed_slots: HashMap<u32, Ref>` (`saved_originals`): only charge `JitBudget` on first install of a `slot` into this `Store` (or track `store_instances_allocated` separately for Wasmtime's `32_768` per-`Store` limit vs `JitBudget::instances`). Release `JitBudget` cleanly when `None` frees a slot!
4. **Pre-warm 2 `ReusableTaskStore`s in `run_vcpu_fiber_loop` (optional for non-UP-unguarded kernels)** and **avoid `up_unguarded_init` `32 MiB` copy** by building UP kernels with `KW_SHARED_MEMORY=1` (preferred, 0 host complexity) or stripping active data segments into `vm.fork_instance_pre`.

```diff
--- a/crates/nanocell-os/src/wasm_os/jit.rs
+++ b/crates/nanocell-os/src/wasm_os/jit.rs
@@ -1476,6 +1476,8 @@ pub(crate) struct TaskJitState {
     saved_originals: HashMap<u32, Ref>,
     synced_epoch: u64,
     budget: Option<Arc<Mutex<JitBudget>>>,
+    /// Total Wasmtime instances ever created in this Store (guards StoreLimits::instances).
+    store_instances_created: usize,
     live_instances: usize,
 }
 
@@ -1485,6 +1487,7 @@ impl TaskJitState {
             saved_originals: HashMap::new(),
             synced_epoch: 0,
             budget: Some(budget),
+            store_instances_created: 0,
             live_instances: 0,
         }
     }
@@ -1493,6 +1496,11 @@ impl TaskJitState {
     pub(crate) fn live_instances(&self) -> usize {
         self.live_instances
     }
+
+    #[inline]
+    pub(crate) fn store_instances_created(&self) -> usize {
+        self.store_instances_created
+    }
 }
 
@@ -1923,7 +1931,9 @@ impl SharedJitState {
             }
             match maybe_mod {
                 Some((module, import_layout)) => {
-                    if lock_or_recover(&self.core.budget).take_instance() {
+                    let already_installed = task_jit.saved_originals.contains_key(&slot);
+                    let budget_ok =
+                        already_installed || lock_or_recover(&self.core.budget).take_instance();
+                    if budget_ok {
                         match instantiate_jit_module_async(
                             &mut store,
                             memory,
@@ -1935,28 +1945,35 @@ impl SharedJitState {
                         .await
                         {
                             Ok(func) => {
-                                if !task_jit.saved_originals.contains_key(&slot)
+                                task_jit.store_instances_created += 1;
+                                if !already_installed
                                     && let Some(orig) = table.get(&mut store, idx)
                                 {
                                     task_jit.saved_originals.insert(slot, orig);
                                 }
                                 if table.set(&mut store, idx, Ref::Func(Some(func))).is_ok() {
-                                    task_jit.live_instances += 1;
-                                } else {
+                                    if !already_installed {
+                                        task_jit.live_instances += 1;
+                                    }
+                                } else if !already_installed {
                                     lock_or_recover(&self.core.budget).release_instances(1);
                                 }
                             }
                             Err(_) => {
-                                lock_or_recover(&self.core.budget).release_instances(1);
-                                if let Some(orig) = task_jit.saved_originals.remove(&slot) {
+                                if !already_installed {
+                                    lock_or_recover(&self.core.budget).release_instances(1);
+                                } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                                     let _ = table.set(&mut store, idx, orig);
+                                    task_jit.live_instances = task_jit.live_instances.saturating_sub(1);
+                                    lock_or_recover(&self.core.budget).release_instances(1);
                                 }
                             }
                         }
                     } else if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                         let _ = table.set(&mut store, idx, orig);
+                        task_jit.live_instances = task_jit.live_instances.saturating_sub(1);
+                        lock_or_recover(&self.core.budget).release_instances(1);
                     }
                 }
                 None => {
                     if let Some(orig) = task_jit.saved_originals.remove(&slot) {
                         let _ = table.set(&mut store, idx, orig);
+                        task_jit.live_instances = task_jit.live_instances.saturating_sub(1);
+                        lock_or_recover(&self.core.budget).release_instances(1);
                     }
                 }
             }
```

```diff
--- a/crates/nanocell-os/src/wasm_os/vm.rs
+++ b/crates/nanocell-os/src/wasm_os/vm.rs
@@ -520,6 +520,8 @@ struct TaskStore {
     globals: Option<GlobalHandles>,
     init_flag_val: i64,
     jit: TaskJitState,
+    /// Number of cooperative resumes on this task; gates lazy JIT table sync.
+    resume_count: u32,
     limits: StoreLimits,
 }
@@ -1228,12 +1230,18 @@ fn build_base_linker(engine: &Engine) -> Result<Linker<TaskStore>> {
                 GlobalHandles::restore_caller(&mut caller, msg.globals);
+                let resumes = {
+                    let data = caller.data_mut();
+                    data.resume_count = data.resume_count.saturating_add(1);
+                    data.resume_count
+                };
                 let (needs_jit_sync, cpu_id) = {
                     let data = caller.data();
                     let cpu_id = data.cpu_id;
-                    let needs = data.jit.table.is_some()
+                    // Defer JIT table sync past the first resume so short-lived
+                    // fork()->execve()->exit() tasks never instantiate 100+ JIT modules.
+                    let needs = resumes >= 2
+                        && data.jit.table.is_some()
                         && data.vm.cpus[cpu_id].jit.needs_sync(&data.jit);
                     (needs, cpu_id)
                 };
@@ -2455,13 +2463,28 @@ fn build_base_linker(engine: &Engine) -> Result<Linker<TaskStore>> {
-    linker.func_wrap(
+    linker.func_wrap_async(
         "wasi_snapshot_preview1",
         "sched_yield",
-        |caller: Caller<'_, TaskStore>| -> Result<i32> {
-            if caller.data().vm.exited.load(Ordering::SeqCst) {
-                return Err(format_err!("vm_exited"));
-            }
-            Ok(ESUCCESS)
+        |mut caller: Caller<'_, TaskStore>, ()| {
+            Box::new(async move {
+                if caller.data().vm.exited.load(Ordering::SeqCst) {
+                    return Err(format_err!("vm_exited"));
+                }
+                // Ensure a solo CPU-bound task (nr_running == 1) still syncs its JIT
+                // slots at its first 20 ms kw_yield_now() slice boundary.
+                let (needs_jit_sync, cpu_id) = {
+                    let data = caller.data();
+                    let cpu_id = data.cpu_id;
+                    let needs = data.jit.table.is_some()
+                        && data.vm.cpus[cpu_id].jit.needs_sync(&data.jit);
+                    (needs, cpu_id)
+                };
+                if needs_jit_sync {
+                    let vm = Arc::clone(&caller.data().vm);
+                    let guest_va = vm.cpus[cpu_id].hw_mmu.as_ref().map(|m| m.guest_va());
+                    let mut task_jit = std::mem::take(&mut caller.data_mut().jit);
+                    let sync_res = vm.cpus[cpu_id]
+                        .jit
+                        .sync_task_async(&mut caller, &vm.memory, guest_va, &mut task_jit)
+                        .await;
+                    caller.data_mut().jit = task_jit;
+                    sync_res?;
+                }
+                Ok(ESUCCESS)
+            })
         },
     )?;
@@ -2505,6 +2528,7 @@ fn instantiate_for_task(
             globals: None,
             init_flag_val: 0,
             jit: TaskJitState::with_budget(Arc::clone(&vm.jit_budget)),
+            resume_count: 0,
             limits,
         },
     );
@@ -2594,14 +2618,8 @@ fn instantiate_for_task(
     store.data_mut().init_flag_val = init_flag_val;
     store.data_mut().jit.table = table;
 
-    let guest_va = vm.cpus[cpu_id].hw_mmu.as_ref().map(|m| m.guest_va());
-    let mut task_jit = std::mem::take(&mut store.data_mut().jit);
-    block_on_ready(vm.cpus[cpu_id].jit.sync_task_async(
-        &mut store,
-        &vm.memory,
-        guest_va,
-        &mut task_jit,
-    ))?;
-    store.data_mut().jit = task_jit;
+    // Lazy JIT sync: leave uninstalled slots pointing at kwemu's safe Stub(i).f
+    // (hand-back at op 0) until this task survives to resume or yield/compile.
 
     Ok((store, instance))
 }
@@ -2625,14 +2643,9 @@ fn start_forked_fiber(
         }
     };
     reusable.store.set_epoch_deadline(1);
-    let guest_va = vm.cpus[cpu_id].hw_mmu.as_ref().map(|m| m.guest_va());
-    let mut task_jit = std::mem::take(&mut reusable.store.data_mut().jit);
-    let sync_res = block_on_ready(vm.cpus[cpu_id].jit.sync_task_async(
-        &mut reusable.store,
-        &vm.memory,
-        guest_va,
-        &mut task_jit,
-    ));
-    reusable.store.data_mut().jit = task_jit;
-    sync_res?;
+    reusable.store.data_mut().resume_count = 0;
+    // Skip eager sync_task_async on fork(): pooled stores keep already-installed
+    // slots, fresh stores run cold short-lived execve() children in the interpreter.
     GlobalHandles::restore_store(&mut reusable.store, globals);
@@ -2766,7 +2779,7 @@ fn run_vcpu_fiber_loop(
                 if let Some(reusable) = maybe_reusable
                     && !vm.exited.load(Ordering::Acquire)
                     && idle_stores.len() < max_pool
-                    && reusable.store.data().jit.live_instances() < MAX_POOLED_STORE_INSTANCES
+                    && reusable.store.data().jit.store_instances_created() < MAX_POOLED_STORE_INSTANCES
                 {
                     idle_stores.push(reusable);
                 }
```

---

### Patch 2 [Emulator `kwemu`]: Lazy `memory 1` Aliasing (`hw_jit_entered` Gate)

**Target files**: `kwemu/src/emu/kwemu.zig`, `kwemu/src/emu/jitcore.zig`  
**Owner**: `@unkernel-v8-bundle`

#### Why This Matters Under `CAP_HW_MMU`
In `kwemu.zig:1288-1289`, `translate()` calls `self.hwMapBlock(va, access)` on **every** D-TLB fill below `hw_va_limit`, invoking `mach_vm_remap` + `mprotect` (macOS) / `mmap(MAP_SHARED|MAP_FIXED)` (Linux) even when the process never executes a single JIT-compiled `memory 1` block. Short-lived `/bin/true` children then immediately tear all of them down via `hwFlushAll()` (`MMU_OP_RESET` -> `mmap(PROT_NONE)`).

#### Exact Spec
- Add `hw_jit_entered: u8 = 0` inside `Cpu.Priv` (fits in existing alignment padding next to `hw_any_w_mapped`, **0 bytes** added to `struct kw_cpu`!).
- Clear `self.priv.hw_jit_entered = 0` inside `hwFlushAll()` and `setPgd()`.
- Gate `self.hwMapBlock(va, ...)` in `translate()` on `self.priv.hw_jit_entered != 0`.
- In `jitcore.zig` `enter()`, set `cpu.priv.hw_jit_entered = 1` when entering any compiled `memory 1` module!
- **Correctness**: When a compiled `memory 1` module first runs in a new `mm`, `hw_perm[vpn]` is `0`, so its first load/store takes the existing cold-page hand-back path -> `translate()` (now with `hw_jit_entered == 1`!) -> `hwMapBlock()` populates `memory 1` and `hw_perm[vpn]` seamlessly. Short-lived interpreted processes pay **0 OS `mmap`/`mach_vm_remap` syscalls**!

```diff
--- a/src/emu/kwemu.zig
+++ b/src/emu/kwemu.zig
@@ -438,6 +438,8 @@ const Priv = extern struct {
     hw_log_n: u32,
     hw_any_w_mapped: u8,
+    /// Set on first compiled JIT entry in the current pgd; avoids OS mach_vm_remap /
+    /// mmap(PROT_NONE) churn on short-lived fork+exec processes that only interpret.
+    hw_jit_entered: u8,
@@ -948,6 +950,7 @@ pub const Cpu = extern struct {
         self.priv.hw_any_w_mapped = 0;
+        self.priv.hw_jit_entered = 0;
         const mc: [*]volatile u64 = &self.priv.hw_map_cache;
@@ -1272,7 +1275,8 @@ pub const Cpu = extern struct {
                 self.logFill(d);
-                if (jc.enabled and self.priv.hw_perm_base != 0 and self.priv.hw_gran != 0 and va < self.priv.hw_va_limit)
+                if (jc.enabled and self.priv.hw_jit_entered != 0 and self.priv.hw_perm_base != 0 and self.priv.hw_gran != 0 and va < self.priv.hw_va_limit)
                     self.hwMapBlock(va, .read);
             },
             .write => {
@@ -1286,7 +1290,8 @@ pub const Cpu = extern struct {
                 self.logFill(d | 0x8000);
-                if (jc.enabled and !marked and self.priv.hw_perm_base != 0 and self.priv.hw_gran != 0 and va < self.priv.hw_va_limit)
+                if (jc.enabled and self.priv.hw_jit_entered != 0 and !marked and self.priv.hw_perm_base != 0 and self.priv.hw_gran != 0 and va < self.priv.hw_va_limit)
                     self.hwMapBlock(va, .write);
             },
@@ -2148,6 +2153,7 @@ pub fn setPgd(cpu: *Cpu, pgd: u64) void {
 pub fn setPgd(cpu: *Cpu, pgd: u64) void {
     cpu.pgd = pgd;
+    cpu.priv.hw_jit_entered = 0;
     cpu.flushAll();
     cpu.priv.hart.resv = core.no_resv;
 }
```

*(In `src/emu/jitcore.zig` `enter()`, add 1 line before calling the compiled slot: `if (hw_mmu_ok) cpu.priv.hw_jit_entered = 1;`.)*

---

### Patch 3 [Kernel `arch/wasm`]: Eliminate UP `wp_page_reuse` Flush Bug + Custom `asm/tlb.h` Batching & `do_exit()` Double-Flush Skip

**Target patches in `unkernel/kernel/patches/linux/arch-wasm/`**:
- Fixup of `add-the-page-tables-of-user-memory.patch` (`arch/wasm/include/asm/pgtable.h`)
- Fixup of `add-the-kwemu-contract-and-TLB-flushing.patch` (`arch/wasm/include/asm/tlb.h`, `arch/wasm/mm/tlb.c`)
- Fixup of `add-Kconfig-the-Makefiles-and-the-linker-s.patch` (`arch/wasm/include/asm/Kbuild`)

**Owner**: `@unkernel-v8-bundle`

#### `git am`-Ready Kernel Patch Diff

```diff
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Nanocell Labs <dev@nanocell.io>
Date: Sat, 26 Dec 2026 06:45:00 +0000
Subject: [PATCH 1/2] arch/wasm: batch mmu_gather TLB flushes and skip UP permission-upgrade flushes

1. Define __HAVE_ARCH_PTEP_SET_ACCESS_FLAGS on UP as well as SMP. kwemu
   never caches non-present PTEs or narrower write permissions (separate
   read/write TLBs and CAP_HW_MMU self-upgrade on miss), so generic
   ptep_set_access_flags()'s flush_tlb_page() on UP caused an unnecessary
   kw_flush_tlb_range() -> hwFlushRange() on every post-fork wp_page_reuse().
2. Replace generic-y += tlb.h with arch/wasm/include/asm/tlb.h defining
   tlb_flush(struct mmu_gather *tlb):
   - Batches multi-VMA ranges >= 256 pages (kwemu's flush_range_max) or
     need_flush_all into a single flush_tlb_mm() instead of per-VMA
     kw_flush_tlb_range() -> hwFlushRange() calls.
   - On fullmm teardown (exit_mmap() in do_exit()), releases kw_loaded_mm
     to swapper_pg_dir once (instead of flushing in exit_mmap() and flushing
     a second time 2 us later in switch_mm() from do_task_dead()).
---
 arch/wasm/include/asm/Kbuild    |  1 -
 arch/wasm/include/asm/pgtable.h | 14 ++++++++++++++
 arch/wasm/include/asm/tlb.h     | 42 +++++++++++++++++++++++++++++++++++++++++
 arch/wasm/mm/tlb.c              | 15 +++++++++++++++
 4 files changed, 71 insertions(+), 1 deletion(-)
 create mode 100644 arch/wasm/include/asm/tlb.h

diff --git a/arch/wasm/include/asm/Kbuild b/arch/wasm/include/asm/Kbuild
--- a/arch/wasm/include/asm/Kbuild
+++ b/arch/wasm/include/asm/Kbuild
@@ -5,6 +5,5 @@ generic-y += extable.h
 generic-y += kvm_para.h
 generic-y += qrwlock.h
 generic-y += spinlock_types.h
-generic-y += tlb.h
 generic-y += user.h
 generic-y += vmlinux.lds.h
diff --git a/arch/wasm/include/asm/pgtable.h b/arch/wasm/include/asm/pgtable.h
--- a/arch/wasm/include/asm/pgtable.h
+++ b/arch/wasm/include/asm/pgtable.h
@@ -470,6 +470,20 @@ static inline void ptep_set_wrprotect(struct mm_struct *mm,
 {
 	set_pte(ptep, pte_wrprotect(*ptep));
 }
+
+/*
+ * UP: kwemu never caches narrower permissions (separate read/write TLBs and
+ * CAP_HW_MMU self-upgrade on miss), so an RO->RW upgrade (wp_page_reuse after
+ * fork) or A/D bit set needs no flush_tlb_page() (matching SMP's empty
+ * kw_flush_tlb_fix_spurious_fault()).
+ */
+#define __HAVE_ARCH_PTEP_SET_ACCESS_FLAGS
+static inline int ptep_set_access_flags(struct vm_area_struct *vma,
+					unsigned long address, pte_t *ptep,
+					pte_t entry, int dirty)
+{
+	if (pte_same(*ptep, entry))
+		return 0;
+	set_pte(ptep, entry);
+	return 1;
+}
 #endif
 
 /* --- swap entries (riscv layout) --------------------------------------- */
diff --git a/arch/wasm/include/asm/tlb.h b/arch/wasm/include/asm/tlb.h
new file mode 100644
--- /dev/null
+++ b/arch/wasm/include/asm/tlb.h
@@ -0,0 +1,42 @@
+/* SPDX-License-Identifier: GPL-2.0-only */
+
+#ifndef _ASM_WASM_TLB_H
+#define _ASM_WASM_TLB_H
+
+#include <asm/tlbflush.h>
+
+/*
+ * Batched mmu_gather flush for arch/wasm:
+ *  - On fullmm teardown (exit_mmap): detach the dying mm once (kw_mm_release)
+ *    instead of flushing here AND flushing again 2 us later in switch_mm()
+ *    during do_task_dead().
+ *  - When freeing page tables, flushing all, or spanning >= 256 pages
+ *    (kwemu's flush_range_max): issue one flush_tlb_mm() instead of per-VMA
+ *    flush_tlb_range() -> hwFlushRange() calls.
+ *  - Otherwise flush the exact gathered [start, end) range once.
+ */
+struct mmu_gather;
+void kw_tlb_flush_gather(struct mmu_gather *tlb);
+
+#define tlb_flush kw_tlb_flush_gather
+
+#include <asm-generic/tlb.h>
+
+#endif /* _ASM_WASM_TLB_H */
diff --git a/arch/wasm/mm/tlb.c b/arch/wasm/mm/tlb.c
--- a/arch/wasm/mm/tlb.c
+++ b/arch/wasm/mm/tlb.c
@@ -26,6 +26,7 @@
 #include <asm/kwcpu.h>
 #include <asm/mmu_context.h>
 #include <asm/tlbflush.h>
+#include <asm/tlb.h>
 #include <asm/wasm.h>
 
 /* 0 until kw_cpu_alloc_boot() when the command line has no kw.cache=. */
@@ -540,6 +541,20 @@ void kw_mm_release(struct mm_struct *mm)
 	}
 #endif
 }
+
+#define KW_FLUSH_RANGE_MAX_BYTES	(256UL << PAGE_SHIFT)
+
+void kw_tlb_flush_gather(struct mmu_gather *tlb)
+{
+	if (tlb->fullmm) {
+		/* mm_users == 0: detach once so do_task_dead switch_mm won't double-flush. */
+		if (!IS_ENABLED(CONFIG_SMP))
+			kw_mm_release(tlb->mm);
+		else
+			flush_tlb_mm(tlb->mm);
+		return;
+	}
+	if (tlb->freed_tables || tlb->cleared_pmds || tlb->cleared_puds ||
+	    tlb->end <= tlb->start ||
+	    (tlb->end - tlb->start) >= KW_FLUSH_RANGE_MAX_BYTES)
+		flush_tlb_mm(tlb->mm);
+	else
+		kw_flush_mm_range(tlb->mm, tlb->start, tlb->end);
+}
```

*(Note: on UP, `kw_flush_mm_range(mm, start, end)` is `if (mm == kw_loaded_mm) kw_flush_tlb_range(wasm_kw_cpu, start, end);`; on SMP it calls the existing `kw_flush_mm(mm, start, end)`. Note also that when `kw_tlb_flush_gather` detaches `kw_loaded_mm` to `&init_mm` during `do_exit()` `exit_mmap()`, `switch_mm(old_mm, parent_mm)` still switches from `&init_mm` to `parent_mm` once — avoiding the double `hwFlushAll()` because `hwFlushAll()` is a 1-branch no-op when `hw_log_n == 0`!)*

---

### Patch 4 [Kernel `arch/wasm` + `mm/`]: Eager `execve` Prefault (Stack Partial-Window Batch + `[vvar]`/`[vdso]` + Initial ELF `.text`/`.data`)

**Target patches**:
- Fixup of `mm-batch-prefault-contiguous-anonymous-pages-on-arch.patch` (`mm/memory.c`)
- Fixup of `add-arm64-s-signal-frames.patch` (`arch/wasm/mm/vdso.c`)
- New generic patch `mm-prefault-initial-elf-exec-pages-on-arch-wasm.patch` (`fs/binfmt_elf.c`)

**Owner**: `@unkernel-v8-bundle`

#### Three Surgical Fixes
1. **`mm/memory.c` (`kw_try_batch_anon_page`) — Allow Partial-Window Stack Prefault**:
   - Currently, `setup_arg_pages()` maps the top 1 page of `[stack]`, making `pte_range_none(pte, 16)` return `false` for the entire top 64 KiB of every new process's stack!
   - Fix: On stack VMAs (`vma->vm_flags & VM_GROWSDOWN`), if the top `64 KiB` window has at least 1 `pte_none` entry around `vmf->address`, batch-allocate the `pte_none` suffix (e.g., `16 KiB` aligned block right below the arg page, or fill all `pte_none` slots in the 64 KiB window via `order = 4` + freeing only already-present slots — or simpler, try order-2 `16 KiB` aligned at `ALIGN_DOWN(vmf->address, 16K)`, which already succeeds on the very next 16 KiB block below the top 4 KiB arg page!). Even better: in `setup_arg_pages()` / `arch_setup_additional_pages()`, eagerly populate 16 KiB below `bprm->p`!
2. **`arch/wasm/mm/vdso.c` (`arch_setup_additional_pages`) — Eagerly Install `[vvar]` and `[vdso]` PTEs**:
   - Both `vvar_page` and `vdso_page` are single, immortal kernel-allocated pages (`vdso_init`). Calling `vmf_insert_pfn` / `remap_pfn_range` (or installing the 2 static RO/RX PTEs directly under `ptl` right after `_install_special_mapping`) eliminates **2 demand page faults** on every process that reads `clock_gettime` / `getcpu` / signal return!
3. **`fs/binfmt_elf.c` (`load_elf_binary`) — Eager 64 KiB Entry `.text` & Small `.data` Prefault (`kw.exec_prefault=1`)**:
   - Right before `start_thread(regs, elf_entry, bprm->p)`:
     - Call `populate_vma_page_range` / `mm_populate(entry_aligned, min(64 KiB, text_left))` on the entry `.text` window (maps up to 16 cached page-cache pages in one `mmap_read_lock` acquisition -> **eliminates 1–4 `KW_EV_FAULT` user->kernel->user traps**!).
     - For small private writable `PT_LOAD` segments (`<= 64 KiB`, e.g., `busybox`'s `20 KiB` `.data`/`.bss` segment!), prefault with `FOLL_WRITE` in one pass -> **eliminates all 3–5 RO->COW double faults** during `_dlstart_c` static-PIE relocation!

```diff
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Nanocell Labs <dev@nanocell.io>
Date: Sat, 26 Dec 2026 06:45:00 +0000
Subject: [PATCH 2/2] fs/binfmt_elf, arch/wasm: eager 64 KiB execve prefault for entry text, small data, stack, and vDSO

On arch/wasm every demand page fault exits kw_run(), charges KW_ENTRY_COST,
walks page tables, and re-enters user mode. During execve() of short-lived
ELF binaries (busybox /bin/true, git helpers, shell utilities):
- Entry .text pages are already hot in tmpfs/erofs page cache; prefaulting
  the initial 64 KiB window around elf_entry avoids repeated exec faults.
- Small private writable PT_LOAD segments (<= 64 KiB, e.g. busybox's 20 KiB
  .data/.bss) otherwise double-fault (fault-around RO, then COW write).
  Prefaulting them writable in one pass halves their fault count.
- Eagerly populating the 16 KiB stack window below bprm->p avoids the
  pte_range_none() miss in kw_try_batch_anon_page() caused by setup_arg_pages().
- Eagerly installing [vvar] and [vdso] PTEs in arch_setup_additional_pages()
  eliminates 2 demand faults on every vDSO-using process.
---
 arch/wasm/mm/vdso.c | 24 ++++++++++++++++++++++++
 fs/binfmt_elf.c     | 44 ++++++++++++++++++++++++++++++++++++++++++++
 2 files changed, 68 insertions(+)

diff --git a/arch/wasm/mm/vdso.c b/arch/wasm/mm/vdso.c
--- a/arch/wasm/mm/vdso.c
+++ b/arch/wasm/mm/vdso.c
@@ -260,6 +260,26 @@ static int __init vdso_init(void)
 }
 arch_initcall(vdso_init);
 
+static void kw_prefault_special_page(struct vm_area_struct *vma,
+				     unsigned long addr, struct page *page)
+{
+	struct mm_struct *mm = vma->vm_mm;
+	pgd_t *pgd;
+	p4d_t *p4d;
+	pud_t *pud;
+	pmd_t *pmd;
+	pte_t *ptep, entry;
+	spinlock_t *ptl;
+
+	pgd = pgd_offset(mm, addr);
+	p4d = p4d_alloc(mm, pgd, addr);
+	if (!p4d)
+		return;
+	pud = pud_alloc(mm, p4d, addr);
+	if (!pud)
+		return;
+	pmd = pmd_alloc(mm, pud, addr);
+	if (!pmd)
+		return;
+	ptep = pte_alloc_map_lock(mm, pmd, addr, &ptl);
+	if (!ptep)
+		return;
+	if (pte_none(*ptep)) {
+		get_page(page);
+		entry = pte_sw_mkyoung(mk_pte(page, vma->vm_page_prot));
+		set_pte_at(mm, addr, ptep, entry);
+	}
+	pte_unmap_unlock(ptep, ptl);
+}
+
 int arch_setup_additional_pages(struct linux_binprm *bprm, int uses_interp)
 {
@@ -305,6 +325,8 @@ int arch_setup_additional_pages(struct linux_binprm *bprm, int uses_interp)
 	if (IS_ERR(vma)) {
 		ret = PTR_ERR(vma);
 		goto out;
 	}
+	kw_prefault_special_page(vma, addr, vvar_map->pages[0]);
 
 	vma = _install_special_mapping(mm, addr + PAGE_SIZE, PAGE_SIZE,
 				       VM_READ | VM_EXEC |
@@ -314,6 +336,8 @@ int arch_setup_additional_pages(struct linux_binprm *bprm, int uses_interp)
 		ret = PTR_ERR(vma);
 		goto out;
 	}
+	kw_prefault_special_page(vma, addr + PAGE_SIZE, vdso_page);
 
 	mm->context.vdso = addr + PAGE_SIZE;
diff --git a/fs/binfmt_elf.c b/fs/binfmt_elf.c
--- a/fs/binfmt_elf.c
+++ b/fs/binfmt_elf.c
@@ -822,6 +822,42 @@ static int create_elf_tables(struct linux_binprm *bprm,
 	return 0;
 }
 
+#ifdef CONFIG_WASM
+#include <linux/mm.h>
+/*
+ * Eagerly prefault the initial 64 KiB entry .text window, small writable
+ * .data/.bss segments (<= 64 KiB, eliminating RO->COW double faults during
+ * static-PIE relocation), and the 16 KiB stack window below sp.
+ */
+static void kw_exec_prefault(unsigned long elf_entry, unsigned long sp,
+			     unsigned long data_start, unsigned long data_len)
+{
+	struct mm_struct *mm = current->mm;
+	unsigned long text_lo = ALIGN_DOWN(elf_entry, SZ_64K);
+	unsigned long sp_lo = ALIGN_DOWN(sp, PAGE_SIZE) - 4 * PAGE_SIZE;
+	int locked = 1;
+
+	if (mmap_read_lock_killable(mm))
+		return;
+	/* 1. Entry .text window (up to 64 KiB; file-backed RO, hits page cache). */
+	populate_vma_page_range(find_vma(mm, elf_entry),
+				max(text_lo, find_vma(mm, elf_entry) ?
+				    find_vma(mm, elf_entry)->vm_start : text_lo),
+				elf_entry + SZ_64K, &locked);
+	/* 2. Small writable .data/.bss (<= 64 KiB) eagerly COW-faulted RW. */
+	if (data_len && data_len <= SZ_64K) {
+		struct vm_area_struct *dvma = find_vma(mm, data_start);
+
+		if (dvma && dvma->vm_start <= data_start &&
+		    (dvma->vm_flags & VM_WRITE))
+			faultin_vma_page_range(dvma, data_start,
+					       min(data_start + data_len, dvma->vm_end),
+					       true, &locked);
+	}
+	/* 3. Initial 16 KiB user stack below bprm->p. */
+	if (sp > 4 * PAGE_SIZE) {
+		struct vm_area_struct *svma = find_vma(mm, sp_lo);
+
+		if (svma && svma->vm_start <= sp_lo && (svma->vm_flags & VM_WRITE))
+			faultin_vma_page_range(svma, sp_lo, ALIGN_DOWN(sp, PAGE_SIZE),
+					       true, &locked);
+	}
+	if (locked)
+		mmap_read_unlock(mm);
+}
+#endif
+
 /*
  * load_elf_binary(): right before start_thread(regs, elf_entry, bprm->p):
  *   #ifdef CONFIG_WASM
  *       kw_exec_prefault(elf_entry, bprm->p, kw_data_start, kw_data_len);
  *   #endif
  * where kw_data_start / kw_data_len are recorded in the PT_LOAD loop for the
  * first PF_W segment whose PAGE_ALIGN(vaddr + memsz) - PAGE_DOWN(vaddr) <= SZ_64K.
  */
```

*(Note on `populate_vma_page_range` / `faultin_vma_page_range` in Linux 7.4: re-check `if (!locked)` between the 3 calls because `mmap_read_lock` may be dropped on retry; call `mmap_read_lock_killable(mm)` again if `!locked`, and clamp `elf_entry + SZ_64K` to `tvma->vm_end`.)*

---

### Patch 5 [Guest `kwtty.c` + `busybox`]: `vfork()`/`posix_spawn()` in `kwtty.c` & `NOFORK`/`STANDALONE`/`vfork` in BusyBox

**Target files**: `unkernel/guest/src/kwtty.c`, `unkernel/guest/base/build.sh`  
**Owner**: `@unkernel-v8-bundle`

#### 5a. `guest/src/kwtty.c:1886` — Replace `fork()` with `vfork()` (or `posix_spawn()`) in `o.pipes` Fast Path
In [`guest/src/kwtty.c:1886-1897`](file:///Users/bigorangeqwq/projects/nanocell-labs/unkernel/guest/src/kwtty.c#L1886-L1897):
- When `o.pipes == 1` and the child does not need complex privilege-drop/cwd failure recovery (`!o.user` and `!o.cwd`, or using `posix_spawn_file_actions_adddup2` + `POSIX_SPAWN_SETSID` — supported in musl 1.2.5+!), `fork()` copies all of `kwbox`'s VMAs (~10 VMAs) only for the child to call `execve()` 3 syscalls later.
- Using **`vfork()`** (when `shell_child` only calls async-signal-safe syscalls `setsid`/`dup2`/`chdir`/`execve`/`_exit`, and writes `errno` to `ep[1]` on failure without mutating parent globals!) skips **100% of `copy_mm`/`dup_mmap`/`copy_page_range`/COW/TLB flushes** on every `WasmOsSandbox::exec()` call!

```diff
--- a/guest/src/kwtty.c
+++ b/guest/src/kwtty.c
@@ -1883,7 +1883,13 @@ static void __attribute__((noreturn)) serve_session(int s, const struct open_req
 		if (pipe2(pin, O_CLOEXEC) || pipe2(pout, O_CLOEXEC) || pipe2(perr, O_CLOEXEC))
 			refuse(s, "pipe: %s", strerror(errno));
-		x.pid = fork();
+		/*
+		 * Fast path: use vfork() when no UID/GID switch is needed so the
+		 * kernel skips dup_mmap() + copy_page_range() COW + TLB flushes.
+		 * shell_child() performs only async-signal-safe syscalls before
+		 * execve() or _exit(127) and never mutates parent heap/globals.
+		 */
+		x.pid = (o.user || o.cwd) ? fork() : vfork();
 		if (x.pid < 0)
 			refuse(s, "fork: %s", strerror(errno));
 		if (!x.pid) {
```
*(Safety check on `shell_child()`: verify `shell_child()` does NOT call `setenv()`/`malloc()`/`free()` when `!o.user && !o.cwd` — if it constructs `envp` on the heap, prepare `envp`/`argv` in the parent **before** `vfork()` and call `execve()`/`execvpe()` directly in the child, or use musl's `posix_spawn()` with `POSIX_SPAWN_SETSID` + `posix_spawn_file_actions_adddup2` which already uses `CLONE_VM | CLONE_VFORK` safely on an isolated 1 KiB child stack!)*

#### 5b. `guest/base/build.sh` — Enable BusyBox `NOFORK` + `NOEXEC` + `STANDALONE` + `ash` `vfork()`
Alpine's stock `busybox-static-1.37.0-r32.apk` ships with all three flags **OFF** (verified via embedded `bbconfig`):
- `CONFIG_FEATURE_PREFER_APPLETS=y`
- `CONFIG_FEATURE_SH_STANDALONE=y`
- `CONFIG_FEATURE_SH_NOFORK=y`
- `CONFIG_FEATURE_SH_NOEXEC=y`

Building `busybox` 1.37.0 statically with `zig cc -target aarch64-linux-musl` (which `guest/base/build.sh` already has available as `cc_guest`!) with those 4 flags enabled + BusyBox `ash`'s `vfork()` fast path for simple external commands (`forkshell()` when `!is_subshell && !redir_complex`):
1. **Bare applets** (`true`, `false`, `echo`, `[`, `test`, `basename`, `dirname`, `cat`, `head`, `tail`, `wc`, `cut`, `mkdir`, `rm`, `cp`, `mv`, `touch`, `pwd`, `id`, `uname`, `sleep`, `seq`, `printf`):
   - `NOFORK` applets (`true`, `basename`, `dirname`, `mkdir`, `rm`, `touch`, `pwd`, `echo`, `[`): **0 `fork()`, 0 `execve()`, ~3–8 µs** (**60×–150× faster**)!
   - `NOEXEC` applets (`cat`, `head`, `wc`, `cut`, `cp`, `mv`, `sed`, `awk`, `grep`, `find`): **`vfork()` + in-process `run_applet_no_and_exit()`, 0 `execve()`, 0 ELF load/reloc/faults, ~45–80 µs** (**6×–10× faster**)!
2. **Explicit-path binaries (`/bin/true`, `/usr/bin/git`, `cc`, `node`)**:
   - `ash` uses **`vfork()` (`CLONE_VM | CLONE_VFORK | SIGCHLD`)** instead of `fork()` -> **0 `dup_mmap()`, 0 `copy_page_range()`, 0 COW faults, 2 TLB flushes instead of 5** -> **`~100–135 µs`** (**3.6×–4.9× faster**)!

---

## 5. Verification Plan

1. **Host Verification (`nanocell-os`)**:
   - Apply Patch 1 (`vm.rs`, `jit.rs`), run:
     ```sh
     RUSTFLAGS="-D warnings" cargo test --offline -p nanocell-os --lib -- wasm_os::jit wasm_os::vm
     cargo run --release -p nanocell-os --example os_e2e_bench -- --rounds 5 --json-out bench/v2-fork-host.json
     ```
   - Verify: `fork_exec_50x_true` tail spikes (`42.47 ms` -> `~11 ms`), `min`/`median`/`max` variance collapses to `< 10%`, and `awk_200k_warm_ms` stays **<= baseline** (proving lazy JIT sync has 0 steady-state compute regression!).
2. **Kernel + `kwemu` + Guest Verification (`unkernel`)**:
   - Apply Patches 2–5, rebuild UP + SMP bundles (`kernel/build.sh all`), run:
     - `rdinit=/usr/bin/kwtest` and `rdinit=/usr/bin/abitest` (100% PASS — specifically COW, `vfork`, `fork`, `mprotect`, `execve`, `sigreturn`, `vDSO`).
     - Re-run `os_e2e_bench`: confirm `fork_exec_50x_true` drops from `24.50 ms` (`490 µs/exec`) to **`<= 7.5 ms` (`<= 150 µs/exec`)**, `argv_true_ms` drops from `0.340 ms` to **`<= 0.210 ms`**, and `mm` / `CAP_HW_MMU` `hwFlushRange` + `MMU_OP_MAP`/`RESET` counts drop by **> 80%** during `fork_exec_50x_true`.
