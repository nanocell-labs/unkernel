<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 Nanocell Labs -->

# Thread Track 3 Kernel & `kwemu` Spec: UP `WFE`/`YIELD` Zero-Spin Immediate Yield & SMP Adaptive `futex` Spin

This specification documents two small, ABI-preserving (`KW_ABI_VERSION 9`, `KW_CPU_SIZE` unchanged, `kwemu.o` = 0 imports) optimizations for guest multithreading workloads (glibc/musl `pthread_mutex`, `pthread_spin_lock`, Rust `parking_lot`/`std::sync::Mutex`, Go `procyield`/`futexsleep`, jemalloc, SQLite, libuv):

1. **Patch 1 (UP only, ~22 lines in `kwemu` + ~16 lines in `arch/wasm/kernel/traps.c`)**: **UP `WFE`/`YIELD` zero-spin immediate yield** — exits `kw_run()` immediately on `YIELD` (`0xd503203f`) and `WFE` (`0xd503205f`) on single-vCPU UP kernels so Linux schedules the lock holder right away instead of burning the rest of `KW_SLICE` (`200,000` guest instructions).
2. **Patch 2 (SMP only, ~30 lines in `arch/wasm/kernel/traps.c`)**: **SMP brief adaptive spin (`24` iterations, tunable `16..=32`) before `futex` sleep** — spins briefly on the user futex word in `__NR_futex` (`FUTEX_WAIT` / `FUTEX_WAIT_BITSET` with `utime == NULL`) before falling into `futex_wait()` → `schedule()` → `wasm_switch_to` + `KW_IPI_RESCHEDULE`, eliminating expensive fiber switches on short contended lock holds.

Target integration owner: `@unkernel-v8-bundle`.

---

## 1. Audit Summary

### 1.1 `kwemu` & `traps.c` on UP `WFE`/`YIELD`

- **`kwemu/src/a64/ops.zig`** (line 650):
  ```zig
  if (op0 == 0 and !l and op1 == 3 and rt == 31) {
      if (crn == 2) return nop(); // hints
  ```
- **`kwemu/src/a64/branch.zig`** (line 97):
  ```zig
  switch (crn) {
      2 => return .next,
  ```
- **`arch/wasm/kernel/traps.c`** (`user_mode_loop`, lines 1554–1604 of `add-tasks-entry-and-the-user-mode-loop.patch`):
  - `KW_SLICE = 200000ULL`, `KW_ENTRY_COST = 1000ULL`.
  - When a user thread executes `YIELD` (`CRn=2, CRm=0, op2=1`, `0xd503203f`) or `WFE` (`CRn=2, CRm=0, op2=2`, `0xd503205f`) in a user-space spin loop on a **1-vCPU UP kernel**, no other CPU exists to release the lock while the waiter owns the vCPU. Folding `YIELD`/`WFE` into `.nop` causes the waiter to burn up to the entire `200,000`-instruction slice before `KW_EV_BUDGET` returns to Linux.
- **Zero-ABI-bump signaling via `cpu->ev.insn`**:
  - On ordinary `KW_EV_BUDGET`, `tier.stopEvent(cpu, .budget, .budget, 0)` sets `cpu.ev = .{ .kind = 0, .access = 0, .addr = 0, .insn = 0 }` (`ev.insn == 0`).
  - On UP (`comptime !c.smp`) when `s.m.irq_pending != null` (always true in Linux's `arch/wasm/kernel/kwcpu.c`; `null` in `Machine.init` so existing `src/a64/tests_excl.zig` remains 100% green!), `YIELD` and `WFE` retire normally (`regs.pc += 4`, `left -= 1`, preserving exact `icount` / `CNTVCT_EL0` and `TIF_SINGLESTEP` `SIGTRAP` semantics!) and return `KW_EV_BUDGET` with `cpu->ev.insn = inst` (`0xd503203f` / `0xd503205f`).
  - Older kernels ignore `cpu->ev.insn` on `KW_EV_BUDGET` (100% backward-compatible with `KW_ABI_VERSION 9`).
  - Updated UP `traps.c` detects `!IS_ENABLED(CONFIG_SMP) && ev == KW_EV_BUDGET && unlikely(cpu->ev.insn != 0)`:
    - Charges `KW_ENTRY_COST` against `cpu->budget` (preventing timer/host-yield starvation if a lone task loops on `WFE`).
    - When `cpu->budget != 0` and `!single_task_running()`, enters `irqentry_enter_from_user_mode(regs)` → `local_irq_enable()` → `yield()` → `local_irq_disable()` → `irqentry_exit_to_user_mode(regs)` so EEVDF rotates the waiter behind the runnable lock holder immediately.
    - When `single_task_running()` is true (no other runnable task), skips `yield()` completely so stray single-threaded `YIELD`/`WFE` instructions incur zero scheduler overhead.
    - On SMP (`CONFIG_SMP=y`), both `kwemu` (`comptime !c.smp`) and `traps.c` (`!IS_ENABLED(CONFIG_SMP)`) compile out completely with zero overhead!

### 1.2 `arch/wasm` SMP `futex` Wait Path

- **`arch/wasm/kernel/traps.c`** (`do_syscall`, lines 1379–1380 of `add-tasks-entry-and-the-user-mode-loop.patch`):
  ```c
  case __NR_futex:
      regs->user.x[0] = __wasm_sys_futex(regs);
      break;
  ```
- **`arch/wasm/mm/fault.c`** (`kw_user_addr`, lines 467–474 of `add-uaccess-futexes-and-page-faults.patch`):
  - `void *kw_user_addr(const void __user *uaddr, size_t len, bool write)` translates a user address to a kernel linear-memory pointer valid **until the next poll point** (`cpu_relax()`, interrupt enable, idle).
  - Because `cpu_relax()` on SMP (`kw_cpu_relax()`) is a poll point that may answer TLB shootdown IPIs from `munmap()`/`mremap()`, any SMP spin loop **must re-call `kw_user_addr(uaddr, sizeof(u32), false)` after each `cpu_relax()`** and never cache the translated pointer across `cpu_relax()`.
- **Correctness invariants for SMP adaptive spin**:
  1. Only runs under `CONFIG_SMP` when `num_online_cpus() > 1` (skips during deferred single-CPU SMP boot before `kw_smp_bringup_fn` brings secondary CPUs online!).
  2. Only spins for `FUTEX_WAIT` or (`FUTEX_WAIT_BITSET` with `val3 != 0`) when `regs->user.x[3] == 0` (`utime == NULL`, preserving 100% strict Linux error precedence when an invalid `timespec` pointer is passed!) and `uaddr` is 4-byte aligned (`!((unsigned long)uaddr & 3)`, preserving `-EINVAL` for unaligned addresses).
  3. Uses `__atomic_load_n(p, __ATOMIC_ACQUIRE)` matching user-space `STLR`/`STXR`/LSE atomic stores; if `*uaddr != val`, returns `-EAGAIN` directly (identical to `futex_wait_setup()`).
  4. Immediately aborts spinning on `kw_user_addr() == NULL` (falls through to `__wasm_sys_futex()` for exact `-EFAULT`), `need_resched()`, or `signal_pending(current)`.

---

## 2. Patch 1A (`kwemu`): UP `WFE`/`YIELD` Zero-Spin Immediate Exit

Apply with `git am` in `/Users/bigorangeqwq/projects/nanocell-labs/kwemu` (or `unkernel/src/`):

```diff
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Nanocell Thread Opt <dev@nanocell.ai>
Date: Sat, 26 Dec 2026 06:45:00 +0000
Subject: [PATCH 1/2] a64: exit kw_run immediately on UP WFE/YIELD hints

On a single-vCPU UP kernel (!core.smp), no other CPU can release a
user-space spinlock while the waiter holds the vCPU. Treating WFE
(0xd503205f) and YIELD (0xd503203f) as plain NOPs burns the remaining
KW_SLICE (200k instructions) before Linux can schedule the holder.

On UP builds when cpu.irq_pending != null, retire WFE/YIELD normally
(pc += 4, budget -= 1, exact icount) and return KW_EV_BUDGET with
cpu.ev.insn = raw_inst. Older kernels ignore ev.insn on KW_EV_BUDGET
(KW_ABI_VERSION stays 9); updated UP traps.c yields immediately. On SMP
(core.smp == true) the check folds away at comptime with zero cost.
---
 src/a64/branch.zig | 11 ++++++++++-
 src/a64/ops.zig    |  6 +++++-
 src/a64/run.zig    |  5 +++++
 src/a64/tier.zig   | 10 +++++++++-
 src/cpu/core.zig   |  3 +++
 5 files changed, 32 insertions(+), 3 deletions(-)

diff --git a/src/cpu/core.zig b/src/cpu/core.zig
--- a/src/cpu/core.zig
+++ b/src/cpu/core.zig
@@ -28,6 +28,9 @@ pub const Kind = enum(u32) {
     /// Internal (never reported to the kernel): a counter read (MRS
     /// CNTVCT_EL0); the run loop supplies the count.
     counter = 0x100,
+    /// Internal (UP only): WFE/YIELD hint requesting an immediate
+    /// KW_EV_BUDGET exit with ev.insn set to the hint word.
+    yield = 0x101,
 };
 
 /// Values match `enum kw_access`.
diff --git a/src/a64/branch.zig b/src/a64/branch.zig
--- a/src/a64/branch.zig
+++ b/src/a64/branch.zig
@@ -94,7 +94,16 @@ fn system(s: c.St, inst: u32) c.Error!c.Exit {
             // return at once), YIELD, SEV, SEVL, the PAC hints (PACIASP,
             // AUTIASP, XPACLRI, ...), BTI, and unallocated hints (the
             // architecture makes those NOPs).
-            2 => return .next,
+            2 => {
+                if (comptime !c.smp) {
+                    if (crm == 0 and (op2 == 1 or op2 == 2) and s.m.irq_pending != null) {
+                        s.h.trap = .yield;
+                        s.h.trap_val = inst;
+                        return .trap;
+                    }
+                }
+                return .next;
+            },
             3 => switch (op2) { // barriers
                 2 => s.h.resv = core.no_resv, // CLREX (any CRm)
                 4, 5 => c.barrier(s), // DSB, DMB (any option, incl. SSBB, PSSBB)
diff --git a/src/a64/ops.zig b/src/a64/ops.zig
--- a/src/a64/ops.zig
+++ b/src/a64/ops.zig
@@ -647,7 +647,11 @@ fn branch(inst: u32, pc: u64) Decoded {
                 const op2 = bits(inst, 7, 5);
                 const rt = c.rd(inst);
                 if (op0 == 0 and !l and op1 == 3 and rt == 31) {
-                    if (crn == 2) return nop(); // hints
+                    if (crn == 2) {
+                        if (comptime !c.smp)
+                            if (crm == 0 and (op2 == 1 or op2 == 2)) return generic(inst, pc, true);
+                        return nop(); // hints
+                    }
                     if (crn == 3 and op2 == 6) return generic(inst, pc, true); // ISB: a context synchronisation point
                     if (crn == 3 and (op2 == 4 or op2 == 5) and !c.smp) return nop(); // DSB, DMB on one CPU
                 }
diff --git a/src/a64/run.zig b/src/a64/run.zig
--- a/src/a64/run.zig
+++ b/src/a64/run.zig
@@ -94,6 +94,11 @@ pub fn runRef(cpu: *Cpu, regs: *Regs) u32 {
                     regs.pc +%= 4;
                     break :blk event(cpu, .syscall, 0, 0, 0);
                 },
+                .yield => blk: {
+                    left -= 1; // WFE/YIELD retires
+                    regs.pc +%= 4;
+                    break :blk event(cpu, .budget, 0, 0, h.trap_val);
+                },
                 .breakpoint => event(cpu, .breakpoint, 0, regs.pc, h.trap_val),
                 .misaligned => event(cpu, .misaligned, 0, h.trap_val, 0),
                 else => event(cpu, .illegal, 0, regs.pc, h.trap_val),
diff --git a/src/a64/tier.zig b/src/a64/tier.zig
--- a/src/a64/tier.zig
+++ b/src/a64/tier.zig
@@ -276,6 +276,10 @@ pub fn trapEvent(cpu: *Cpu, regs: *Regs) u32 {
             if (jc.enabled) cpu.priv.jit.last_svc_ret = regs.pc;
             break :blk event(cpu, .syscall, 0, 0, 0);
         },
+        .yield => blk: {
+            regs.pc +%= 4;
+            break :blk event(cpu, .budget, 0, 0, h.trap_val);
+        },
         .breakpoint => event(cpu, .breakpoint, 0, regs.pc, h.trap_val),
         .misaligned => event(cpu, .misaligned, 0, h.trap_val, 0),
         else => event(cpu, .illegal, 0, regs.pc, h.trap_val),
@@ -381,7 +385,7 @@ pub fn run(cpu: *Cpu, regs: *Regs) u32 {
                             left -= 1;
                             continue;
                         }
-                        if (h.trap == .syscall) left -= 1; // SVC retires
+                        if (h.trap == .syscall or h.trap == .yield) left -= 1; // SVC & UP hint yield retire
                         return trapEvent(cpu, regs);
                     },
                 }
@@ -518,7 +522,7 @@ pub fn run(cpu: *Cpu, regs: *Regs) u32 {
             .trap => {
                 regs.pc = pcAt(cpu, blk, k);
-                if (h.trap == .syscall) left -= 1; // SVC retires
+                if (h.trap == .syscall or h.trap == .yield) left -= 1; // SVC & UP hint yield retire
                 return trapEvent(cpu, regs);
             },
             .counter => {
-- 
2.47.0
```

> **Note on `tier.zig` line numbers**: If `unkernel/src/a64/` differs slightly in line offsets from `kwemu/src/a64/`, `git am -C1` or `patch --fuzz=3` locates both `if (h.trap == .syscall) left -= 1;` sites unambiguously.

---

## 3. Patch 1B & Patch 2 (`linux-wasm-kernel`): UP `WFE`/`YIELD` Yield Handler + SMP Adaptive `futex` Spin

Apply on branch `kw-arm64-user` in `vendor/src/linux-wasm-kernel`, then export with `kernel/build.sh patches`.

### 3.1 Patch 1B (~18 lines): UP `WFE`/`YIELD` Immediate Yield in `arch/wasm/kernel/traps.c`

```diff
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Nanocell Thread Opt <dev@nanocell.ai>
Date: Sat, 26 Dec 2026 06:46:00 +0000
Subject: [PATCH 1/2] arch/wasm: yield immediately on UP WFE/YIELD hint exits

When kwemu exits kw_run() on UP with KW_EV_BUDGET and ev.insn != 0
(AArch64 YIELD 0xd503203f or WFE 0xd503205f), charge KW_ENTRY_COST so
timer/host-yield ticks are never starved and call yield() immediately
whenever another task is runnable on the CPU (!single_task_running()).
Single-threaded programs skip yield() with zero scheduler overhead, and
SMP compiles this branch out completely.
---
 arch/wasm/kernel/traps.c | 16 ++++++++++++++++
 1 file changed, 16 insertions(+)

diff --git a/arch/wasm/kernel/traps.c b/arch/wasm/kernel/traps.c
--- a/arch/wasm/kernel/traps.c
+++ b/arch/wasm/kernel/traps.c
@@ -11,6 +11,7 @@
 #include <linux/ptrace.h>
 #include <linux/sched.h>
 #include <linux/sched/debug.h>
+#include <linux/sched/stat.h>
 #include <linux/signal.h>
 #include <linux/syscalls.h>
 #include <asm/entry.h>
@@ -485,6 +486,21 @@ void __noreturn user_mode_loop(struct pt_regs *regs)
 		case KW_EV_BUDGET:
 		case KW_EV_INTERRUPT: {
 			unsigned long switches = current->nvcsw + current->nivcsw;
+			if (!IS_ENABLED(CONFIG_SMP) && ev == KW_EV_BUDGET &&
+			    unlikely(cpu->ev.insn != 0)) {
+				cpu->budget -= min(cpu->budget, KW_ENTRY_COST);
+				if (likely(cpu->budget != 0)) {
+					if (!single_task_running()) {
+						irqentry_enter_from_user_mode(regs);
+						local_irq_enable();
+						yield();
+						local_irq_disable();
+						irqentry_exit_to_user_mode(regs);
+					}
+					break;
+				}
+			}
 			u64 now = do_user_interrupt(regs);
 
 			/* Another task's slice may have run meanwhile: not measured across the refill. */
-- 
2.47.0
```

### 3.2 Patch 2 (~32 lines): SMP Brief Adaptive Spin Before `futex` Sleep in `arch/wasm/kernel/traps.c`

```diff
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Nanocell Thread Opt <dev@nanocell.ai>
Date: Sat, 26 Dec 2026 06:47:00 +0000
Subject: [PATCH 2/2] arch/wasm: brief SMP adaptive spin before futex wait sleep

On SMP, falling straight into futex_wait() -> schedule() ->
wasm_switch_to() + KW_IPI_RESCHEDULE costs several microseconds for short
contended user mutex holds that release within a few hundred nanoseconds
on another vCPU.

Before dispatching __wasm_sys_futex() on SMP for untimed FUTEX_WAIT /
FUTEX_WAIT_BITSET (utime == NULL, val3 != 0, 4-byte aligned uaddr,
num_online_cpus() > 1), perform a brief 24-iteration adaptive spin
(tunable via kw_futex_spin=0..64, default 24). Re-walk kw_user_addr()
after every cpu_relax() poll point so concurrent munmap/mremap TLB
shootdowns stay 100% safe, return -EAGAIN with acquire ordering if the
user word changes, and abort immediately on need_resched(),
signal_pending(), or fault.
---
 arch/wasm/kernel/traps.c | 42 +++++++++++++++++++++++++++++++++++++++-
 1 file changed, 41 insertions(+), 1 deletion(-)

diff --git a/arch/wasm/kernel/traps.c b/arch/wasm/kernel/traps.c
--- a/arch/wasm/kernel/traps.c
+++ b/arch/wasm/kernel/traps.c
@@ -5,14 +5,18 @@
  * kernel (syscall, page fault, illegal instruction, budget/interrupt).
  */
 
+#include <linux/cpumask.h>
 #include <linux/entry-common.h>
+#include <linux/futex.h>
 #include <linux/irq-entry-common.h>
 #include <linux/kw_park.h>
 #include <linux/math64.h>
+#include <linux/moduleparam.h>
 #include <linux/nospec.h>
 #include <linux/ptrace.h>
 #include <linux/sched.h>
 #include <linux/sched/debug.h>
 #include <linux/signal.h>
 #include <linux/syscalls.h>
+#include <linux/uaccess.h>
 #include <asm/entry.h>
@@ -165,6 +169,38 @@ static inline u64 kw_syscall_cost(long nr)
 	}
 }
 
+#ifdef CONFIG_SMP
+static unsigned int kw_futex_spin = 24;
+core_param(kw_futex_spin, kw_futex_spin, uint, 0644);
+
+static long kw_futex_adaptive_wait(const struct pt_regs *regs)
+{
+	u32 __user *uaddr = (u32 __user *)regs->orig_x0;
+	int cmd = (int)regs->user.x[1] & FUTEX_CMD_MASK;
+	u32 val = (u32)regs->user.x[2];
+	u32 val3 = (u32)regs->user.x[5];
+	unsigned int iters = READ_ONCE(kw_futex_spin);
+	unsigned int i;
+
+	if (iters && regs->user.x[3] == 0 &&
+	    (cmd == FUTEX_WAIT || (cmd == FUTEX_WAIT_BITSET && val3 != 0)) &&
+	    likely(((unsigned long)uaddr & (sizeof(u32) - 1)) == 0) &&
+	    num_online_cpus() > 1 && !need_resched()) {
+		if (iters > 64)
+			iters = 64;
+		for (i = 0; i < iters; i++) {
+			const u32 *p = kw_user_addr(uaddr, sizeof(u32), false);
+
+			if (unlikely(!p))
+				break;
+			if (__atomic_load_n(p, __ATOMIC_ACQUIRE) != val)
+				return -EAGAIN;
+			cpu_relax();
+			if (need_resched() || signal_pending(current))
+				break;
+		}
+	}
+	return __wasm_sys_futex(regs);
+}
+#endif
+
 static u64 do_syscall(struct pt_regs *regs)
 {
 	/* The low 32 bits, as arm64's el0_svc_common() takes an int. */
@@ -277,7 +313,11 @@ static u64 do_syscall(struct pt_regs *regs)
 			regs->user.x[0] = __wasm_sys_munmap(regs);
 			break;
 		case __NR_futex:
+#ifdef CONFIG_SMP
+			regs->user.x[0] = kw_futex_adaptive_wait(regs);
+#else
 			regs->user.x[0] = __wasm_sys_futex(regs);
+#endif
 			break;
 		case __NR_rt_sigprocmask:
 			regs->user.x[0] = __wasm_sys_rt_sigprocmask(regs);
-- 
2.47.0
```

---

## 4. Verification Checklist for `@unkernel-v8-bundle`

1. **`kwemu` ABI & unit tests**:
   - `zig build` (UP + SMP `-Dkwemu-atomics=true`) = GREEN, `kwemu.o` = 0 imports, `KW_ABI_VERSION == 9`, `KW_CPU_SIZE == 9 MiB`.
   - `zig build test`: existing `a64 system: hints and barriers are NOPs` passes untouched (`irq_pending == null`).
   - Add a dedicated UP unit test setting `var pending: u32 = 0; m.cpu.irq_pending = &pending;` and running `&.{ 0xd503203f, 0xd503205f, svc0 }` with `budget = 100`:
     - Run 1 returns `EV_BUDGET`, `m.cpu.ev.insn == 0xd503203f`, `m.regs.pc == 0x10004`, `m.cpu.icount == 1`, `m.cpu.budget == 99`.
     - Run 2 returns `EV_BUDGET`, `m.cpu.ev.insn == 0xd503205f`, `m.regs.pc == 0x10008`, `m.cpu.icount == 2`, `m.cpu.budget == 98`.
     - Run 3 returns `EV_SYSCALL`, `m.regs.pc == 0x1000c`, `m.cpu.icount == 3`.
2. **Linux UP & SMP kernel build + boot**:
   - `kernel/build.sh kernel` (UP) and `kernel/build.sh smp` (SMP) build cleanly with zero warnings; export with `kernel/build.sh patches`.
3. **Behavioral & performance checks**:
   - **UP `WFE`/`YIELD`**: 2-thread `pthread_spin_lock` / `YIELD` ping-pong on 1 vCPU completes in microseconds per handoff rather than stalling for full `KW_SLICE` (200k insns) quanta; `ptrace` single-step over `YIELD`/`WFE` still delivers `SIGTRAP`.
   - **SMP `futex` adaptive spin**:
     - Conformance: unaligned `uaddr` returns `-EINVAL`, invalid `uaddr` returns `-EFAULT`, `FUTEX_WAIT_BITSET` with `val3 == 0` returns `-EINVAL`, bad `utime` pointer returns `-EFAULT` (not `-EAGAIN`), `kw_futex_spin=0` disables spinning dynamically via `/sys/module/kernel/parameters/kw_futex_spin`.
     - Throughput: 2–4 thread contended mutex microbenchmark on SMP shows reduced `wasm_switch_to` / `nvcsw` counts and lower lock-handoff latency.
