<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
# `arch/wasm` Uaccess Fast-Path + `vmlinux32.wasm` PGO / ThinLTO / `wasm-opt` Engineering

Empirical analysis, reusable build tooling (`pgo-kernel.sh`), and drop-in Linux 7.4 kernel patch specs (`uaccess-fastpath.patch`, `dcache-word-access.patch`) targeting kernel-side VFS / `uaccess` latency in `vmlinux32.wasm`.

---

## 1. Root Cause Analysis: Why Warm `ls -laR` (500 files) Spends 98.1% in Kernel Wasm

Live `v1-quiet.json` telemetry measured `28.48 ms` wall time for warm `ls -laR` over 500 files while host 9P took only `0.54 ms` (98.1% inside Linux 7.4 `vmlinux32.wasm`). Disassembling `vendor/build/kernel/vmlinux32.wasm` (`10,788,383 B`, 19,730 functions) pinpointed three compounding kernel bottlenecks:

1. **Unconditional 4-level Sv48 software page-table walks + 48-byte shadow stack frame in `kw_user_addr` (`819 B`, 413 WAT lines)**:
   - Every `get_user`, `put_user`, `raw_copy_{from,to}_user`, `__clear_user`, `strncpy_from_user`, `strnlen_user`, and `futex` operation calls `kw_user_addr()`, which allocates a 48-byte `$__stack_pointer` frame (forced by `&code` and `pr_warn_once` varargs on the cold fault path) and performs 4 dependent page-table loads (`PGD -> P4D -> PUD -> PMD -> PTE`) with zero caching.
   - `filldir64` (`568 B`) issues **5–6 calls to `kw_user_addr` per directory entry** (`d_off`, `d_ino`, `d_reclen`, `d_type`, `d_name` copy) — ~3,000 full 4-level page walks for 500 files, all targeting the same user `dirbuf` page.
2. **Byte-at-a-time `strncpy_from_user` on unaligned pathnames (`389 B`, 202 WAT lines)**:
   - `CONFIG_GENERIC_STRNCPY_FROM_USER=y` and `CONFIG_GENERIC_STRNLEN_USER=y` are active while `CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS` is unset.
   - `lib/strncpy_from_user.c` checks `((long)dst | (long)src) & 7`; for 7/8 of pathnames, it jumps straight to `byte_at_a_time:` and calls `kw_user_addr()` **once per character** (a 24-byte unaligned filename does 24 shadow stack frames + 96 page-table loads).
3. **Byte-at-a-time VFS `hash_name()` and `dentry_string_cmp()`**:
   - `CONFIG_DCACHE_WORD_ACCESS` is unset on `arch/wasm`, forcing `fs/namei.c` (`link_path_walk` `1,447 B`) and `fs/dcache.c` (`__d_lookup` `325 B`) into byte-at-a-time loops on every dentry lookup.

---

## 2. Drop-In Kernel Patch Specs (Compile-Verified `-Werror` UP & SMP)

Two clean `git am`-ready patches live in this directory (both verified with `git apply --check` against Linux 7.4 `kw-arm64-user` and compiled with `clang-22.1.8 -Werror` on both UP and SMP configurations = **0 warnings, 0 errors**):

### 2.1 `uaccess-fastpath.patch`
- **Per-CPU 4-entry direct-mapped split R/W `uaccess` cache (`kw_uac_cache`)**:
  - 4 read slots (`V|U|R|A`) + 4 write slots (`V|U|W|A|D`), 32 bytes/slot, indexed by `(addr >> 12) & 3` (compiled by `clang-22` into 2 instructions: `(addr >> 7) & 96`).
  - Guarded by a monotonic 64-bit generation counter (`u64` on UP, `atomic64_t` read via plain `READ_ONCE` on SMP) and populated only when `mm == kw_loaded_mm`.
  - **Complete UP + SMP invalidation**:
    - O(1) generation increment (`kw_uaccess_invalidate_local()`) on `switch_mm` (mm change or lazy-stale resume), `kw_mm_release`, `flush_tlb_all`, `flush_tlb_mm`, `kw_yield_to_host` stale resume, and SMP `kw_flush_local`.
    - O(1) targeted slot invalidation (`kw_uaccess_invalidate_range()`) on `flush_tlb_page` and small `< 4`-page `flush_tlb_range`.
    - SMP deferred flushes (`kw_flush_cpus` for `kw_tlb_lazy` and `k->jit_busy`) call `kw_uaccess_invalidate_cpu(cpu)` (`atomic64_inc`) **before** the batched Dekker `smp_mb()`, closing the subtle race where kwemu flushes its own TLB at JIT-compile exit without invoking `kw_flush_local`.
- **Leaf fast-path `kw_user_addr()` + `noinline kw_user_addr_slow()`**:
  - Verified in `llvm-objdump`: **0 bytes shadow-stack frame** (`$__stack_pointer` untouched) on hit, enabling Binaryen and Wasmtime Cranelift (`Inlining::Yes`) to inline it directly into `filldir64` and syscall handlers.
- **Page-chunked SWAR `strncpy_from_user()` & `strnlen_user()`** (`ARCH_HAS_STRNCPY_FROM_USER`, `ARCH_HAS_STRNLEN_USER`):
  - Inlines `kw_user_addr_fast()` once per 4 KiB page (0 shadow-stack frame, 0 calls on hit), scans 8 bytes/iter via unaligned Wasm `i64.load`/`i64.store`, preserves exact post-NUL zero masking and page-boundary/`TASK_SIZE_MAX` semantics.

### 2.2 `dcache-word-access.patch` (Companion Win)
- Adds `arch/wasm/include/asm/word-at-a-time.h` implementing `load_unaligned_zeropad()` over flat direct-mapped Wasm linear memory `[0, memory_end)` (fast single unaligned `i64.load` when `p + 8 <= memory_end`, safe tail copy within the final 7 bytes of RAM) and selects `DCACHE_WORD_ACCESS` + `HAVE_EFFICIENT_UNALIGNED_ACCESS`.

---

## 3. Empirical `wasm-opt` + Wasmtime 52.0.1 `.cwasm` Measurements (2026-12-26)

Measured on `vendor/build/kernel/vmlinux` (`12,671,486 B`, `code = 10,239,777 B`, `29,711 funcs`, `88 imports`, `9 exports`) using **Binaryen `wasm-opt` 134** (`/opt/homebrew/bin/wasm-opt`) and **stock Wasmtime 52.0.1** (`OptLevel::Speed`, `Inlining::Yes`, `memory_may_move(false)`, `parallel_compilation(true)`, matching `nanocell-os` `cold_compile_engine()`):

| Variant | `wasm-opt` Flags (on top of `--memory64-lowering --table64-lowering`) | `wasm-opt` Time | `.wasm` Size | Code Section | Funcs | Wasmtime 52 `.cwasm` Size | Ratio | Valid / Imp-Exp |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `lower_O0` | `-g` (lowering only) | `0.86 s` | `12,208,537 B` | `9,775,154 B` | `29,711` | `67,531,352 B` (`64.40 MiB`) | `5.53x` | OK (`88/9`) |
| `lower_O2_stock` | `-g -O2` (`kernel/build.sh` default) | `5.14 s` | `10,788,383 B` | `8,610,911 B` | `19,730` | `50,054,352 B` (`47.74 MiB`) | `4.64x` | OK (`88/9`) |
| `lower_O2_converge` | `-g -O2 --converge` | `24.95 s` | `10,784,976 B` | `8,607,552 B` | `19,729` | `50,053,848 B` (`47.74 MiB`) | `4.64x` | OK (`88/9`) |
| `lower_O2_reorder` | `-g -O2 --reorder-functions --reorder-globals` | `36.17 s` | `10,752,314 B` | `8,574,401 B` | `19,730` | `50,059,088 B` (`47.74 MiB`) | `4.66x` | OK (`88/9`) |
| `lower_O3` | `-g -O3` | `11.90 s` | `10,720,991 B` | `8,550,448 B` | `19,440` | `50,004,120 B` (`47.69 MiB`) | `4.66x` | OK (`88/9`) |
| `lower_O3_reorder` | `-g -O3 --reorder-functions --reorder-globals` | `72.70 s` | `10,685,339 B` | `8,514,356 B` | `19,440` | `50,008,896 B` (`47.69 MiB`) | `4.68x` | OK (`88/9`) |
| `lower_O3_nodebug` | `--strip-debug -O3` (drops `"name"` section) | `42.79 s` | `10,272,790 B` | `8,550,448 B` | `19,440` | `49,075,688 B` (`46.80 MiB`) | `4.78x` | OK (`88/9`) |
| `lower_O4` | `-g -O4` | `58.61 s` | `10,719,989 B` | `8,549,613 B` | `19,433` | `50,071,872 B` (`47.75 MiB`) | `4.67x` | OK (`88/9`) |
| `lower_Os` | `-g -Os` | `32.76 s` | `10,675,337 B` | `8,497,966 B` | `19,726` | `49,931,992 B` (`47.62 MiB`) | `4.68x` | OK (`88/9`) |
| `lower_Oz` | `-g -Oz` | `40.84 s` | `10,637,360 B` | `8,459,487 B` | `19,978` | *(not timed)* | — | OK (`88/9`) |
| `lower_O3_tnh` | `-g -O3 --traps-never-happen` *(unsafe: avoid)* | `70.17 s` | `10,709,163 B` | `8,538,893 B` | `19,430` | *(not recommended)* | — | OK (`88/9`) |

*(Note: `-O3 --converge` exceeded 120 s without finishing and was aborted. Wasmtime 52.0.1 parallel cold-compile times ranged from `16.1 s` to `21.1 s` for `-O2` variants vs `34.8 s` for `-O0` on an Apple Silicon host under concurrent load.)*

### Safety & Trade-Off Findings
- **Binaryen >= 134 `atomic.fence` preservation**: Empirically verified with `wasm-tools print` that Binaryen 134 preserves `atomic.fence` under `-O2`, `-O3`, `-O3 --reorder-functions`, and `-O3 --traps-never-happen` (critical for SMP memory barriers).
- **JSPI & import/export safety**: All profiles preserve the exact 88 imports (including suspending `wasm_switch_to`, `wasm_snapshot_point`, WASI `poll_oneoff`/`sched_yield`/`proc_exit`) and 9 exports.
- **`-O2` vs `-O3` vs `--strip-debug`**:
  - Stock `-O2` already captures **99.7% of Binaryen's `.cwasm` reduction** (`64.40 MiB -> 47.74 MiB`, `-25.9%`, removing 9,981 functions) in `5.14 s`.
  - `-O3` saves only `-67 KiB` `.wasm` / `-50 KiB` `.cwasm` (`-0.10%`) for `2.3x` build time (`11.9 s`).
  - `--strip-debug -O3` saves **`-515.6 KiB` `.wasm` (`-4.78%`) and `-978.7 KiB` `.cwasm` (`-1.96%`)** by dropping the `454.5 KiB` `"name"` section — ideal for production/tiny-container release bundles when stack symbol names are not needed.
  - `--traps-never-happen` saves only `11.8 KiB` over `-O3` while assuming traps cannot execute (unsafe for kernel `BUG()`/bounds checks — do not enable).

---

## 4. `clang-22.1.8` + Patched `wasm-ld` PGO / ThinLTO / Ordering Support Matrix

Empirically probed inside `unkernel-kbuild` (`Debian clang 22.1.8` `--target=wasm64-unknown-unknown` + `/workspace/vendor/toolchain/bin/wasm-ld` + `llvm-profdata-22`):

| Feature / Flag | Support | Notes |
| --- | --- | --- |
| **ThinLTO** (`-flto=thin -fsplit-lto-unit -fvisibility=hidden` + `wasm-ld --lto-O3 --lto-CGO3 --thinlto-jobs=N --mllvm=-import-instr-limit=25`) | **SUPPORTED** | Compiles and links cleanly. Note: `wasm-ld` requires double-dash `--mllvm=<arg>` (upstream Linux 7.4 `Makefile` passes `-mllvm -import-instr-limit=5` and `--lto-whole-program-visibility`, which `wasm-ld` rejects). |
| **Full LTO** (`-flto` + `wasm-ld --lto-O3`) | **SUPPORTED** | Compiles and links cleanly. |
| **AutoFDO / Sample PGO** (`-fprofile-sample-use=kernel.afdo -gmlt -fdebug-info-for-profiling -mllvm -enable-fs-discriminator=true -mllvm -improved-fs-discriminator=true -fno-sample-profile-use-profi`) | **SUPPORTED (Best PGO Path)** | **Zero runtime instrumentation overhead**, no `__llvm_profile_runtime` needed! Note: upstream Linux 7.4 `scripts/Makefile.autofdo` also passes `-fsplit-machine-functions` (unsupported on `wasm64`) and `--lto-sample-profile` / `-plugin-opt=thinlto` (rejected by `wasm-ld`); use `pgo-kernel.sh kbuild-flags autofdo` instead. |
| **IR PGO** (`-fprofile-generate` / `llvm-profdata merge` / `-fprofile-use=kernel.profdata`) | **SUPPORTED (Needs Kernel Runtime Shim)** | `clang-22` emits `.L__profc_*` counters + `__llvm_profile_raw_version` + undefined `__llvm_profile_runtime`. Requires a ~80-line freestanding kernel shim to serialize raw `.profraw` counters out of the guest (upstream Linux 7.4 has no `kernel/pgo/`). |
| `wasm-ld --symbol-ordering-file` / `--call-graph-ordering-file` / `--icf=all` | **UNSUPPORTED** | ELF LLD only (`wasm-ld: error: unknown argument`). Use **Binaryen `wasm-opt --reorder-functions --reorder-globals`** (`pgo-kernel.sh lower --profile reorder`) for static call-graph function clustering instead! |
| `wasm-ld -O3` / `--gc-sections` | **SUPPORTED** | `wasm-ld -O3` works; note `llvm-wrapper.py` passes `-no-gc-sections` to protect Linux linker-script `__start_*`/`__stop_*` initcall tables. |

---

## 5. Usage (`pgo-kernel.sh`)

```sh
# 1. Lower with -O3 + verification (validates Wasm & JSPI import/export parity)
kernel/tools/pgo/pgo-kernel.sh lower vendor/build/kernel/vmlinux /tmp/vmlinux32-opt.wasm --profile speed --verify

# 2. Release/tiny-container strip (-515 KiB .wasm, -979 KiB .cwasm)
kernel/tools/pgo/pgo-kernel.sh lower vendor/build/kernel/vmlinux /tmp/vmlinux32-strip.wasm --profile strip --verify

# 3. Generate starter VFS/uaccess/9P AutoFDO profile & print verified clang-22 flags
kernel/tools/pgo/pgo-kernel.sh autofdo-template /tmp/vfs-hot.afdo
eval "$(kernel/tools/pgo/pgo-kernel.sh kbuild-flags autofdo /tmp/vfs-hot.afdo)"
eval "$(kernel/tools/pgo/pgo-kernel.sh kbuild-flags thinlto)"

# 4. Run reproducible side-by-side lowering benchmark in a temp dir
kernel/tools/pgo/pgo-kernel.sh bench vendor/build/kernel/vmlinux
```
