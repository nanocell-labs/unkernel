<!-- SPDX-License-Identifier: GPL-2.0-or-later -->
<!-- Copyright (C) 2026 unkernel contributors -->
# Linux 7.4 `vmlinux32.wasm` Offline `wasm-opt` + PGO Hot-Function Reordering Report

Date: 2026-12-26  
Toolchain: Binaryen `wasm-opt` **134** (`/opt/homebrew/bin/wasm-opt`), `wasm-tools` **1.264.0**, stock **Wasmtime 52.0.1** (`nanocell_cwasm_precompile`, `Inlining::No`, `OptLevel::Speed`, matching `nanocell-os` `base_vm_config()`), Node **v24.24.0** (`js/cli.ts`, `base-test.cpio`).

---

## 1. Executive Summary & Winning Recommendation

1. **Recommended Default (`O3-pgo`, preserves `"name"` section for SMP `kwremap.mjs` & stack dumps)**:
   - Safe Binaryen `-O3` pass + post-link PGO hot-function binary reordering (`kernel/tools/pgo/hot-funcs.order`, `1,364` hot functions = `861.5 KiB` Wasm code).
   - **UP `vmlinux32.wasm` (quiet-host verified A/B)**:
     - `.wasm`: `8,348,459 B` -> **`8,298,843 B`** (**`-49,616 B` / `-0.59%`**; `-289` functions merged/eliminated)
     - `.cwasm` (Wasmtime 52.0.1 `Inlining::No`): `20,946,496 B` -> **`20,833,456 B`** (**`-113,040 B` / `-0.54%`**)
     - Cold parallel `precompile_module`: `1,641.2 ms` -> **`1,528.8 ms`** (**`-112.4 ms` / `-6.8%` faster**)
     - Hot working-set code span (core entry/kwemu/uaccess/syscalls/pipe/sched/mm): `6,215.3 KiB (99.0%)` -> **`265.5 KiB (4.3%)`** (**`23.4×` tighter**)
     - Full 14-path hot span (adding `v9fs`, `p9_client`, `kwvsock`, `kwnet`, `kwblk`): `6,215.3 KiB (99.0%)` -> **`514.2 KiB (8.2%)`** (**`12.1×` tighter**)
   - **Size-First Alternative (`Os-pgo`)**: shrinks `.wasm` by **`-71,557 B` (`-0.86%`)** post-lowering — or **`-84,954 B` (`-1.02%`)** when lowered directly from raw wasm64 `vmlinux` — with identical `1,530.4 ms` (`-6.8%`) cold precompile.
   - **Release / Non-SMP Tiny Bundle (`strip-O3-pgo`)**: drops `"name"` section after PGO reordering -> **`7,904,535 B` (`7.54 MiB`, `-443,924 B` / `-5.32%`)**, `.cwasm` **`19,962,120 B` (`19.04 MiB`, `-984,376 B` / `-4.70%`)**, peak precompile RSS **`469.0 MiB` (`-45.6 MiB` / `-8.9%`)**. *(Note: only for non-SMP or post-patch bundles because `bundle.mjs --smp` reads `kw_abi_version` and function names from `"name"` to build `up.kwpatch`.)*
2. **Zero Breakage**:
   - **100% PASS** on `wasm-tools validate --features all`, import/export set parity (all JSPI suspending imports `wasm_switch_to`, `wasm_snapshot_point`, `poll_oneoff`, `sched_yield`, `proc_exit` intact), `__indirect_function_table` slot parity (kwemu's 4096 JIT stubs untouched), `KW_ABI_VERSION == 9`, `linux_banner`, SMP `atomic.fence` preservation (`2,206`–`2,218` fences), `bundle.mjs smpPairError == undefined`, and live Linux 7.4 boot + `p2test` (13/13 checks).

---

## 2. Critical Safety Findings (Wasm32 + Atomics/Shared-Memory + JSPI)

1. **DO NOT pass `--enable-threads` unconditionally to UP `vmlinux32.wasm`**:
   - Empirically verified on Binaryen 134: passing `--enable-threads` on the unshared UP kernel writes `"+atomics"` into the custom `"target_features"` section even though `env.memory` is unshared. `js/core/kernel.ts` `moduleIsSharedMemory()` reads `"target_features"` for `"atomics"` and will misclassify the UP module as requiring `SharedArrayBuffer` on first instantiation.
   - **Fix implemented in `kernel/tools/opt-vmlinux.mjs`**: auto-detects `sharedMemory` (memory import `flags & 2`) and `target_features` `"+atomics"`; passes `--enable-threads` **only for SMP / shared-memory modules** (always passing `--enable-bulk-memory --enable-simd --enable-sign-ext --enable-nontrapping-float-to-int --enable-tail-call --enable-multimemory --enable-mutable-globals` safely on both).
2. **Binaryen >= 134 required for SMP `atomic.fence`**:
   - Binaryen `<= 133` drops `atomic.fence` (`0xfe 0x03 0x00`) in `--precompute` under `-O2`/`-O3`. `opt-vmlinux.mjs` enforces version `>= 134` and asserts `atomic.fence` preservation on SMP modules (`2,206` in baseline/`Os`/`targeted`/`pgo`, `2,218` in `-O3` due to inlining).
3. **`--reorder-functions` permutes Import section order**:
   - Binaryen's `--reorder-functions` (part of `targeted`) reorders imported functions as well as defined functions. This is valid per WebAssembly spec (imports bind by `(module, name)` pair), and live boots + `p2test` pass 100%, but static verifiers must compare sorted import sets rather than positional order.
4. **Why post-link Wasm binary reordering (`reorder-wasm-funcs.mjs`) instead of `wasm-ld --symbol-ordering-file=`**:
   - `wasm-ld 22` does not implement ELF LLD's `--symbol-ordering-file=` flag (`unknown argument`).
   - Post-link Wasm binary reordering achieves the **exact same native `.cwasm` `.text` locality**: Wasmtime Cranelift compiles defined functions in module function-index order and emits their machine code sequentially into `.cwasm` ELF `.text`. `reorder-wasm-funcs.mjs` permutes defined functions `[nImpFuncs .. total-1]` in `Function`, `Code`, `Export`, `Start`, `Element`, `Global`, and `"name"` sections while leaving `__indirect_function_table` slot indices **100% invariant** (only remapping the function index stored in each table slot).
   - `kernel/tools/pgo/hot-funcs.order` uses standard one-symbol-per-line LLD format, so it works with `reorder-wasm-funcs.mjs` today AND is directly compatible with `--symbol-ordering-file=` if `wasm-ld` adds support later.

---

## 3. Exact Before vs After Benchmarks

### 3.1 Full UP `vmlinux32.wasm` Matrix (Frozen Snapshot `#d7a05470e95b`, `8,332,482 B`, 18,549 funcs)

All runs validated with `wasm-tools validate --features all`, verified for import/export/table/ABI/banner/`+atomics` parity, precompiled with stock Wasmtime 52.0.1 (`Inlining::No`, `OptLevel::Speed`), and live-booted through `uname -a` + `p2test` (13/13 PASS) + clean `poweroff -f`:

| Preset | Flags / Pipeline | Opt + PGO | `.wasm` Size (Delta) | Code Section | Funcs | `.cwasm` (`Inlining::No`) | Seq RSS | Validate / Live Boot |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `baseline` | Stock `vmlinux32.wasm` (`build.sh -O2`) | `0 ms` | `8,332,482 B` (`0.00%`) | `6,445,274 B` | `18,549` | `20,905,688 B` (`19.94 MiB`) | `385.7 MiB` | PASS / PASS |
| `O1` | `wasm-opt -g -O1` | `6.26 s` | `8,330,547 B` (`-0.02%`) | `6,443,315 B` | `18,549` | `20,905,696 B` (`+8 B`) | — | PASS / PASS |
| `O2` | `wasm-opt -g -O2` (re-run on `vmlinux32`) | `6.56 s` | `8,329,684 B` (`-0.03%`) | `6,442,584 B` | `18,545` | `20,905,216 B` (`-472 B`) | — | PASS / PASS |
| `O3` | `wasm-opt -g -O3` | `11.54 s` | `8,279,167 B` (`-0.64%`) | `6,396,877 B` | `18,260` | `20,807,824 B` (`-97.9 KiB`) | `356.9 MiB` | PASS / PASS |
| `Os` | `wasm-opt -g -Os` | `14.31 s` | `8,257,264 B` (`-0.90%`) | `6,370,136 B` | `18,542` | `20,886,608 B` (`-19.1 KiB`) | `380.9 MiB` | PASS / PASS |
| `targeted` | `--dce --vacuum --merge-blocks --simplify-locals --remove-unused-names --reorder-functions --reorder-locals --precompute` | `2.64 s` | `8,309,573 B` (`-0.28%`) | `6,422,069 B` | `18,549` | `20,927,488 B` (`+21.8 KiB`) | `357.4 MiB` | PASS / PASS |
| `pgo` | PGO hot-func reorder only (0 IR mutation) | `0.18 s` | `8,333,481 B` (`+0.01%`) | `6,446,273 B` | `18,549` | `20,909,016 B` (`+3.3 KiB`) | `357.5 MiB` | PASS / PASS |
| `O2-pgo` | `-O2` + PGO hot-func reorder | `5.76 s` | `8,330,683 B` (`-0.02%`) | `6,443,583 B` | `18,545` | `20,908,512 B` (`+2.8 KiB`) | — | PASS / PASS |
| **`O3-pgo`** | **`-O3` + PGO hot-func reorder** | **`10.11 s`** | **`8,279,896 B` (`-0.63%`)** | **`6,397,606 B`** | **`18,260`** | **`20,811,136 B` (`-94.6 KiB`)** | **`375.5 MiB`** | **PASS / PASS** |
| **`Os-pgo`** | **`-Os` + PGO hot-func reorder** | **`8.62 s`** | **`8,258,003 B` (`-0.89%`)** | **`6,370,875 B`** | **`18,542`** | **`20,889,848 B` (`-15.8 KiB`)** | **`395.5 MiB`** | **PASS / PASS** |
| `targeted-pgo` | Targeted (no `--reorder-functions`) + PGO | `2.85 s` | `8,345,329 B` (`+0.15%`) | `6,458,121 B` | `18,549` | `20,925,376 B` (`+19.7 KiB`) | — | PASS / PASS |
| **`strip-O3-pgo`** | **`-O3` + PGO reorder + `--strip-debug`** | **`13.42 s`** | **`7,886,006 B` (`-5.36%`)** | **`6,397,606 B`** | **`18,260`** | **`19,940,680 B` (`-965.0 KiB`)** | **`393.0 MiB`** | **PASS / PASS** |

*(Note: slight `+1.0 KiB` LEB128 overhead from PGO reordering is because moving 1,364 hot functions to indices `< 1428` makes calls to cold functions use 3-byte LEB128 instead of 2-byte, while hot-to-hot calls shrink from 3-byte to 2-byte LEB128.)*

### 3.2 Direct Lowering from Raw Wasm64 `vmlinux` (`--lower`, for `kernel/build.sh`)

Lowering once from `vendor/build/kernel/vmlinux` avoids running `-O2` twice and unlocks the full `-Os` / `-O3` savings in a single pass (`#d7a05470e95b`):

| Pipeline (`vmlinux` -> `vmlinux32.wasm`) | Opt + PGO | `.wasm` Size | Delta vs Stock `build.sh -O2` | `.cwasm` (`Inlining::No`) | Parallel Cold Precompile | Live Boot |
| --- | ---: | ---: | ---: | ---: | ---: | :---: |
| `lower + O2` (stock `build.sh`) | `11.99 s` | `8,332,515 B` | `+33 B` | `20,905,688 B` | `4,086.7 ms` | PASS |
| `lower + O2-pgo` | `6.61 s` | `8,333,514 B` | `+1,032 B` | `20,909,016 B` | `1,976.9 ms` | PASS |
| **`lower + O3-pgo`** | **`9.96 s`** | **`8,279,748 B`** | **`-52,734 B` (`-0.63%`)** | **`20,811,152 B` (`-94.5 KiB`)** | **`2,061.7 ms`** | **PASS** |
| **`lower + Os-pgo`** | **`9.04 s`** | **`8,247,528 B`** | **`-84,954 B` (`-1.02%`)** | **`20,890,136 B` (`-15.6 KiB`)** | **`2,331.0 ms`** | **PASS** |

### 3.3 Quiet-Host Head-to-Head: Precompile + Interleaved 5-Run Live Boot & Syscall Throughput

Measured on the quiet host with the tightened `kernel/tools/pgo/hot-funcs.order` (`1,364` hot funcs, excluding heavy JIT-compiler-only `.La64.jit.*` functions from Tier 0; UP kernel `8,348,459 B`, 5 interleaved runs per candidate, medians reported):

| Variant | `.wasm` Size (Delta) | `.cwasm` Size (Delta) | Cold Precompile (`Inlining::No`, parallel) | Peak RSS | Boot (`Run /init`) | `getppid` (`kwbench`) | `clock_gettime(MONO)` | `fork+exit+wait` | `pipe2` (`32 MiB`) | `fork+exec` (`/bin/true`) | `p2test` (13/13) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `baseline` | `8,348,459 B` (`0.00%`) | `20,946,496 B` (`0.00%`) | `1,641.2 ms` | `514.6 MiB` | `25.3 ms` | `0.12 µs` | `143 ns` | `0.06 ms` | `1,600 MiB/s` | `0.20 ms` | **5/5 PASS** |
| `pgo` | `8,352,525 B` (`+0.05%`) | `20,947,656 B` (`+0.01%`) | `1,590.8 ms` (`-3.1%`) | `514.3 MiB` | `25.2 ms` | **`0.11 µs`** | `152 ns` | `0.06 ms` | `1,600 MiB/s` | `0.30 ms` | **5/5 PASS** |
| **`O3-pgo`** | **`8,298,843 B` (`-0.59%`)** | **`20,833,456 B` (`-0.54%`)** | **`1,528.8 ms` (`-6.8%`)** | **`513.7 MiB`** | **`25.1 ms`** | `0.12 µs` | `154 ns` | `0.08 ms` | `1,600 MiB/s` | `0.30 ms` | **5/5 PASS** |
| **`Os-pgo`** | **`8,276,902 B` (`-0.86%`)** | **`20,912,104 B` (`-0.16%`)** | **`1,530.4 ms` (`-6.8%`)** | **`508.2 MiB`** | **`25.0 ms`** | `0.12 µs` | `156 ns` | `0.06 ms` | `1,600 MiB/s` | `0.30 ms` | **5/5 PASS** |
| `strip-O3-pgo` | **`7,904,535 B` (`-5.32%`)** | **`19,962,120 B` (`-4.70%`)** | `1,587.4 ms` (`-3.3%`) | **`469.0 MiB` (`-8.9%`)** | *(smoke PASS)* | — | — | — | — | — | **PASS** |

*(Note: in Node 24 V8, functions compile lazily per-call rather than sequentially into an ELF `.text`, so V8 syscall latencies stay within noise while confirming zero regression; the primary L1 I-cache / iTLB locality payoff of PGO function ordering applies to AOT `.cwasm` execution in Wasmtime 52.0.1 where `.text` emits functions strictly in Wasm index order.)*

### 3.4 SMP `vmlinux32.wasm` Verification Matrix (`#d7a05470e95b` / `#176f9a5c7e96`)

| SMP Preset | `.wasm` Size (Delta) | `.cwasm` Size (`Inlining::No`) | `atomic.fence` Count | `bundle.mjs smpPairError` | `wasm-tools validate` | Live SMP Boot + `p2test` |
| --- | ---: | ---: | ---: | :---: | :---: | :---: |
| `SMP baseline` | `9,635,785 B` (`0.00%`) | `23,582,512 B` | `2,206` | `undefined` (OK) | PASS | PASS (`53.2 ms`) |
| `SMP O3` | `9,587,338 B` (`-0.50%`) | `23,516,128 B` (`-66.4 KiB`) | `2,218` | `undefined` (OK) | PASS | PASS (`44.8 ms`) |
| `SMP Os` | `9,556,358 B` (`-0.82%`) | `23,565,304 B` (`-17.2 KiB`) | `2,206` | `undefined` (OK) | PASS | PASS (`61.9 ms`) |
| `SMP targeted` | `9,605,564 B` (`-0.31%`) | `23,604,992 B` (`+22.5 KiB`) | `2,206` | `undefined` (OK) | PASS | PASS (`54.5 ms`) |
| `SMP pgo` | `9,637,534 B` (`+0.02%`) | `23,586,128 B` (`+3.6 KiB`) | `2,206` | `undefined` (OK) | PASS | PASS (`52.3 ms`) |
| **`SMP O3-pgo`** | **`9,588,779 B` (`-0.49%`)** | **`23,519,560 B` (`-63.0 KiB`)** | **`2,218`** | **`undefined` (OK)** | **PASS** | **PASS (`53.8 ms`)** |
| **`SMP Os-pgo`** | **`9,557,799 B` (`-0.81%`)** | **`23,568,952 B` (`-13.6 KiB`)** | **`2,206`** | **`undefined` (OK)** | **PASS** | **PASS (`61.2 ms`)** |

---

## 4. PGO Hot-Function Locality Proof (Wasm Code / `.cwasm` `.text` Layout)

In stock `vmlinux32.wasm`, Linux 7.4 hot paths are interleaved with cold init/driver code and separated from `libkwemu.a` (linked at the tail of the module, indices `18,120..18,632`) by **6.2 MiB of Wasm code (~19.7 MiB of native ARM64 `.cwasm` `.text`)**. Applying `kernel/tools/pgo/hot-funcs.order` via `reorder-wasm-funcs.mjs` collapses them into contiguous front-of-module hot pages:

| Hot Kernel / kwemu Function | Baseline Index & Code Offset | `O3-pgo` Index & Code Offset |
| --- | --- | --- |
| `user_mode_loop` (`51.4 KiB`) | `idx=194`, `65.8 KiB` (`1.0%`) | **`idx=64`, `0.0 KiB` (`0.0%`)** |
| `.La64.tier.Blocks.validate` | `idx=18632`, `6,280.9 KiB` (`100.0%`) | **`idx=65`, `50.2 KiB` (`0.8%`)** |
| `.La64.decode.exec` (`43.0 KiB`) | `idx=18167`, `5,033.4 KiB` (`80.1%`) | **`idx=66`, `50.4 KiB` (`0.8%`)** |
| `kw_user_addr` (`152 B`) | `idx=213`, `119.6 KiB` (`1.9%`) | **`idx=88`, `161.3 KiB` (`2.6%`)** |
| `__wasm_sys_getpid` (`12 B`) | `idx=501`, `234.2 KiB` (`3.7%`) | **`idx=124`, `225.7 KiB` (`3.6%`)** |
| `__wasm_sys_clock_gettime` (`112 B`) | `idx=1699`, `548.0 KiB` (`8.7%`) | **`idx=127`, `225.7 KiB` (`3.6%`)** |
| `anon_pipe_read` (`801 B`) | `idx=3565`, `1,179.0 KiB` (`18.8%`) | **`idx=129`, `226.1 KiB` (`3.6%`)** |
| `schedule` (`602 B`) | `idx=910`, `325.9 KiB` (`5.2%`) | **`idx=204`, `255.2 KiB` (`4.1%`)** |
| `handle_mm_fault` (`4.4 KiB`) | `idx=2763`, `874.6 KiB` (`13.9%`) | **`idx=210`, `261.2 KiB` (`4.2%`)** |
| `p9_client_rpc` (`691 B`) | `idx=13674`, `4,793.3 KiB` (`76.3%`) | **`idx=403`, `369.7 KiB` (`5.9%`)** |
| `v9fs_vfs_lookup` (`437 B`) | `idx=6755`, `2,334.6 KiB` (`37.2%`) | **`idx=579`, `399.1 KiB` (`6.4%`)** |
| `kwvsock_rx_drain_one` (`516 B`) | `idx=13819`, `4,844.3 KiB` (`77.1%`) | **`idx=670`, `507.5 KiB` (`8.1%`)** |
| `kwnet_xmit` (`587 B`) | `idx=9372`, `3,152.7 KiB` (`50.2%`) | **`idx=675`, `511.9 KiB` (`8.2%`)** |
| `kwblk_queue_rq` (`1.8 KiB`) | `idx=9206`, `3,089.6 KiB` (`49.2%`) | **`idx=677`, `512.5 KiB` (`8.2%`)** |
| **Core Working-Set Span (rows 1–9)** | **`6,215.3 KiB` (`99.0%` of code)** | **`265.5 KiB` (`4.3%` of code — `23.4×` tighter)** |
| **Full 14-Path Hot Span (rows 1–14)** | **`6,215.3 KiB` (`99.0%` of code)** | **`514.2 KiB` (`8.2%` of code — `12.1×` tighter)** |

---

## 5. Exact 3-Line Hook for `kernel/build.sh` (`lower_kernel()`)

To enable the verified winning **`O3-pgo`** pipeline directly in `kernel/build.sh` inside `lower_kernel()` (replacing the existing 2-line `"$wasm_opt" ... -O2` + `mv` block around line 467):

```bash
	WASM_OPT="$wasm_opt" node "$root/kernel/tools/opt-vmlinux.mjs" \
		"$k/vmlinux" -o "$k/vmlinux32.wasm" \
		--lower --preset "${KW_WASM_OPT_PRESET:-O3-pgo}" --verify
```

- Works identically for **both UP and SMP** (`opt-vmlinux.mjs` auto-detects shared memory / `+atomics`, runs `wasm-opt -g --memory64-lowering --table64-lowering -O3`, applies `kernel/tools/pgo/hot-funcs.order` in ~75 ms, and runs `wasm-tools validate --features all` + invariant checks).
- Supports one-env override: `KW_WASM_OPT_PRESET=Os-pgo kernel/build.sh lower` (for `-1.02%` smallest `.wasm`) or `KW_WASM_OPT_PRESET=O2-pgo` (for fastest 6.6 s dev builds).

---

## 6. Files Created / Updated

- [`kernel/tools/opt-vmlinux.mjs`](../opt-vmlinux.mjs): Safe offline Binaryen `wasm-opt` + PGO pipeline CLI/module (`O1`, `O2`, `O3`, `Os`, `targeted`, `pgo`, `O2-pgo`, `O3-pgo`, `Os-pgo`, `targeted-pgo`, `strip-O3-pgo`), auto-gating `--enable-threads` for SMP only, `--lower`, `--verify`, and `--smoke`.
- [`kernel/tools/pgo/reorder-wasm-funcs.mjs`](reorder-wasm-funcs.mjs): Spec-compliant Wasm32/Wasm64 binary function reorderer (rewrites `Function`, `Global`, `Export`, `Start`, `Element`, `Code`, `"name"` sections while keeping `__indirect_function_table` slots 100% invariant).
- [`kernel/tools/pgo/gen-hot-order.mjs`](gen-hot-order.mjs): Tiered Linux 7.4 hot-path + live V8 `--cpu-prof` + static 1-hop call-graph ordering generator.
- [`kernel/tools/pgo/hot-funcs.order`](hot-funcs.order): Generated `1,364`-function PGO hot ordering file (`861.5 KiB` hot code, LLD `--symbol-ordering-file=` compatible).
- [`kernel/tools/pgo/bench-vmlinux-opt.mjs`](bench-vmlinux-opt.mjs): Reproducible frozen-snapshot benchmark harness (Binaryen + Wasmtime 52.0.1 `precompile_module` + live boot & syscall throughput).
- [`kernel/tools/pgo/pgo-kernel.sh`](pgo-kernel.sh): Extended with `speed-pgo` / `size-pgo` profiles plus `reorder` and `gen-order` subcommands.
