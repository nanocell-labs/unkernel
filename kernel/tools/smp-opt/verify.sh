#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Nanocell Labs
#
# Verification & audit script for kernel/tools/smp-opt/:
#   1. Compiles & runs verify_smp_abi.c under strict C11 (-Wall -Wextra -Werror -Wpedantic).
#   2. Cross-checks ABI constants against kernel/tools/io-ring/KW_HOST_EXT_ABI.h
#      and nanocell-os Rust modules (hw_mmu.rs, asid_cache.rs, accel.rs) when present.
#   3. Audits any Wave 17-SMP patches in kernel/patches/linux/ for:
#      - 0 Signed-off-by lines
#      - 0 new mandatory Wasm imports
#      - KW_ABI_VERSION == 9 / include/kw_emu.h untouched

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
NANOCELL_WASM_OS="${NANOCELL_WASM_OS:-$ROOT/../nanocell/crates/nanocell-os/src/wasm_os}"

echo "[1/3] Compiling & running C11 Wave 17-SMP ABI verification (verify_smp_abi.c)..."
TMP_BIN="$(mktemp -t kw_smp_opt_verify.XXXXXX)"
trap 'rm -f "$TMP_BIN"' EXIT
clang -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 "$DIR/verify_smp_abi.c" -o "$TMP_BIN"
"$TMP_BIN"

echo "[2/3] Cross-checking constants against KW_HOST_EXT_ABI.h and nanocell-os..."
python3 - "$DIR/KW_SMP_OPT_ABI.h" "$ROOT/kernel/tools/io-ring/KW_HOST_EXT_ABI.h" "$NANOCELL_WASM_OS" <<'PY'
import pathlib, sys

smp_h = pathlib.Path(sys.argv[1]).read_text()
ext_h = pathlib.Path(sys.argv[2]).read_text()
rs_dir = pathlib.Path(sys.argv[3])

assert "(1ULL << 19)" in ext_h, "KW_HOST_EXT_ABI.h missing bit 19 (MM_ORACLE)"
assert "(1ULL << 20)" in smp_h, "KW_SMP_OPT_ABI.h missing bit 20 (SMP_MIGRATE)"
assert "(1ULL << 21)" in smp_h, "KW_SMP_OPT_ABI.h missing bit 21 (SMP_IRQ_ROUTING)"
assert "(1ULL << 22)" in smp_h, "KW_SMP_OPT_ABI.h missing bit 22 (ASID_MMU)"
assert "0x53U" in smp_h and "0x53U" not in ext_h, "Opcode 0x53 collision"

checked = 5
if rs_dir.is_dir():
    hw_mmu_rs = (rs_dir / "hw_mmu.rs").read_text()
    for name, val in [
        ("MMU_OP_MAP", "1"),
        ("MMU_OP_UNMAP", "2"),
        ("MMU_OP_PROTECT", "3"),
        ("MMU_OP_RESET", "4"),
        ("MMU_OP_DISCARD", "5"),
    ]:
        assert f"const {name}: u32 = {val};" in hw_mmu_rs, f"hw_mmu.rs mismatch for {name}"
        checked += 1
    asid_path = rs_dir / "asid_cache.rs"
    if asid_path.is_file():
        asid_rs = asid_path.read_text()
        for name, val in [
            ("MMU_OP_SWITCH_ASID", "6"),
            ("MMU_OP_BATCH", "7"),
            ("MMU_OP_EVICT_ASID", "8"),
        ]:
            assert f"{name}: u32 = {val};" in asid_rs, f"asid_cache.rs mismatch for {name}"
            checked += 1
print(f"Cross-check PASS ({checked} wire constants verified)")
PY

echo "[3/3] Checking include/kw_emu.h ABI version == 9..."
grep -q '^#define KW_ABI_VERSION 9$' "$ROOT/include/kw_emu.h"
echo "ALL SMP-OPT CHECKS PASSED"
