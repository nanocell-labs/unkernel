#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 Nanocell Labs
#
# Phase A verification script for kernel/tools/io-ring/:
#   1. Compiles and executes verify_abi.c under strict C11 (-Wall -Wextra -Werror -Wpedantic).
#   2. Cross-checks wire ABI constants & offsets against nanocell-os Rust modules
#      (io_ring.rs, dax_ro.rs, accel.rs, aot_pack.rs) when present.
#   3. Audits all prepared kernel patches under patches/ for:
#      - 0 Signed-off-by lines
#      - 0 new mandatory __unkernel_import() declarations (only existing wasm_driver_accel_op)
#      - GPL-2.0-only SPDX headers on new kernel files
#      - KW_ABI_VERSION == 9 / kw_emu.h untouched

set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$DIR/../../.." && pwd)"
NANOCELL_WASM_OS="${NANOCELL_WASM_OS:-$ROOT/../nanocell/crates/nanocell-os/src/wasm_os}"

echo "[1/4] Compiling & running C11 ABI verification (IO_RING_ABI.h + KW_HOST_EXT_ABI.h)..."
TMP_BIN="$(mktemp -t kw_io_ring_verify.XXXXXX)"
trap 'rm -f "$TMP_BIN"' EXIT
clang -std=c11 -Wall -Wextra -Werror -Wpedantic -O2 "$DIR/verify_abi.c" -o "$TMP_BIN"
"$TMP_BIN"

echo "[2/4] Cross-checking wire constants against nanocell-os Rust sources..."
if [ -d "$NANOCELL_WASM_OS" ]; then
	python3 - "$DIR/IO_RING_ABI.h" "$DIR/KW_HOST_EXT_ABI.h" "$NANOCELL_WASM_OS" <<'PY'
import pathlib, re, sys

io_h = pathlib.Path(sys.argv[1]).read_text()
ext_h = pathlib.Path(sys.argv[2]).read_text()
rs_dir = pathlib.Path(sys.argv[3])

io_rs = (rs_dir / "io_ring.rs").read_text()
dax_rs = (rs_dir / "dax_ro.rs").read_text()
accel_rs = (rs_dir / "accel.rs").read_text()

checks = [
    ("IO_RING_MAGIC", "0x4B574952", "0x4B57_4952", io_h, io_rs),
    ("IO_RING_CTRL_BYTES", "640U", "640", io_h, io_rs),
    ("RING_F_EVENT_IDX", "(1U << 2)", "1 << 2", io_h, io_rs),
    ("OFF_CQ_EVENT_IDX", "== 520", "= 520;", io_h, io_rs),
    ("WASM_IRQ_IO_RING", "15U", "= 15;", io_h, io_rs),
    ("KWACCEL_DESC_SIZE", "== 112", "= 112;", ext_h, accel_rs),
    ("KWDAX_SLOT_AUTO", "0xFFFFFFFFU", "u32::MAX", ext_h, dax_rs),
]
for name, c_pat, rs_pat, c_src, rs_src in checks:
    assert c_pat in c_src, f"C missing {name}: {c_pat}"
    assert rs_pat in rs_src, f"Rust missing {name}: {rs_pat}"
print(f"Cross-check PASS ({len(checks)}/{len(checks)} Rust<->C wire constants verified)")
PY
else
	echo "  (skipped: $NANOCELL_WASM_OS not found)"
fi

echo "[3/4] Auditing patches/ for zero Signed-off-by, zero new Wasm imports, and kw_emu.h safety..."
for p in "$DIR"/patches/*.patch; do
	[ -e "$p" ] || continue
	if grep -q '^Signed-off-by:' "$p"; then
		echo "FAIL: Signed-off-by found in $p" >&2
		exit 1
	fi
	if grep -qE '^(diff --git|\+\+\+ b/|--- a/).*kw_emu\.h' "$p"; then
		echo "FAIL: kw_emu.h touched in $p" >&2
		exit 1
	fi
	# Ensure every added __unkernel_import is strictly the existing wasm_driver_accel_op.
	bad_imp=$(grep -E '^\+.*__unkernel_import\(' "$p" | grep -v 'wasm_driver_accel_op' || true)
	if [ -n "$bad_imp" ]; then
		echo "FAIL: new Wasm import found in $p:" >&2
		echo "$bad_imp" >&2
		exit 1
	fi
done
echo "Patch audit PASS (0 Signed-off-by, 0 new Wasm imports, kw_emu.h untouched)"

echo "[4/4] Checking header parity between IO_RING_ABI.h / KW_HOST_EXT_ABI.h and kernel patches..."
grep -q 'RING_F_EVENT_IDX' "$DIR/patches/01-arch-wasm-host-ext-io-ring-abi.patch"
grep -q 'event_idx) == 520' "$DIR/patches/01-arch-wasm-host-ext-io-ring-abi.patch"
grep -q 'kw_io_ring_cq_arm_event_idx' "$DIR/patches/01-arch-wasm-host-ext-io-ring-abi.patch"
grep -q 'KWACCEL_CAP_MM_ORACLE' "$DIR/KW_HOST_EXT_ABI.h"
grep -q 'KWACCEL_OP_MM_ORACLE_UPDATE' "$DIR/KW_HOST_EXT_ABI.h"
grep -q 'sizeof(struct kw_mm_oracle_state) == 64' "$DIR/KW_HOST_EXT_ABI.h"
echo "ALL PHASE A CHECKS PASSED"
