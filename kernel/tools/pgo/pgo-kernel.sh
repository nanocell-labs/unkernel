#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
#
# Post-link optimization, AutoFDO/PGO, ThinLTO, and benchmark helper for
# arch/wasm vmlinux -> vmlinux32.wasm (Linux 7.4, clang-22 + wasm-ld + Binaryen >= 134).
#
# Usage:
#   kernel/tools/pgo/pgo-kernel.sh lower <vmlinux> <out.wasm> [--profile stock|speed|reorder|size|strip|speed-pgo|size-pgo] [--verify]
#   kernel/tools/pgo/pgo-kernel.sh reorder <in.wasm> <out.wasm> [hot-funcs.order]
#   kernel/tools/pgo/pgo-kernel.sh gen-order <vmlinux32.wasm> [out.order]
#   kernel/tools/pgo/pgo-kernel.sh kbuild-flags <thinlto|autofdo|ir-pgo-gen|ir-pgo-use> [profile-path]
#   kernel/tools/pgo/pgo-kernel.sh autofdo-template [out.afdo]
#   kernel/tools/pgo/pgo-kernel.sh bench <vmlinux> [--cwasm-bench <path>]

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

usage() {
	sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

find_wasm_opt() {
	local w ver
	for w in "${WASM_OPT:-}" /opt/homebrew/bin/wasm-opt "$(command -v wasm-opt || true)"; do
		[ -n "$w" ] && [ -x "$w" ] || continue
		ver="$("$w" --version 2>/dev/null | sed -n 's/.*version \([0-9][0-9]*\).*/\1/p')"
		# Binaryen <= 133 drops atomic.fence under -O2 (--precompute), breaking SMP barriers.
		if [ "${ver:-0}" -ge 134 ] && [[ "$("$w" --help 2>/dev/null)" == *--table64-lowering* ]]; then
			echo "$w"
			return 0
		fi
	done
	echo "error: need Binaryen wasm-opt >= 134 with --table64-lowering (set WASM_OPT)" >&2
	return 1
}

profile_flags() {
	local profile="$1"
	case "$profile" in
	stock)
		# Matches kernel/build.sh lower_kernel(): fast build (~5 s), preserves name section.
		printf '%s\n' -g --memory64-lowering --table64-lowering -O2
		;;
	speed)
		# Deeper Binaryen inlining & CFG simplification (~12 s); ~67 KiB smaller than -O2.
		printf '%s\n' -g --memory64-lowering --table64-lowering -O3
		;;
	reorder)
		# -O2 + static call-graph function/global clustering (replacement for missing
		# wasm-ld --symbol-ordering-file).
		printf '%s\n' -g --memory64-lowering --table64-lowering -O2 --reorder-functions --reorder-globals
		;;
	speed-reorder)
		# -O3 + function/global clustering (~73 s); smallest/tightest code section with names.
		printf '%s\n' -g --memory64-lowering --table64-lowering -O3 --reorder-functions --reorder-globals
		;;
	size)
		# Size-oriented lowering while keeping function names for traps/profiling.
		printf '%s\n' -g --memory64-lowering --table64-lowering -Os
		;;
	strip)
		# Release/production image: -O3 without custom "name" section (-454 KiB on wire).
		printf '%s\n' --memory64-lowering --table64-lowering --strip-debug -O3
		;;
	speed-pgo)
		# -O3 lowering; caller applies PGO hot-function reordering via reorder-wasm-funcs.mjs.
		printf '%s\n' -g --memory64-lowering --table64-lowering -O3
		;;
	size-pgo)
		# -Os lowering; caller applies PGO hot-function reordering via reorder-wasm-funcs.mjs.
		printf '%s\n' -g --memory64-lowering --table64-lowering -Os
		;;
	*)
		echo "error: unknown profile '$profile' (use: stock, speed, reorder, speed-reorder, size, strip, speed-pgo, size-pgo)" >&2
		return 2
		;;
	esac
}

verify_module() {
	local orig="$1" opt="$2"
	if ! command -v wasm-tools >/dev/null 2>&1; then
		echo "warning: wasm-tools not on PATH; skipping structural verification" >&2
		return 0
	fi
	wasm-tools validate --features=all "$opt"
	# Verify import/export counts match (JSPI suspending imports and kernel exports intact).
	local orig_imp opt_imp orig_exp opt_exp
	orig_imp="$(wasm-tools objdump "$orig" | awk '/^  imports/{print $(NF-1)}')"
	opt_imp="$(wasm-tools objdump "$opt" | awk '/^  imports/{print $(NF-1)}')"
	orig_exp="$(wasm-tools objdump "$orig" | awk '/^  exports/{print $(NF-1)}')"
	opt_exp="$(wasm-tools objdump "$opt" | awk '/^  exports/{print $(NF-1)}')"
	if [ "$orig_imp" != "$opt_imp" ] || [ "$orig_exp" != "$opt_exp" ]; then
		echo "error: import/export count drift: orig=${orig_imp}/${orig_exp} opt=${opt_imp}/${opt_exp}" >&2
		return 1
	fi
	echo "verified: $opt (valid wasm, imports=$opt_imp, exports=$opt_exp)"
}

cmd_lower() {
	[ $# -ge 2 ] || usage
	local src="$1" dst="$2" profile="speed" verify=0
	shift 2
	while [ $# -gt 0 ]; do
		case "$1" in
		--profile) profile="${2:?}"; shift 2 ;;
		--verify) verify=1; shift ;;
		*) echo "error: unknown option '$1'" >&2; usage ;;
		esac
	done
	[ -f "$src" ] || { echo "error: missing input $src" >&2; exit 1; }

	local wasm_opt flags=()
	wasm_opt="$(find_wasm_opt)"
	while IFS= read -r f; do
		flags+=("$f")
	done < <(profile_flags "$profile")

	local tmp="${dst}.tmp.$$"
	trap 'rm -f "$tmp"' EXIT
	"$wasm_opt" "$src" "${flags[@]}" -o "$tmp"
	if [ "$profile" = speed-pgo ] || [ "$profile" = size-pgo ]; then
		node "$SCRIPT_DIR/reorder-wasm-funcs.mjs" "$tmp" "$SCRIPT_DIR/hot-funcs.order" -o "$tmp"
	fi
	if [ "$verify" = 1 ]; then
		verify_module "$src" "$tmp"
	fi
	mv "$tmp" "$dst"
	trap - EXIT
	echo "lowered ($profile): $dst ($(wc -c < "$dst" | tr -d ' ') bytes)"
}

cmd_reorder() {
	[ $# -ge 2 ] || usage
	local src="$1" dst="$2" order="${3:-$SCRIPT_DIR/hot-funcs.order}"
	node "$SCRIPT_DIR/reorder-wasm-funcs.mjs" "$src" "$order" -o "$dst"
}

cmd_gen_order() {
	[ $# -ge 1 ] || usage
	local src="$1" out="${2:-$SCRIPT_DIR/hot-funcs.order}"
	node "$SCRIPT_DIR/gen-hot-order.mjs" "$src" -o "$out"
}

cmd_kbuild_flags() {
	local mode="${1:-}" prof="${2:-}"
	case "$mode" in
	thinlto)
		# Verified against clang-22.1.8 (--target=wasm64-unknown-unknown) + patched wasm-ld.
		# Note: wasm-ld requires --mllvm=<arg> (not single-dash -mllvm), and rejects
		# ELF-only flags (--lto-whole-program-visibility, --symbol-ordering-file, -plugin-opt).
		cat <<'EOF'
export KCFLAGS="-flto=thin -fsplit-lto-unit -fvisibility=hidden"
export KBUILD_LDFLAGS="--lto-O3 --lto-CGO3 --thinlto-jobs=$(nproc) --mllvm=-import-instr-limit=25"
EOF
		;;
	autofdo)
		[ -n "$prof" ] || { echo "error: autofdo requires <profile.afdo>" >&2; exit 2; }
		# Verified on clang-22.1.8 wasm64. Omits -fsplit-machine-functions (unsupported on
		# wasm64-unknown-unknown) and --lto-sample-profile (unsupported by wasm-ld).
		cat <<EOF
export KCFLAGS="-fprofile-sample-use=${prof} -gmlt -fdebug-info-for-profiling -mllvm -enable-fs-discriminator=true -mllvm -improved-fs-discriminator=true -fno-sample-profile-use-profi"
EOF
		;;
	ir-pgo-gen)
		# Emits .L__profc_* counters; requires a freestanding kernel runtime shim providing
		# __llvm_profile_runtime and exporting raw .profraw counters for llvm-profdata merge.
		cat <<'EOF'
export KCFLAGS="-fprofile-generate"
EOF
		;;
	ir-pgo-use)
		[ -n "$prof" ] || { echo "error: ir-pgo-use requires <profile.profdata>" >&2; exit 2; }
		cat <<EOF
export KCFLAGS="-fprofile-use=${prof} -Wno-profile-instr-unprofiled -Wno-profile-instr-out-of-date"
EOF
		;;
	*)
		echo "error: unknown mode '$mode' (use: thinlto, autofdo, ir-pgo-gen, ir-pgo-use)" >&2
		exit 2
		;;
	esac
}

cmd_autofdo_template() {
	local out="${1:-/dev/stdout}"
	# Starter AutoFDO sample profile emphasizing the hot Linux VFS / uaccess / 9P /
	# kwemu syscall paths identified in warm ls -laR telemetry (28.48 ms wall vs 0.54 ms 9P).
	# Merge or replace with real perf/samply-converted kernel samples for production PGO.
	cat <<'EOF' > "$out"
user_mode_loop:500000:5000
 0: 500000
kw_user_addr:400000:40000
 0: 400000
strncpy_from_user:300000:30000
 0: 300000
raw_copy_from_user:200000:20000
 0: 200000
raw_copy_to_user:250000:25000
 0: 250000
filldir64:200000:20000
 0: 200000
link_path_walk:250000:25000
 0: 250000
lookup_fast:250000:25000
 0: 250000
__d_lookup:250000:25000
 0: 250000
d_lookup:150000:15000
 0: 150000
v9fs_vfs_lookup:100000:10000
 0: 100000
v9fs_vfs_getattr_dotl:100000:10000
 0: 100000
p9_fd_request:80000:8000
 0: 80000
p9_client_rpc:80000:8000
 0: 80000
EOF
	[ "$out" = /dev/stdout ] || echo "wrote starter AutoFDO profile: $out" >&2
}

cmd_bench() {
	[ $# -ge 1 ] || usage
	local src="$1" cwasm_bench=""
	shift
	while [ $# -gt 0 ]; do
		case "$1" in
		--cwasm-bench) cwasm_bench="${2:?}"; shift 2 ;;
		*) echo "error: unknown option '$1'" >&2; usage ;;
		esac
	done
	[ -f "$src" ] || { echo "error: missing input $src" >&2; exit 1; }

	local wasm_opt tmpdir
	wasm_opt="$(find_wasm_opt)"
	tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/unkernel-pgo-bench-XXXXXX")"
	trap 'rm -rf "$tmpdir"' EXIT

	printf '%-16s | %7s | %10s | %10s | %6s | %s\n' "Profile" "Opt(s)" "Total B" "Code B" "Funcs" "Valid"
	printf '%s\n' "------------------------------------------------------------------------"
	local p out t0 t1 dt sz code_b funcs valid files=()
	for p in stock speed reorder size strip; do
		out="$tmpdir/vmlinux32_${p}.wasm"
		local flags=()
		while IFS= read -r f; do flags+=("$f"); done < <(profile_flags "$p")
		t0="$(python3 -c 'import time; print(time.perf_counter())')"
		"$wasm_opt" "$src" "${flags[@]}" -o "$out"
		t1="$(python3 -c 'import time; print(time.perf_counter())')"
		dt="$(python3 -c "print(f'{$t1 - $t0:.2f}')")"
		sz="$(wc -c < "$out" | tr -d ' ')"
		if command -v wasm-tools >/dev/null 2>&1; then
			code_b="$(wasm-tools objdump "$out" | awk '/^  code/{print $5}')"
			funcs="$(wasm-tools objdump "$out" | awk '/^  functions/{print $(NF-1)}')"
			if wasm-tools validate --features=all "$out" 2>/dev/null; then valid="ok"; else valid="FAIL"; fi
		else
			code_b="-"; funcs="-"; valid="-"
		fi
		printf '%-16s | %7s | %10s | %10s | %6s | %s\n' "$p" "$dt" "$sz" "$code_b" "$funcs" "$valid"
		files+=("$out")
	done

	if [ -n "$cwasm_bench" ] && [ -x "$cwasm_bench" ]; then
		echo ""
		"$cwasm_bench" "${files[@]}"
	fi
}

[ $# -ge 1 ] || usage
cmd="$1"
shift
case "$cmd" in
lower|opt) cmd_lower "$@" ;;
reorder) cmd_reorder "$@" ;;
gen-order) cmd_gen_order "$@" ;;
kbuild-flags) cmd_kbuild_flags "$@" ;;
autofdo-template) cmd_autofdo_template "$@" ;;
bench) cmd_bench "$@" ;;
-h|--help|help) usage ;;
*) usage ;;
esac
