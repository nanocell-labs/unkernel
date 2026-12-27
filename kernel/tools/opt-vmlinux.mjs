#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
//
// Offline Binaryen `wasm-opt` + PGO hot-function reordering pipeline for Linux 7.4
// `vmlinux32.wasm` (and raw wasm64 `vmlinux` with `--lower`), safe for both UP and
// SMP kernels (Wasm32 + atomics/shared-memory + JSPI suspending imports + kwemu
// indirect function table).
//
// Presets:
//   O1                  -O1
//   O2                  -O2 (matches kernel/build.sh post-lowering default)
//   O3                  -O3
//   Os                  -Os
//   targeted            --dce --vacuum --merge-blocks --simplify-locals
//                       --remove-unused-names --reorder-functions --reorder-locals --precompute
//   targeted-no-reorder Same targeted passes without Binaryen's static --reorder-functions
//   pgo                 PGO hot-function binary reordering only (zero IR mutation)
//   O2-pgo              -O2 + PGO hot-function reordering (recommended balanced default)
//   O3-pgo              -O3 + PGO hot-function reordering
//   Os-pgo              -Os + PGO hot-function reordering (smallest code + hot locality)
//   targeted-pgo        targeted-no-reorder + PGO hot-function reordering
//   strip-O3-pgo        -O3 + PGO reorder + --strip-debug (release/non-SMP tiny image)
//
// Usage:
//   node kernel/tools/opt-vmlinux.mjs <in.wasm> -o <out.wasm> \
//        [--preset O2-pgo] [--lower] [--order kernel/tools/pgo/hot-funcs.order] \
//        [--strip-debug] [--verify] [--smoke] [--force-threads] [--json]

import { readFileSync, writeFileSync, renameSync, unlinkSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { parseModuleInfo, reorderWasmFunctions, loadOrderFile } from "./pgo/reorder-wasm-funcs.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");
const DEFAULT_ORDER = join(__dirname, "pgo/hot-funcs.order");

// Feature flags safe for Wasm32 + JSPI + kwemu.
// Note: `--enable-threads` is added automatically for SMP/shared-memory modules and
// omitted for UP unshared modules unless `--force-threads` is given, because Binaryen
// writes `+atomics` into the custom `target_features` section when `--enable-threads`
// is set, which causes `js/core/kernel.ts` `moduleIsSharedMemory()` to misclassify UP.
export const BASE_FEATURE_FLAGS = [
	"--enable-bulk-memory",
	"--enable-simd",
	"--enable-sign-ext",
	"--enable-nontrapping-float-to-int",
	"--enable-tail-call",
	"--enable-multimemory",
	"--enable-mutable-globals",
];

export const TARGETED_PASSES_NO_REORDER = [
	"--dce",
	"--vacuum",
	"--merge-blocks",
	"--simplify-locals",
	"--remove-unused-names",
	"--reorder-locals",
	"--precompute",
];

export const TARGETED_PASSES = [
	"--dce",
	"--vacuum",
	"--merge-blocks",
	"--simplify-locals",
	"--remove-unused-names",
	"--reorder-functions",
	"--reorder-locals",
	"--precompute",
];

// Cap Binaryen's single-caller inlining (default -1 = unlimited!) so wasm-opt -O2/-O3
// never re-inlines large noinline/__cold helpers or kw_run (7.5 KiB) back into
// user_mode_loop (which previously bloated user_mode_loop to 54 KiB / 72 locals and
// .La64.jit.emit.emitOp to 265 KiB, causing Cranelift register spills and I-Cache thrash).
export const BOUNDED_INLINE_FLAGS = ["--one-caller-inline-max-function-size=150"];

export const PRESETS = {
	O1: { wasmOpt: ["-O1"], pgo: false, strip: false },
	O2: { wasmOpt: ["-O2", ...BOUNDED_INLINE_FLAGS], pgo: false, strip: false },
	O3: { wasmOpt: ["-O3", ...BOUNDED_INLINE_FLAGS], pgo: false, strip: false },
	Os: { wasmOpt: ["-Os"], pgo: false, strip: false },
	targeted: { wasmOpt: TARGETED_PASSES, pgo: false, strip: false },
	"targeted-no-reorder": { wasmOpt: TARGETED_PASSES_NO_REORDER, pgo: false, strip: false },
	pgo: { wasmOpt: null, pgo: true, strip: false },
	"O2-pgo": { wasmOpt: ["-O2", ...BOUNDED_INLINE_FLAGS], pgo: true, strip: false },
	"O3-pgo": { wasmOpt: ["-O3", ...BOUNDED_INLINE_FLAGS], pgo: true, strip: false },
	"Os-pgo": { wasmOpt: ["-Os"], pgo: true, strip: false },
	"targeted-pgo": { wasmOpt: TARGETED_PASSES_NO_REORDER, pgo: true, strip: false },
	"strip-O3-pgo": { wasmOpt: ["-O3", ...BOUNDED_INLINE_FLAGS], pgo: true, strip: true },
	"strip-Os-pgo": { wasmOpt: ["-Os"], pgo: true, strip: true },
};

export function findWasmOpt() {
	const candidates = [
		process.env.WASM_OPT,
		"/opt/homebrew/bin/wasm-opt",
		join(REPO_ROOT, "vendor/toolchain/binaryen/bin/wasm-opt"),
		"wasm-opt",
	].filter(Boolean);
	for (const bin of candidates) {
		if (bin.includes("/") && !existsSync(bin)) continue;
		const r = spawnSync(bin, ["--version"], { encoding: "utf8" });
		if (r.status !== 0) continue;
		const out = (r.stdout || "") + (r.stderr || "");
		const m = out.match(/version\s+(\d+)/);
		const ver = m ? Number(m[1]) : 0;
		// Binaryen <= 133 drops atomic.fence under -O2 (--precompute), breaking SMP barriers.
		if (ver >= 134) return { bin, version: ver, versionStr: out.trim() };
	}
	throw new Error("need Binaryen wasm-opt >= 134 (set WASM_OPT or install /opt/homebrew/bin/wasm-opt)");
}

function readUleb(w, s) {
	let v = 0, m = 1, c;
	do { c = w[s.p++]; v += (c & 0x7f) * m; m *= 128; } while (c & 0x80);
	return v;
}

function readStr(w, s) {
	const n = readUleb(w, s);
	const out = Buffer.from(w.buffer, w.byteOffset + s.p, n).toString("utf8");
	s.p += n;
	return out;
}

/** Inspect key structural invariants of a kernel Wasm module. */
export function inspectKernelModule(w) {
	const info = parseModuleInfo(w);
	let sharedMemory = false;
	let memory64 = false;
	const imports = [];
	const exports = [];
	let elemItems = 0;
	let codeBytes = 0;
	let dataBytes = 0;
	let nameBytes = 0;
	let targetFeatures = null;
	let abi = null;
	let atomicFenceCount = 0;

	for (const sec of info.secs) {
		const s = { p: sec.payloadStart };
		if (sec.id === 2) {
			const n = readUleb(w, s);
			for (let i = 0; i < n; i++) {
				const mod = readStr(w, s);
				const nm = readStr(w, s);
				const kind = w[s.p++];
				imports.push(`${mod}.${nm}:${kind}`);
				if (kind === 0) readUleb(w, s);
				else if (kind === 1) { s.p++; const fl = readUleb(w, s); readUleb(w, s); if (fl & 1) readUleb(w, s); }
				else if (kind === 2) {
					const fl = readUleb(w, s);
					readUleb(w, s);
					if (fl & 1) readUleb(w, s);
					if (fl & 2) sharedMemory = true;
					if (fl & 4) memory64 = true;
				} else if (kind === 3) s.p += 2;
				else if (kind === 4) { s.p++; readUleb(w, s); }
			}
		} else if (sec.id === 7) {
			const n = readUleb(w, s);
			for (let i = 0; i < n; i++) {
				const nm = readStr(w, s);
				const kind = w[s.p++];
				readUleb(w, s);
				exports.push(`${nm}:${kind}`);
			}
		} else if (sec.id === 9) {
			const n = readUleb(w, s);
			for (let i = 0; i < n; i++) {
				const flags = readUleb(w, s);
				if (flags === 2 || flags === 6) readUleb(w, s);
				if (flags === 0 || flags === 2 || flags === 4 || flags === 6) {
					while (w[s.p++] !== 0x0b && s.p < sec.end) {}
				}
				if (flags === 1 || flags === 2 || flags === 3 || flags === 5 || flags === 6 || flags === 7) s.p++;
				const cnt = readUleb(w, s);
				elemItems += cnt;
				if (flags <= 3) {
					for (let k = 0; k < cnt; k++) readUleb(w, s);
				} else {
					for (let k = 0; k < cnt; k++) { while (w[s.p++] !== 0x0b && s.p < sec.end) {} }
				}
			}
		} else if (sec.id === 10) {
			codeBytes = sec.end - sec.payloadStart;
		} else if (sec.id === 11) {
			dataBytes = sec.end - sec.payloadStart;
		} else if (sec.id === 0 && sec.customName === "name") {
			nameBytes = sec.end - sec.payloadStart;
		} else if (sec.id === 0 && sec.customName === "target_features") {
			readStr(w, s);
			const n = readUleb(w, s);
			targetFeatures = [];
			for (let i = 0; i < n; i++) {
				const prefix = String.fromCharCode(w[s.p++]);
				targetFeatures.push(prefix + readStr(w, s));
			}
		}
	}

	// Check kw_abi_version() constant when name section is present
	for (const [idx, nm] of info.funcNames) {
		if (nm === "kw_abi_version" && idx >= info.nImpFuncs) {
			const [bStart] = info.bodies[idx - info.nImpFuncs];
			const s = { p: bStart };
			if (readUleb(w, s) === 0 && w[s.p++] === 0x41) {
				const v = readUleb(w, s);
				if (w[s.p] === 0x0b && v < 64) abi = v;
			}
			break;
		}
	}

	// Count 0xfe 0x03 0x00 (atomic.fence) patterns via wasm-tools or exact opcode walk when shared
	if (sharedMemory) {
		// Quick scan inside code bodies (exact count verified by wasm-tools when available)
		for (const [bStart, bEnd] of info.bodies) {
			for (let i = bStart; i + 2 < bEnd; i++) {
				if (w[i] === 0xfe && w[i + 1] === 0x03 && w[i + 2] === 0x00) atomicFenceCount++;
			}
		}
	}

	const buf = Buffer.from(w.buffer, w.byteOffset, w.length);
	let i = -1, banner = "";
	while ((i = buf.indexOf("Linux version ", i + 1)) >= 0) {
		if (buf[i + 14] < 0x30 || buf[i + 14] > 0x39) continue;
		let e = i;
		while (e < buf.length && buf[e] !== 0 && buf[e] !== 0x0a) e++;
		banner = buf.subarray(i, e).toString("latin1");
	}

	return {
		totalBytes: w.length,
		codeBytes,
		dataBytes,
		nameBytes,
		nImpFuncs: info.nImpFuncs,
		nDefFuncs: info.nDefFuncs,
		imports,
		exports,
		elemItems,
		sharedMemory,
		memory64,
		hasAtomicsFeature: Array.isArray(targetFeatures) && targetFeatures.includes("+atomics"),
		targetFeatures,
		abi,
		banner,
		atomicFenceCount,
	};
}

export function verifyOptimized(origPath, optPath, { allowStrip = false, allowAtomicsDrift = false } = {}) {
	// 1. wasm-tools validate --features all
	const val = spawnSync("wasm-tools", ["validate", "--features", "all", optPath], { encoding: "utf8" });
	if (val.status !== 0) {
		throw new Error(`wasm-tools validate failed for ${optPath}:\n${val.stderr || val.stdout}`);
	}

	const origMeta = inspectKernelModule(readFileSync(origPath));
	const optMeta = inspectKernelModule(readFileSync(optPath));

	// 2. Import/export exact set parity (critical for JSPI suspending imports & host contract;
	// sorted because Binaryen --reorder-functions may permute import section order without
	// changing the (module, name, kind) host ABI).
	const origImpSorted = [...origMeta.imports].sort().join(",");
	const optImpSorted = [...optMeta.imports].sort().join(",");
	if (origImpSorted !== optImpSorted) {
		throw new Error(`import mismatch: orig=${origMeta.imports.length} opt=${optMeta.imports.length}`);
	}
	const origExpSorted = [...origMeta.exports].sort().join(",");
	const optExpSorted = [...optMeta.exports].sort().join(",");
	if (origExpSorted !== optExpSorted) {
		throw new Error(`export mismatch: orig=${origMeta.exports.length} opt=${optMeta.exports.length}`);
	}
	// 3. Indirect function table slot count parity (critical for C fn pointers & kwemu 4096 JIT stubs)
	if (origMeta.elemItems !== optMeta.elemItems) {
		throw new Error(`indirect table elem count drift: orig=${origMeta.elemItems} opt=${optMeta.elemItems}`);
	}
	// 4. Shared memory & target_features +atomics parity
	if (origMeta.sharedMemory !== optMeta.sharedMemory) {
		throw new Error(`sharedMemory drift: orig=${origMeta.sharedMemory} opt=${optMeta.sharedMemory}`);
	}
	if (!allowAtomicsDrift && origMeta.hasAtomicsFeature !== optMeta.hasAtomicsFeature) {
		throw new Error(`target_features +atomics drift: orig=${origMeta.hasAtomicsFeature} opt=${optMeta.hasAtomicsFeature}`);
	}
	// 5. Linux banner & KW_ABI_VERSION
	if (origMeta.banner !== optMeta.banner) {
		throw new Error(`linux_banner mismatch`);
	}
	if (!allowStrip && origMeta.abi !== null && optMeta.abi !== origMeta.abi) {
		throw new Error(`kw_abi_version drift: orig=${origMeta.abi} opt=${optMeta.abi}`);
	}
	// 6. SMP atomic.fence preservation
	if (origMeta.sharedMemory && origMeta.atomicFenceCount > 0 && optMeta.atomicFenceCount === 0) {
		throw new Error(`all atomic.fence instructions were dropped on SMP module!`);
	}
	return { origMeta, optMeta };
}

export function smokeBoot(wasmPath, { smp = false, initrd = join(REPO_ROOT, "vendor/build/initramfs/base-test.cpio"), timeoutSec = 25 } = {}) {
	const args = [
		join(REPO_ROOT, "js/cli.ts"),
		"--kernel", wasmPath,
		"--initrd", initrd,
		"--append", "console=hvc0 rdinit=/init",
		"--distro", "none",
		"--timeout", String(timeoutSec),
		"--input", "uname -a\n/usr/bin/p2test\npoweroff -f\n",
	];
	if (smp) args.push("--cpus", "2");
	const t0 = performance.now();
	const r = spawnSync(process.execPath, args, { encoding: "utf8", cwd: REPO_ROOT });
	const wallMs = performance.now() - t0;
	const out = (r.stdout || "") + (r.stderr || "");
	const okUname = /Linux unkernel 7\.4\.0\+/.test(out);
	const okP2 = /p2test: 0 failure\(s\)/.test(out);
	const okHalt = r.status === 0 && /Power down/.test(out);
	const bootMatch = out.match(/\[\s*([0-9.]+)\]\s+Run \/init as init process/);
	const kernelBootMs = bootMatch ? Number(bootMatch[1]) * 1000 : null;
	if (!okUname || !okP2 || !okHalt) {
		throw new Error(`smoke boot FAILED (status=${r.status}, uname=${okUname}, p2test=${okP2}, halt=${okHalt}):\n${out.slice(-1500)}`);
	}
	return { wallMs: Number(wallMs.toFixed(1)), kernelBootMs: kernelBootMs !== null ? Number(kernelBootMs.toFixed(1)) : null };
}

export function optimizeVmlinux(inPath, outPath, {
	preset = "O2-pgo",
	lower = false,
	orderPath = DEFAULT_ORDER,
	stripDebug = false,
	forceThreads = false,
	verify = false,
	smoke = false,
} = {}) {
	const spec = PRESETS[preset];
	if (!spec) {
		throw new Error(`unknown preset '${preset}' (valid: ${Object.keys(PRESETS).join(", ")})`);
	}
	const inBytes = readFileSync(inPath);
	const inMeta = inspectKernelModule(inBytes);
	const doStrip = stripDebug || spec.strip;
	const workDir = mkdtempSync(join(tmpdir(), "opt-vmlinux-"));
	let currentPath = inPath;
	let wasmOptInfo = null;
	let wasmOptCmd = null;
	let wasmOptMs = 0;
	let pgoMs = 0;
	let pgoStats = null;

	try {
		// Step 1: Binaryen wasm-opt (if preset runs wasm-opt or --lower requested)
		if (spec.wasmOpt || lower) {
			wasmOptInfo = findWasmOpt();
			const flags = [];
			// Keep name section during optimization so PGO reordering can match symbol names!
			if (!doStrip || spec.pgo) flags.push("-g");
			else flags.push("--strip-debug");

			if (lower) flags.push("--memory64-lowering", "--table64-lowering");

			if (inMeta.sharedMemory || inMeta.hasAtomicsFeature || forceThreads) {
				flags.push("--enable-threads");
			}
			flags.push(...BASE_FEATURE_FLAGS);
			if (spec.wasmOpt) flags.push(...spec.wasmOpt);

			const step1Out = join(workDir, "step1.wasm");
			wasmOptCmd = [wasmOptInfo.bin, currentPath, ...flags, "-o", step1Out];
			const t0 = performance.now();
			const r = spawnSync(wasmOptInfo.bin, [currentPath, ...flags, "-o", step1Out], { encoding: "utf8" });
			wasmOptMs = performance.now() - t0;
			if (r.status !== 0) {
				throw new Error(`wasm-opt failed (exit ${r.status}):\n${r.stderr || r.stdout}`);
			}
			currentPath = step1Out;
		}

		// Step 2: PGO hot-function binary reordering (must run while "name" section is present)
		if (spec.pgo) {
			if (!existsSync(orderPath)) {
				throw new Error(`missing PGO order file: ${orderPath}`);
			}
			const order = loadOrderFile(orderPath);
			const t0 = performance.now();
			const { bytes, stats } = reorderWasmFunctions(readFileSync(currentPath), order, { coldTail: true });
			pgoMs = performance.now() - t0;
			pgoStats = stats;
			const step2Out = join(workDir, "step2-pgo.wasm");
			writeFileSync(step2Out, bytes);
			currentPath = step2Out;
		}

		// Step 3: Optional post-PGO strip-debug (if both PGO and strip were requested)
		if (doStrip && spec.pgo) {
			wasmOptInfo ??= findWasmOpt();
			const stripFlags = ["--strip-debug"];
			if (inMeta.sharedMemory || inMeta.hasAtomicsFeature || forceThreads) {
				stripFlags.push("--enable-threads");
			}
			stripFlags.push(...BASE_FEATURE_FLAGS);
			const step3Out = join(workDir, "step3-strip.wasm");
			const t0 = performance.now();
			const r = spawnSync(wasmOptInfo.bin, [currentPath, ...stripFlags, "-o", step3Out], { encoding: "utf8" });
			wasmOptMs += performance.now() - t0;
			if (r.status !== 0) {
				throw new Error(`wasm-opt --strip-debug failed:\n${r.stderr || r.stdout}`);
			}
			currentPath = step3Out;
		}

		// Atomic write to outPath
		const finalBytes = readFileSync(currentPath);
		const tmpOut = outPath + `.tmp.${process.pid}`;
		writeFileSync(tmpOut, finalBytes);
		renameSync(tmpOut, outPath);

		let verifyResult = null;
		if (verify) {
			verifyResult = verifyOptimized(inPath, outPath, {
				allowStrip: doStrip,
				allowAtomicsDrift: forceThreads && !inMeta.hasAtomicsFeature,
			});
		}

		let smokeResult = null;
		if (smoke) {
			smokeResult = smokeBoot(outPath, { smp: inMeta.sharedMemory });
		}

		const outMeta = verifyResult ? verifyResult.optMeta : inspectKernelModule(finalBytes);
		return {
			preset,
			input: inPath,
			output: outPath,
			sharedMemory: inMeta.sharedMemory,
			wasmOptVersion: wasmOptInfo?.versionStr ?? null,
			wasmOptMs: Number(wasmOptMs.toFixed(1)),
			pgoMs: Number(pgoMs.toFixed(1)),
			before: {
				bytes: inMeta.totalBytes,
				codeBytes: inMeta.codeBytes,
				funcs: inMeta.nDefFuncs,
				elemItems: inMeta.elemItems,
			},
			after: {
				bytes: outMeta.totalBytes,
				codeBytes: outMeta.codeBytes,
				funcs: outMeta.nDefFuncs,
				elemItems: outMeta.elemItems,
			},
			deltaBytes: outMeta.totalBytes - inMeta.totalBytes,
			deltaPct: Number(((100 * (outMeta.totalBytes - inMeta.totalBytes)) / inMeta.totalBytes).toFixed(3)),
			pgoStats,
			verified: verify,
			smokeResult,
			wasmOptFlags: wasmOptCmd ? wasmOptCmd.slice(2, -2) : [],
		};
	} finally {
		rmSync(workDir, { recursive: true, force: true });
	}
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const args = process.argv.slice(2);
	let outPath = null;
	let preset = "O2-pgo";
	let lower = false;
	let orderPath = DEFAULT_ORDER;
	let stripDebug = false;
	let forceThreads = false;
	let verify = false;
	let smoke = false;
	let json = false;
	const pos = [];

	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "-o" || a === "--output") outPath = args[++i];
		else if (a === "--preset" || a === "-p") preset = args[++i];
		else if (a === "--lower") lower = true;
		else if (a === "--order") orderPath = args[++i];
		else if (a === "--strip-debug") stripDebug = true;
		else if (a === "--force-threads") forceThreads = true;
		else if (a === "--verify") verify = true;
		else if (a === "--smoke") smoke = true;
		else if (a === "--json") json = true;
		else if (a === "--list-presets") {
			console.log(Object.keys(PRESETS).join("\n"));
			process.exit(0);
		} else if (a === "-h" || a === "--help") {
			console.log(
				"Usage: opt-vmlinux.mjs <in.wasm> -o <out.wasm> [--preset NAME] [--lower] " +
				"[--order FILE] [--strip-debug] [--force-threads] [--verify] [--smoke] [--json]\n" +
				`Presets: ${Object.keys(PRESETS).join(", ")}`
			);
			process.exit(0);
		} else pos.push(a);
	}

	if (pos.length !== 1 || !outPath) {
		console.error("Usage: opt-vmlinux.mjs <in.wasm> -o <out.wasm> [--preset NAME] [--lower] [--order FILE] [--verify] [--smoke] [--json]");
		process.exit(2);
	}

	const res = optimizeVmlinux(pos[0], outPath, {
		preset, lower, orderPath, stripDebug, forceThreads, verify, smoke,
	});
	if (json) {
		console.log(JSON.stringify(res, null, 2));
	} else {
		console.log(
			`opt-vmlinux [${res.preset}] (${res.sharedMemory ? "SMP" : "UP"}): ` +
			`${res.before.bytes} B -> ${res.after.bytes} B (${res.deltaBytes >= 0 ? "+" : ""}${res.deltaBytes} B, ${res.deltaPct}%), ` +
			`code ${res.before.codeBytes} -> ${res.after.codeBytes}, funcs ${res.before.funcs} -> ${res.after.funcs}, ` +
			`wasm-opt ${res.wasmOptMs} ms, pgo ${res.pgoMs} ms` +
			`${res.verified ? ", verified=OK" : ""}` +
			`${res.smokeResult ? `, smoke=OK (boot ${res.smokeResult.kernelBootMs} ms)` : ""}`
		);
	}
}
