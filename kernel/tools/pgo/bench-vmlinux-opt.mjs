#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
//
// Reproducible end-to-end benchmark matrix for `opt-vmlinux.mjs` and PGO
// hot-function reordering on temporary copies of UP & SMP `vmlinux32.wasm`.
//
// Measures per variant:
//   - Binaryen `wasm-opt` + PGO reorder wall time, `.wasm` size, code bytes, func count
//   - `wasm-tools validate --features all` + import/export/table/ABI/atomic.fence parity
//   - Stock Wasmtime 52.0.1 `precompile_module` (`Inlining::No`, parallel & sequential):
//     cold precompile ms, `.cwasm` size, and peak RSS (via `/usr/bin/time -l`)
//   - Live Linux 7.4 boot smoke (`uname -a`, `p2test` 13/13 PASS, boot ms)
//   - Guest syscall microbenchmarks (`kwbench` getppid/clock_gettime/fork+exit+wait,
//     plus pipe throughput & `fork+exec` loop)
//
// Usage:
//   node kernel/tools/pgo/bench-vmlinux-opt.mjs [--precompile-bin PATH] [--out-json FILE] [--runs N]

import { copyFileSync, existsSync, mkdtempSync, rmSync, statSync, writeFileSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { optimizeVmlinux, inspectKernelModule, verifyOptimized } from "../opt-vmlinux.mjs";
import { smpPairError } from "../bundle.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../../..");

const UP_WASM = join(REPO_ROOT, "vendor/build/kernel/vmlinux32.wasm");
const UP_RAW = join(REPO_ROOT, "vendor/build/kernel/vmlinux");
const SMP_WASM = join(REPO_ROOT, "vendor/build/kernel-smp/vmlinux32.wasm");
const INITRD_TEST = join(REPO_ROOT, "vendor/build/initramfs/base-test.cpio");
const DEFAULT_PRECOMPILE = "/tmp/w15b-cwasm-target/release/nanocell_cwasm_precompile";

function runPrecompile(precompileBin, wasmPath, cwasmPath, { parallel = true } = {}) {
	if (!existsSync(precompileBin)) return null;
	const precompileArgs = [
		"--input", wasmPath,
		"--output", cwasmPath,
		"--inlining", "no",
		"--opt-level", "speed",
		parallel ? "--parallel" : "--sequential",
	];
	const hasTime = existsSync("/usr/bin/time");
	const isDarwin = process.platform === "darwin";
	const isLinux = process.platform === "linux";
	let cmd = precompileBin;
	let args = precompileArgs;
	if (hasTime && isDarwin) {
		cmd = "/usr/bin/time";
		args = ["-l", precompileBin, ...precompileArgs];
	} else if (hasTime && isLinux) {
		cmd = "/usr/bin/time";
		args = ["-v", precompileBin, ...precompileArgs];
	}
	const t0 = performance.now();
	const r = spawnSync(cmd, args, { encoding: "utf8" });
	const wallMs = performance.now() - t0;
	if (r.status !== 0) {
		throw new Error(`precompile failed (exit ${r.status}): ${r.stderr || r.stdout}`);
	}
	const stderr = r.stderr || "";
	let maxRssBytes = null;
	let peakFootprintBytes = null;
	if (hasTime && isDarwin) {
		// macOS `/usr/bin/time -l` reports `maximum resident set size` in bytes.
		const rssMatch = stderr.match(/(\d+)\s+maximum resident set size/);
		const footMatch = stderr.match(/(\d+)\s+peak memory footprint/);
		maxRssBytes = rssMatch ? Number(rssMatch[1]) : null;
		peakFootprintBytes = footMatch ? Number(footMatch[1]) : null;
	} else if (hasTime && isLinux) {
		// GNU `/usr/bin/time -v` reports `Maximum resident set size (kbytes)` in KiB.
		const rssMatch = stderr.match(/Maximum resident set size \(kbytes\):\s*(\d+)/);
		maxRssBytes = rssMatch ? Number(rssMatch[1]) * 1024 : null;
	}
	const cwasmBytes = statSync(cwasmPath).size;
	return {
		parallel,
		wallMs: Number(wallMs.toFixed(1)),
		cwasmBytes,
		maxRssMiB: maxRssBytes ? Number((maxRssBytes / 1048576).toFixed(1)) : null,
		peakFootprintMiB: peakFootprintBytes ? Number((peakFootprintBytes / 1048576).toFixed(1)) : null,
	};
}

function runLiveBootAndBench(wasmPath, { smp = false, fullBench = false } = {}) {
	// Run uname -a, p2test, and optionally kwbench + pipe + fork+exec
	const cmds = ["uname -a", "/usr/bin/p2test"];
	if (fullBench) {
		cmds.push(
			"/usr/bin/kwbench",
			// Pipe2 throughput (16 MiB across 4 KiB pipe buffers via busybox dd)
			"t0=$(awk '{print $1}' /proc/uptime); dd if=/dev/zero bs=4096 count=4096 2>/dev/null | dd of=/dev/null bs=4096 2>/dev/null; t1=$(awk '{print $1}' /proc/uptime); echo \"PIPE_16M $t0 $t1\"",
			// Fork+exec microbench (100x /bin/true)
			"t0=$(awk '{print $1}' /proc/uptime); i=0; while [ $i -lt 100 ]; do /bin/true; i=$((i+1)); done; t1=$(awk '{print $1}' /proc/uptime); echo \"FORKEXEC_100 $t0 $t1\""
		);
	}
	cmds.push("poweroff -f");
	const args = [
		join(REPO_ROOT, "js/cli.ts"),
		"--kernel", wasmPath,
		"--initrd", INITRD_TEST,
		"--append", "console=hvc0 rdinit=/init",
		"--distro", "none",
		"--timeout", fullBench ? "60" : "25",
		"--input", cmds.join("\n") + "\n",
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
	const kernelBootMs = bootMatch ? Number((Number(bootMatch[1]) * 1000).toFixed(1)) : null;

	const parsed = {
		ok: okUname && okP2 && okHalt,
		exitCode: r.status,
		wallMs: Number(wallMs.toFixed(1)),
		kernelBootMs,
	};
	if (!parsed.ok) {
		parsed.errorTail = out.slice(-800);
		return parsed;
	}
	if (fullBench) {
		const mGetppid = out.match(/syscall:\s+([0-9.]+)\s+us\/getppid/);
		const mMono = out.match(/clock:\s+([0-9.]+)\s+ns\/clock_gettime\(MONOTONIC\)/);
		const mReal = out.match(/clock:\s+([0-9.]+)\s+ns\/clock_gettime\(REALTIME\)/);
		const mFork = out.match(/fork\+exit\+wait:\s+([0-9.]+)\s+ms each/);
		const mPipe = out.match(/PIPE_16M\s+([0-9.]+)\s+([0-9.]+)/);
		const mFexec = out.match(/FORKEXEC_100\s+([0-9.]+)\s+([0-9.]+)/);
		parsed.getppidUs = mGetppid ? Number(mGetppid[1]) : null;
		parsed.clockMonoNs = mMono ? Number(mMono[1]) : null;
		parsed.clockRealNs = mReal ? Number(mReal[1]) : null;
		parsed.forkExitMs = mFork ? Number(mFork[1]) : null;
		if (mPipe) {
			const dt = Math.max(0.01, Number(mPipe[2]) - Number(mPipe[1]));
			parsed.pipe16MiBs = Number(dt.toFixed(2));
			parsed.pipeMiBps = Number((16.0 / dt).toFixed(1));
		}
		if (mFexec) {
			const dt = Math.max(0.01, Number(mFexec[2]) - Number(mFexec[1]));
			parsed.forkExec100s = Number(dt.toFixed(2));
			parsed.forkExecMs = Number(((dt * 1000) / 100).toFixed(2));
		}
	}
	return parsed;
}

function median(arr) {
	const s = [...arr].filter((x) => typeof x === "number" && !Number.isNaN(x)).sort((a, b) => a - b);
	if (!s.length) return null;
	const mid = Math.floor(s.length / 2);
	return s.length % 2 ? s[mid] : Number(((s[mid - 1] + s[mid]) / 2).toFixed(2));
}

function main() {
	const args = process.argv.slice(2);
	let precompileBin = DEFAULT_PRECOMPILE;
	let outJson = null;
	let benchRuns = 3;
	for (let i = 0; i < args.length; i++) {
		if (args[i] === "--precompile-bin") precompileBin = args[++i];
		else if (args[i] === "--out-json") outJson = args[++i];
		else if (args[i] === "--runs") benchRuns = Number(args[++i]);
	}

	const workDir = mkdtempSync(join(tmpdir(), "vmlinux-opt-bench-"));
	console.log(`Benchmark scratch dir: ${workDir}`);
	console.log(`Precompile binary: ${precompileBin} (exists=${existsSync(precompileBin)})`);

	try {
		// Freeze immutable local copies at startup so all presets are apples-to-apples
		// even if another process rebuilds vendor/build/kernel concurrently.
		const frozenUp = join(workDir, "frozen-up-vmlinux32.wasm");
		copyFileSync(UP_WASM, frozenUp);
		const frozenRaw = existsSync(UP_RAW) ? join(workDir, "frozen-up-vmlinux") : null;
		if (frozenRaw) copyFileSync(UP_RAW, frozenRaw);
		const frozenSmp = existsSync(SMP_WASM) ? join(workDir, "frozen-smp-vmlinux32.wasm") : null;
		if (frozenSmp) copyFileSync(SMP_WASM, frozenSmp);

		const report = {
			timestamp: new Date().toISOString(),
			frozenBannerUp: inspectKernelModule(readFileSync(frozenUp)).banner,
			frozenBannerSmp: frozenSmp ? inspectKernelModule(readFileSync(frozenSmp)).banner : null,
			upMatrix: [],
			rawLowerMatrix: [],
			smpMatrix: [],
			syscallComparison: [],
		};

		// 1. UP vmlinux32.wasm offline wasm-opt + PGO matrix
		const upPresets = ["baseline", "O1", "O2", "O3", "Os", "targeted", "pgo", "O2-pgo", "O3-pgo", "Os-pgo", "targeted-pgo", "strip-O3-pgo"];
		const upFiles = {};
		console.log("\n=== 1. UP vmlinux32.wasm Matrix ===");
		for (const preset of upPresets) {
			const outPath = join(workDir, `up-${preset}.wasm`);
			const cwasmPar = join(workDir, `up-${preset}.par.cwasm`);
			let row;
			if (preset === "baseline") {
				copyFileSync(frozenUp, outPath);
				const meta = inspectKernelModule(readFileSync(outPath));
				const val = spawnSync("wasm-tools", ["validate", "--features", "all", outPath], { encoding: "utf8" });
				row = {
					preset,
					wasmOptMs: 0,
					pgoMs: 0,
					bytes: meta.totalBytes,
					deltaBytes: 0,
					deltaPct: 0,
					codeBytes: meta.codeBytes,
					funcs: meta.nDefFuncs,
					valid: val.status === 0,
					hasAtomicsFeature: meta.hasAtomicsFeature,
				};
			} else {
				const res = optimizeVmlinux(frozenUp, outPath, { preset, verify: true });
				const meta = inspectKernelModule(readFileSync(outPath));
				row = {
					preset,
					wasmOptMs: res.wasmOptMs,
					pgoMs: res.pgoMs,
					bytes: res.after.bytes,
					deltaBytes: res.deltaBytes,
					deltaPct: res.deltaPct,
					codeBytes: res.after.codeBytes,
					funcs: res.after.funcs,
					valid: true,
					hasAtomicsFeature: meta.hasAtomicsFeature,
					pgoStats: res.pgoStats,
				};
			}
			upFiles[preset] = outPath;
			row.cwasmPar = runPrecompile(precompileBin, outPath, cwasmPar, { parallel: true });
			if (["baseline", "O3", "Os", "targeted", "pgo", "O3-pgo", "Os-pgo", "strip-O3-pgo"].includes(preset)) {
				const cwasmSeq = join(workDir, `up-${preset}.seq.cwasm`);
				row.cwasmSeq = runPrecompile(precompileBin, outPath, cwasmSeq, { parallel: false });
				rmSync(cwasmSeq, { force: true });
			}
			rmSync(cwasmPar, { force: true });
			row.smoke = runLiveBootAndBench(outPath, { smp: false, fullBench: false });
			report.upMatrix.push(row);
			console.log(
				`${preset.padEnd(14)} | wasm=${row.bytes} (${row.deltaPct >= 0 ? "+" : ""}${row.deltaPct}%) ` +
				`| opt=${row.wasmOptMs}ms pgo=${row.pgoMs}ms | funcs=${row.funcs} ` +
				`| cwasm=${row.cwasmPar?.cwasmBytes ?? "-"} (${row.cwasmPar?.wallMs ?? "-"}ms, RSS=${row.cwasmPar?.maxRssMiB ?? "-"}MiB) ` +
				`| boot=${row.smoke.kernelBootMs}ms smoke=${row.smoke.ok ? "PASS" : "FAIL"}`
			);
		}

		// 2. From raw wasm64 vmlinux (--lower) comparison (for kernel/build.sh hook!)
		if (frozenRaw) {
			console.log("\n=== 2. From Raw wasm64 vmlinux (--lower) Matrix ===");
			for (const preset of ["O2", "O3", "Os", "O2-pgo", "O3-pgo", "Os-pgo"]) {
				const outPath = join(workDir, `raw-${preset}.wasm`);
				const cwasmPar = join(workDir, `raw-${preset}.par.cwasm`);
				const res = optimizeVmlinux(frozenRaw, outPath, { preset, lower: true, verify: false });
				// Validate & check invariants manually against frozenUp baseline
				verifyOptimized(frozenUp, outPath, { allowStrip: false });
				const cwasm = runPrecompile(precompileBin, outPath, cwasmPar, { parallel: true });
				rmSync(cwasmPar, { force: true });
				const smoke = runLiveBootAndBench(outPath, { smp: false, fullBench: false });
				const row = {
					preset,
					wasmOptMs: res.wasmOptMs,
					pgoMs: res.pgoMs,
					bytes: res.after.bytes,
					deltaVsStockVmlinux32: res.after.bytes - statSync(frozenUp).size,
					codeBytes: res.after.codeBytes,
					funcs: res.after.funcs,
					cwasmPar: cwasm,
					smoke,
				};
				report.rawLowerMatrix.push(row);
				console.log(
					`lower+${preset.padEnd(8)} | wasm=${row.bytes} (vs stock ${row.deltaVsStockVmlinux32 >= 0 ? "+" : ""}${row.deltaVsStockVmlinux32} B) ` +
					`| opt=${row.wasmOptMs}ms pgo=${row.pgoMs}ms | cwasm=${cwasm?.cwasmBytes ?? "-"} (${cwasm?.wallMs ?? "-"}ms, RSS=${cwasm?.maxRssMiB ?? "-"}MiB) ` +
					`| boot=${smoke.kernelBootMs}ms smoke=${smoke.ok ? "PASS" : "FAIL"}`
				);
			}
		}

		// 3. SMP vmlinux32.wasm verification & matrix
		if (frozenSmp) {
			console.log("\n=== 3. SMP vmlinux32.wasm Matrix ===");
			for (const preset of ["baseline", "O3", "Os", "targeted", "pgo", "O3-pgo", "Os-pgo"]) {
				const outPath = join(workDir, `smp-${preset}.wasm`);
				const cwasmPar = join(workDir, `smp-${preset}.par.cwasm`);
				let row;
				if (preset === "baseline") {
					copyFileSync(frozenSmp, outPath);
					const meta = inspectKernelModule(readFileSync(outPath));
					row = {
						preset,
						wasmOptMs: 0,
						pgoMs: 0,
						bytes: meta.totalBytes,
						deltaBytes: 0,
						deltaPct: 0,
						codeBytes: meta.codeBytes,
						funcs: meta.nDefFuncs,
						atomicFenceCount: meta.atomicFenceCount,
						hasAtomicsFeature: meta.hasAtomicsFeature,
					};
				} else {
					const res = optimizeVmlinux(frozenSmp, outPath, { preset, verify: true });
					const meta = inspectKernelModule(readFileSync(outPath));
					row = {
						preset,
						wasmOptMs: res.wasmOptMs,
						pgoMs: res.pgoMs,
						bytes: res.after.bytes,
						deltaBytes: res.deltaBytes,
						deltaPct: res.deltaPct,
						codeBytes: res.after.codeBytes,
						funcs: res.after.funcs,
						atomicFenceCount: meta.atomicFenceCount,
						hasAtomicsFeature: meta.hasAtomicsFeature,
					};
				}
				// Verify UP+SMP bundle pair compatibility!
				if (upFiles[preset]) {
					row.smpPairError = smpPairError(readFileSync(upFiles[preset]), readFileSync(outPath)) ?? null;
				}
				row.cwasmPar = runPrecompile(precompileBin, outPath, cwasmPar, { parallel: true });
				rmSync(cwasmPar, { force: true });
				row.smoke = runLiveBootAndBench(outPath, { smp: true, fullBench: false });
				report.smpMatrix.push(row);
				console.log(
					`SMP ${preset.padEnd(10)} | wasm=${row.bytes} (${row.deltaPct >= 0 ? "+" : ""}${row.deltaPct}%) ` +
					`| fences=${row.atomicFenceCount} pairErr=${row.smpPairError ?? "NONE"} ` +
					`| cwasm=${row.cwasmPar?.cwasmBytes ?? "-"} (${row.cwasmPar?.wallMs ?? "-"}ms) ` +
					`| boot=${row.smoke.kernelBootMs}ms smoke=${row.smoke.ok ? "PASS" : "FAIL"}`
				);
			}
		}

		// 4. Interleaved multi-run syscall throughput & boot benchmark (baseline vs top candidates)
		const benchCandidates = ["baseline", "pgo", "Os-pgo", "O3-pgo", "targeted"];
		console.log(`\n=== 4. Interleaved Syscall & Boot Benchmark (${benchRuns} runs each) ===`);
		const samples = Object.fromEntries(benchCandidates.map((c) => [c, []]));
		for (let r = 0; r < benchRuns; r++) {
			for (const c of benchCandidates) {
				const m = runLiveBootAndBench(upFiles[c], { smp: false, fullBench: true });
				samples[c].push(m);
			}
		}
		for (const c of benchCandidates) {
			const list = samples[c];
			const summary = {
				preset: c,
				runs: list.length,
				allOk: list.every((x) => x.ok),
				medianKernelBootMs: median(list.map((x) => x.kernelBootMs)),
				medianGetppidUs: median(list.map((x) => x.getppidUs)),
				medianClockMonoNs: median(list.map((x) => x.clockMonoNs)),
				medianClockRealNs: median(list.map((x) => x.clockRealNs)),
				medianForkExitMs: median(list.map((x) => x.forkExitMs)),
				medianPipeMiBps: median(list.map((x) => x.pipeMiBps)),
				medianForkExecMs: median(list.map((x) => x.forkExecMs)),
				rawRuns: list,
			};
			report.syscallComparison.push(summary);
			console.log(
				`${c.padEnd(10)} | boot=${summary.medianKernelBootMs}ms | getppid=${summary.medianGetppidUs}us ` +
				`| mono=${summary.medianClockMonoNs}ns | fork+exit=${summary.medianForkExitMs}ms ` +
				`| pipe=${summary.medianPipeMiBps}MiB/s | fork+exec=${summary.medianForkExecMs}ms`
			);
		}

		if (outJson) {
			writeFileSync(outJson, JSON.stringify(report, null, 2));
			console.log(`\nWrote JSON report: ${outJson}`);
		}
	} finally {
		rmSync(workDir, { recursive: true, force: true });
	}
}

main();
