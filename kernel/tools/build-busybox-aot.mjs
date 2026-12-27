#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 nanocell-labs
//
// Build-time Wave-18 Whole-ELF AOT pack generator & validator for guest BusyBox
// (`busybox.aot`, `pack-<build_id>.wasm`, `pack-<build_id>.manifest.json`).
//
// Note: `kwemu/build.zig.zon`'s `.paths` does not vendor `tools/`, so
// `kwemu/tools/elf-aot/pack.mjs` is NOT present inside the Zig package cache.
// This tool locates `pack.mjs` via `--pack-mjs`, `KWEMU_ELF_AOT_PACK`,
// `KWEMU_ELF_AOT_DIR`, `KWEMU_DIR`, a sibling `../kwemu` checkout, or
// `vendor/src/kwemu/tools/elf-aot/pack.mjs`. Pass `--optional` in CI or
// standalone builds to skip cleanly when `elf-aot` is unavailable.
//
// Usage:
//   node kernel/tools/build-busybox-aot.mjs [options]
//     --busybox <elf>     Path to AArch64 busybox ELF (default: auto-discover)
//     --cpio <base.cpio>  Extract bin/busybox from a newc CPIO archive
//     --pack-mjs <path>   Path to kwemu/tools/elf-aot/pack.mjs
//     --out <dir>         Output directory (default: vendor/build/aot-packs)
//     --mode <abi-mode>   Lifter ABI mode (default: whole-fn-hoist)
//     --no-opt            Skip wasm-opt -O3 inside pack.mjs
//     --optional          Exit 0 with a notice if pack.mjs is unavailable
//     --validate <dir>    Validate an existing busybox.aot pack directory
//     --json              Print machine-readable JSON summary

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
	copyFileSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");
const DEFAULT_BUILD_DIR = resolve(process.env.KW_BUILD || join(REPO_ROOT, "vendor/build"));
const DEFAULT_OUT_DIR = resolve(process.env.KW_AOT_OUT || join(DEFAULT_BUILD_DIR, "aot-packs"));

const ELF_MAGIC = 0x464c457f;
const ELFCLASS64 = 2;
const ELFDATA2LSB = 1;
const EM_AARCH64 = 183;
const WASM_MAGIC = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

const SECTION_NAMES = {
	0: "custom",
	1: "type",
	2: "import",
	3: "function",
	4: "table",
	5: "memory",
	6: "global",
	7: "export",
	8: "start",
	9: "element",
	10: "code",
	11: "data",
	12: "datacount",
};

function sha256Hex(buf) {
	return createHash("sha256").update(buf).digest("hex");
}

function readUleb(bytes, state) {
	let val = 0;
	let shift = 0;
	while (state.pos < bytes.length) {
		const b = bytes[state.pos++];
		val |= (b & 0x7f) << shift;
		if ((b & 0x80) === 0) return val >>> 0;
		shift += 7;
		if (shift > 35) throw new Error("ULEB128 overflow in Wasm binary");
	}
	throw new Error("Truncated ULEB128 in Wasm binary");
}

function readStr(bytes, state) {
	const len = readUleb(bytes, state);
	if (state.pos + len > bytes.length) {
		throw new Error("Truncated UTF-8 string in Wasm binary");
	}
	const out = Buffer.from(bytes.buffer, bytes.byteOffset + state.pos, len).toString("utf8");
	state.pos += len;
	return out;
}

/**
 * Validate ELF64 little-endian AArch64 header before passing to `pack.mjs`.
 */
export function verifyAarch64Elf(elfPath) {
	const buf = readFileSync(elfPath);
	if (buf.length < 64) {
		throw new Error(`${elfPath}: file too small (${buf.length} bytes) to be ELF64`);
	}
	if (buf.readUInt32LE(0) !== ELF_MAGIC) {
		throw new Error(`${elfPath}: missing ELF magic`);
	}
	if (buf[4] !== ELFCLASS64 || buf[5] !== ELFDATA2LSB) {
		throw new Error(`${elfPath}: expected ELF64 LSB (got class=${buf[4]}, data=${buf[5]})`);
	}
	const machine = buf.readUInt16LE(18);
	if (machine !== EM_AARCH64) {
		throw new Error(`${elfPath}: expected EM_AARCH64 (${EM_AARCH64}), got ${machine}`);
	}
	const eType = buf.readUInt16LE(16);
	return {
		size: buf.length,
		sha256: sha256Hex(buf),
		elfType: eType === 3 ? "ET_DYN" : eType === 2 ? "ET_EXEC" : `0x${eType.toString(16)}`,
	};
}

/**
 * Extract a single entry (e.g. `bin/busybox`) from an uncompressed newc CPIO (`070701`) archive.
 */
export function extractFileFromCpio(cpioPath, targetName = "bin/busybox") {
	const buf = readFileSync(cpioPath);
	const normalized = targetName.replace(/^\.?\//, "");
	let off = 0;
	while (off + 110 <= buf.length) {
		const magic = buf.subarray(off, off + 6).toString("ascii");
		if (magic !== "070701" && magic !== "070702") {
			throw new Error(`${cpioPath}: unsupported CPIO magic '${magic}' at offset ${off}`);
		}
		const filesize = parseInt(buf.subarray(off + 54, off + 62).toString("ascii"), 16);
		const namesize = parseInt(buf.subarray(off + 94, off + 102).toString("ascii"), 16);
		if (!Number.isFinite(filesize) || !Number.isFinite(namesize) || namesize === 0) {
			throw new Error(`${cpioPath}: malformed CPIO header at offset ${off}`);
		}
		const nameStart = off + 110;
		const nameEnd = nameStart + namesize - 1;
		const name = buf.subarray(nameStart, nameEnd).toString("utf8").replace(/^\.?\//, "");
		const dataStart = (nameStart + namesize + 3) & ~3;
		const dataEnd = dataStart + filesize;
		if (dataEnd > buf.length) {
			throw new Error(`${cpioPath}: truncated CPIO entry '${name}'`);
		}
		if (name === "TRAILER!!!") break;
		if (name === normalized) {
			return buf.subarray(dataStart, dataEnd);
		}
		off = (dataEnd + 3) & ~3;
	}
	throw new Error(`${cpioPath}: entry '${normalized}' not found`);
}

/**
 * Locate `kwemu/tools/elf-aot/pack.mjs` across explicit flags, env vars, and sibling checkouts.
 */
export function resolvePackMjs(explicitPath = null) {
	if (explicitPath) {
		const abs = resolve(explicitPath);
		return existsSync(abs) ? abs : null;
	}
	const candidates = [
		process.env.KWEMU_ELF_AOT_PACK,
		process.env.KWEMU_ELF_AOT_DIR ? join(process.env.KWEMU_ELF_AOT_DIR, "pack.mjs") : null,
		process.env.KWEMU_DIR ? join(process.env.KWEMU_DIR, "tools/elf-aot/pack.mjs") : null,
		resolve(REPO_ROOT, "../kwemu/tools/elf-aot/pack.mjs"),
		join(REPO_ROOT, "vendor/src/kwemu/tools/elf-aot/pack.mjs"),
	].filter(Boolean);

	for (const p of candidates) {
		const abs = resolve(p);
		if (existsSync(abs)) return abs;
	}
	return null;
}

/**
 * Parse and validate Wasm binary header, section framing, exported globals, and function exports.
 */
export function inspectAotWasm(bytes) {
	if (bytes.length < 8) {
		throw new Error(`AOT Wasm binary too short (${bytes.length} bytes)`);
	}
	for (let i = 0; i < 8; i++) {
		if (bytes[i] !== WASM_MAGIC[i]) {
			throw new Error(`Invalid Wasm header byte[${i}]: got 0x${bytes[i].toString(16)}`);
		}
	}

	const sections = [];
	const seenStd = new Set();
	let prevStdId = 0;
	let pos = 8;
	while (pos < bytes.length) {
		const id = bytes[pos++];
		const state = { pos };
		const len = readUleb(bytes, state);
		pos = state.pos;
		if (pos + len > bytes.length) {
			throw new Error(`Truncated Wasm section id=${id} (need ${len} bytes at ${pos})`);
		}
		const payload = bytes.subarray(pos, pos + len);
		pos += len;

		if (id !== 0) {
			// DataCount (12) is ordered before Code (10) in the Wasm binary spec.
			const orderRank = id === 12 ? 9.5 : id;
			if (seenStd.has(id)) {
				throw new Error(`Duplicate standard Wasm section id=${id}`);
			}
			if (orderRank < prevStdId) {
				throw new Error(`Out-of-order Wasm section id=${id}`);
			}
			seenStd.add(id);
			prevStdId = orderRank;
		}
		sections.push({ id, name: SECTION_NAMES[id] || `sec_${id}`, size: len, payload });
	}
	if (pos !== bytes.length) {
		throw new Error(`Trailing ${bytes.length - pos} bytes after final Wasm section`);
	}

	const byId = new Map(sections.filter((s) => s.id !== 0).map((s) => [s.id, s]));
	for (const req of [1, 3, 6, 7, 10]) {
		if (!byId.has(req)) {
			throw new Error(`AOT Wasm binary missing required '${SECTION_NAMES[req]}' section (${req})`);
		}
	}

	// Count imported globals and parse defined global types/mutability
	let importedGlobals = 0;
	if (byId.has(2)) {
		const p = byId.get(2).payload;
		const st = { pos: 0 };
		const cnt = readUleb(p, st);
		for (let i = 0; i < cnt; i++) {
			readStr(p, st);
			readStr(p, st);
			const kind = p[st.pos++];
			if (kind === 0x00) readUleb(p, st);
			else if (kind === 0x01) {
				st.pos++; // elemtype
				const fl = p[st.pos++];
				readUleb(p, st);
				if (fl & 1) readUleb(p, st);
			} else if (kind === 0x02) {
				const fl = p[st.pos++];
				readUleb(p, st);
				if (fl & 1) readUleb(p, st);
			} else if (kind === 0x03) {
				st.pos += 2;
				importedGlobals++;
			} else {
				throw new Error(`Unsupported Wasm import kind 0x${kind.toString(16)}`);
			}
		}
	}

	const definedGlobals = [];
	{
		const p = byId.get(6).payload;
		const st = { pos: 0 };
		const cnt = readUleb(p, st);
		for (let i = 0; i < cnt; i++) {
			const valtype = p[st.pos++];
			const mut = p[st.pos++];
			// Skip constant init expression until 0x0b end
			while (st.pos < p.length && p[st.pos] !== 0x0b) {
				const op = p[st.pos++];
				if (op === 0x41 || op === 0x42) readUleb(p, st);
				else if (op === 0x43) st.pos += 4;
				else if (op === 0x44) st.pos += 8;
				else if (op === 0x23) readUleb(p, st);
			}
			st.pos++; // 0x0b
			definedGlobals.push({ index: importedGlobals + i, valtype, mut });
		}
	}

	const exportedFuncs = new Set();
	const exportedGlobals = new Map();
	{
		const p = byId.get(7).payload;
		const st = { pos: 0 };
		const cnt = readUleb(p, st);
		for (let i = 0; i < cnt; i++) {
			const name = readStr(p, st);
			const kind = p[st.pos++];
			const idx = readUleb(p, st);
			if (kind === 0x00) exportedFuncs.add(name);
			else if (kind === 0x03) exportedGlobals.set(name, idx);
		}
	}

	const codeCount = readUleb(byId.get(10).payload, { pos: 0 });
	const globalByIndex = new Map(definedGlobals.map((g) => [g.index, g]));

	return {
		bytes: bytes.length,
		sha256: sha256Hex(bytes),
		sections: sections.map((s) => ({ id: s.id, name: s.name, size: s.size })),
		codeCount,
		exportedFuncs,
		exportedGlobals,
		globalByIndex,
	};
}

/**
 * Validate a built `busybox.aot` + `pack-<build_id>.wasm` + Schema v2 manifest.
 */
export function validateAotPack(outDir, manifestPath = null) {
	const absDir = resolve(outDir);
	const mPath = manifestPath ? resolve(manifestPath) : join(absDir, "busybox.aot.manifest.json");
	if (!existsSync(mPath)) {
		throw new Error(`Missing AOT manifest: ${mPath}`);
	}
	const manifest = JSON.parse(readFileSync(mPath, "utf8"));

	if (manifest.schema_version !== 2) {
		throw new Error(`Expected manifest schema_version=2, got ${manifest.schema_version}`);
	}
	if (typeof manifest.build_id !== "string" || !/^[0-9a-f]{8,128}$/.test(manifest.build_id)) {
		throw new Error(`Invalid manifest build_id '${manifest.build_id}'`);
	}
	if (!Array.isArray(manifest.ro_text_ranges) || manifest.ro_text_ranges.length === 0) {
		throw new Error("Manifest missing ro_text_ranges");
	}
	if (!Array.isArray(manifest.func_table) || manifest.func_table.length === 0) {
		throw new Error("Manifest missing func_table entries");
	}

	// Verify strictly ascending pc_offset order (required by nanocell-os aot_pack.rs)
	for (let i = 1; i < manifest.func_table.length; i++) {
		if (manifest.func_table[i].pc_offset <= manifest.func_table[i - 1].pc_offset) {
			throw new Error(
				`Manifest func_table not strictly sorted at index ${i}: ` +
					`${manifest.func_table[i - 1].pc_offset} >= ${manifest.func_table[i].pc_offset}`
			);
		}
	}

	const aotPath = join(absDir, "busybox.aot");
	const packWasmPath = join(absDir, manifest.wasm_file || `pack-${manifest.build_id}.wasm`);
	if (!existsSync(aotPath)) throw new Error(`Missing ${aotPath}`);
	if (!existsSync(packWasmPath)) throw new Error(`Missing ${packWasmPath}`);

	const aotBytes = readFileSync(aotPath);
	const packBytes = readFileSync(packWasmPath);
	const info = inspectAotWasm(aotBytes);
	const packSha = sha256Hex(packBytes);

	if (info.sha256 !== manifest.wasm_sha256 || packSha !== manifest.wasm_sha256) {
		throw new Error(
			`SHA-256 mismatch: manifest=${manifest.wasm_sha256}, busybox.aot=${info.sha256}, ${basename(packWasmPath)}=${packSha}`
		);
	}

	// Verify v2 witness global (mut i32) & PIE relocation global (mut i64)
	const witnessName = manifest.witness_global || "g_seg_valid";
	const elfBaseName = manifest.elf_base_global || "g_elf_base";
	const wIdx = info.exportedGlobals.get(witnessName);
	if (wIdx === undefined) {
		throw new Error(`AOT Wasm missing exported SMC witness global '${witnessName}'`);
	}
	const wMeta = info.globalByIndex.get(wIdx);
	if (wMeta && (wMeta.valtype !== 0x7f || wMeta.mut !== 1)) {
		throw new Error(`Witness global '${witnessName}' must be (mut i32)`);
	}

	const bIdx = info.exportedGlobals.get(elfBaseName);
	if (bIdx === undefined) {
		throw new Error(`AOT Wasm missing exported PIE relocation global '${elfBaseName}'`);
	}
	const bMeta = info.globalByIndex.get(bIdx);
	if (bMeta && (bMeta.valtype !== 0x7e || bMeta.mut !== 1)) {
		throw new Error(`Relocation global '${elfBaseName}' must be (mut i64)`);
	}

	// Verify every manifest func_table entry resolves to a real function export in the Wasm
	for (const entry of manifest.func_table) {
		if (!info.exportedFuncs.has(entry.export_name)) {
			throw new Error(`Manifest func_table export '${entry.export_name}' missing from Wasm exports`);
		}
	}

	// Run wasm-tools validate --features all when available
	let wasmToolsValidated = false;
	const wt = spawnSync("wasm-tools", ["validate", "--features", "all", aotPath], { encoding: "utf8" });
	if (wt.error && wt.error.code === "ENOENT") {
		wasmToolsValidated = false;
	} else if (wt.status !== 0) {
		throw new Error(`wasm-tools validate failed for ${aotPath}:\n${(wt.stderr || wt.stdout || "").trim()}`);
	} else {
		wasmToolsValidated = true;
	}

	return {
		aotPath,
		packWasmPath,
		manifestPath: mPath,
		buildId: manifest.build_id,
		buildIdSource: manifest.build_id_source,
		isPie: manifest.is_pie,
		wasmBytes: info.bytes,
		wasmSha256: info.sha256,
		sections: info.sections,
		codeCount: info.codeCount,
		liftedFunctions: manifest.func_table.length,
		totalFunctions: manifest.stats?.total_elf_functions ?? manifest.func_table.length,
		optLevel: manifest.wasm_opt_level,
		wasmToolsValidated,
	};
}

/**
 * Build and validate `busybox.aot` (+ `pack-<build_id>.wasm` & manifest) from an AArch64 busybox ELF.
 */
export function buildBusyboxAot(options = {}) {
	const {
		busyboxPath = null,
		cpioPath = null,
		packMjsPath = null,
		outDir = DEFAULT_OUT_DIR,
		mode = "whole-fn-hoist",
		optimize = true,
		optional = false,
	} = options;

	const resolvedPackMjs = resolvePackMjs(packMjsPath);
	if (!resolvedPackMjs) {
		const msg =
			"kwemu/tools/elf-aot/pack.mjs not found (kwemu/build.zig.zon does not vendor tools/; " +
			"set KWEMU_ELF_AOT_DIR=/path/to/kwemu/tools/elf-aot or pass --pack-mjs)";
		if (optional) {
			return { skipped: true, reason: msg };
		}
		throw new Error(msg);
	}

	const baseOut = resolve(process.env.KW_BASE_OUT || join(DEFAULT_BUILD_DIR, "initramfs"));
	const stagedBusybox = join(baseOut, "base-root/bin/busybox");
	const defaultCpio = join(baseOut, "base.cpio");

	let tmpDir = null;
	let elfInput = null;
	let elfSource = null;
	try {
		if (busyboxPath) {
			elfInput = resolve(busyboxPath);
			if (!existsSync(elfInput)) throw new Error(`BusyBox ELF not found: ${elfInput}`);
			elfSource = elfInput;
		} else if (cpioPath) {
			const absCpio = resolve(cpioPath);
			if (!existsSync(absCpio)) throw new Error(`CPIO archive not found: ${absCpio}`);
			tmpDir = mkdtempSync(join(tmpdir(), "unkernel-busybox-aot-"));
			elfInput = join(tmpDir, "busybox");
			writeFileSync(elfInput, extractFileFromCpio(absCpio, "bin/busybox"));
			elfSource = `${absCpio}:bin/busybox`;
		} else if (existsSync(stagedBusybox)) {
			elfInput = stagedBusybox;
			elfSource = stagedBusybox;
		} else if (existsSync(defaultCpio)) {
			tmpDir = mkdtempSync(join(tmpdir(), "unkernel-busybox-aot-"));
			elfInput = join(tmpDir, "busybox");
			writeFileSync(elfInput, extractFileFromCpio(defaultCpio, "bin/busybox"));
			elfSource = `${defaultCpio}:bin/busybox`;
		} else {
			const msg = `No busybox ELF found (checked ${stagedBusybox} and ${defaultCpio}; run 'kernel/build.sh base' or pass --busybox <elf>)`;
			if (optional) {
				return { skipped: true, reason: msg };
			}
			throw new Error(msg);
		}

		const elfMeta = verifyAarch64Elf(elfInput);
		const absOutDir = resolve(outDir);
		mkdirSync(absOutDir, { recursive: true });

		const packArgs = [resolvedPackMjs, "--out", absOutDir, "--mode", mode, "--abi-version", "2"];
		if (!optimize) packArgs.push("--no-opt");
		packArgs.push(elfInput);

		const res = spawnSync(process.execPath, packArgs, {
			encoding: "utf8",
			maxBuffer: 32 * 1024 * 1024,
		});
		if (res.status !== 0) {
			throw new Error(
				`pack.mjs failed (exit ${res.status}):\n${(res.stderr || res.stdout || "").trim()}`
			);
		}

		// Parse emitted pack-<build_id>.wasm path from pack.mjs output (or locate latest matching elf)
		const match = (res.stdout || "").match(/out=(\S+pack-([0-9a-f]{8,128})\.wasm)/);
		if (!match) {
			throw new Error(`Could not locate emitted pack path in pack.mjs output:\n${res.stdout}`);
		}
		const packWasmPath = resolve(match[1]);
		const buildId = match[2];
		const packManifestPath = join(absOutDir, `pack-${buildId}.manifest.json`);

		const aotPath = join(absOutDir, "busybox.aot");
		const aotManifestPath = join(absOutDir, "busybox.aot.manifest.json");
		copyFileSync(packWasmPath, aotPath);
		copyFileSync(packManifestPath, aotManifestPath);

		const validated = validateAotPack(absOutDir, aotManifestPath);
		return {
			skipped: false,
			packMjs: resolvedPackMjs,
			elfSource,
			elfMeta,
			...validated,
		};
	} finally {
		if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
	}
}

function parseArgs(argv) {
	const opts = {
		busyboxPath: null,
		cpioPath: null,
		packMjsPath: null,
		outDir: DEFAULT_OUT_DIR,
		mode: "whole-fn-hoist",
		optimize: true,
		optional: false,
		validateDir: null,
		json: false,
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a === "--busybox") opts.busyboxPath = argv[++i];
		else if (a === "--cpio") opts.cpioPath = argv[++i];
		else if (a === "--pack-mjs") opts.packMjsPath = argv[++i];
		else if (a === "--out" || a === "-o") opts.outDir = argv[++i];
		else if (a === "--mode") opts.mode = argv[++i];
		else if (a === "--no-opt") opts.optimize = false;
		else if (a === "--optional") opts.optional = true;
		else if (a === "--validate") opts.validateDir = argv[++i];
		else if (a === "--json") opts.json = true;
		else if (a === "-h" || a === "--help") {
			console.log(
				"Usage: build-busybox-aot.mjs [--busybox <elf> | --cpio <base.cpio>] " +
					"[--pack-mjs <pack.mjs>] [--out <dir>] [--mode whole-fn-hoist] [--no-opt] " +
					"[--optional] [--validate <dir>] [--json]"
			);
			process.exit(0);
		} else {
			throw new Error(`Unknown option: ${a}`);
		}
	}
	return opts;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
	try {
		const opts = parseArgs(process.argv.slice(2));
		const result = opts.validateDir
			? validateAotPack(opts.validateDir)
			: buildBusyboxAot(opts);
		if (opts.json) {
			console.log(JSON.stringify(result, null, 2));
		} else if (result.skipped) {
			console.log(`busybox-aot: skipped (${result.reason})`);
		} else {
			console.log(
				`busybox-aot: ok -> ${result.aotPath} ` +
					`(build_id=${result.buildId}, lifted=${result.liftedFunctions}/${result.totalFunctions}, ` +
					`wasm=${result.wasmBytes} B [${result.optLevel}], sections=${result.sections.length}, ` +
					`wasm-tools=${result.wasmToolsValidated ? "PASS" : "skipped"})`
			);
		}
	} catch (err) {
		console.error(`busybox-aot: error: ${err.message}`);
		process.exit(1);
	}
}
