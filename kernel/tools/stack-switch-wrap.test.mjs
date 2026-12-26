#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (C) 2026 unkernel contributors
//
// Verification suite for `stack-switch-wrap.mjs`:
//   1. Synthetic 2-task cooperative ping-pong Wasm module (with `__indirect_function_table`,
//      mutable globals, `wasm_switch_to` + `wasm_stack_drop`, `_start`, `ret_from_fork`,
//      `kw_resume`) wrapped with default LIFO pool & `--pool-cap 0`.
//   2. Real Linux 7.4 `vmlinux32.wasm` builds:
//      - `vendor/build/kernel/vmlinux32.wasm` (UP)
//      - `vendor/build/kernel-headless/vmlinux32.wasm` (UP headless, if present)
//      - `vendor/build/kernel-smp/vmlinux32.wasm` (SMP, if present)
//   Verifies `wasm-tools validate --features all` PASS (exit 0), presence of
//   `cont.new` / `suspend` / `resume` / `switch` / `resume_throw` in `wasm-tools print`,
//   elimination of task-switch host imports, `"kw.stack_switch"` marker integrity,
//   and 100% `__indirect_function_table` slot invariance.

import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
	CONT_TABLE_SIZE,
	DEFAULT_RECYCLE_POOL_CAP,
	FLAG_HAS_LIFO_RECYCLE_POOL,
	FLAG_HAS_RESUME,
	FLAG_HAS_SECONDARY_ENTRY,
	FLAG_HAS_STACK_DROP,
	FLAG_HAS_SYMMETRIC_SWITCH,
	KW_CONT_ACTIVE_COUNT_EXPORT,
	KW_CONT_DROP_TASK_EXPORT,
	KW_CONT_POOL_COUNT_EXPORT,
	KW_STACK_SWITCH_CUSTOM_SECTION,
	KW_STACK_SWITCH_FORMAT_VERSION,
	KW_STACK_SWITCH_MAGIC,
	KW_VCPU_CONT_RUN_EXPORT,
	inspectModule,
	validateWithWasmTools,
	wrapWasmStackSwitching,
} from "./stack-switch-wrap.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(__dirname, "../..");

function parseWat(wat) {
	const r = spawnSync("wasm-tools", ["parse", "-"], {
		input: wat,
		maxBuffer: 16 * 1024 * 1024,
	});
	assert.equal(r.status, 0, `wasm-tools parse failed: ${(r.stderr || "").toString("utf8")}`);
	return new Uint8Array(r.stdout);
}

function printWasm(wasmBytes) {
	const r = spawnSync("wasm-tools", ["print", "-"], {
		input: wasmBytes,
		maxBuffer: 256 * 1024 * 1024,
	});
	assert.equal(r.status, 0, `wasm-tools print failed: ${(r.stderr || "").toString("utf8")}`);
	return r.stdout.toString("utf8");
}

function readMarkerPayload(wasmBytes) {
	const info = inspectModule(wasmBytes);
	const sec = info.customSecs.find((c) => c.customName === KW_STACK_SWITCH_CUSTOM_SECTION);
	assert.ok(sec, `expected custom section "${KW_STACK_SWITCH_CUSTOM_SECTION}"`);
	// Skip section name length + name bytes.
	const nameBytes = Buffer.from(KW_STACK_SWITCH_CUSTOM_SECTION, "utf8");
	const payloadStart = sec.payloadStart + 1 + nameBytes.length; // name length < 128
	const p = Buffer.from(wasmBytes.subarray(payloadStart, sec.end));
	assert.equal(p.length, 16, "marker payload must be 16 bytes");
	return {
		magic: p.subarray(0, 4).toString("ascii"),
		version: p[4],
		flags: p[5],
		tableSize: p.readUInt16LE(6),
		origImpFuncs: p.readUInt32LE(8),
		eliminatedImports: p.readUInt32LE(12),
	};
}

/**
 * Verify that every `__indirect_function_table` slot in `origInfo` is preserved
 * at the exact same slot index in `wrappedInfo` and resolves to the exact same
 * logical function (via remapped funcIdx and, when present, matching func name).
 */
function assertIndirectTableInvariant(origInfo, wrappedInfo, removedImpFuncIdxs) {
	assert.equal(
		wrappedInfo.indirectTableEntries.length,
		origInfo.indirectTableEntries.length,
		"__indirect_function_table entry count must be 100% invariant"
	);
	const sortedRemoved = [...removedImpFuncIdxs].sort((a, b) => a - b);
	const remap = (oldIdx) => {
		let shift = 0;
		for (const r of sortedRemoved) {
			if (r < oldIdx) shift++;
		}
		return oldIdx - shift;
	};
	for (let i = 0; i < origInfo.indirectTableEntries.length; i++) {
		const orig = origInfo.indirectTableEntries[i];
		const wrapped = wrappedInfo.indirectTableEntries[i];
		assert.equal(wrapped.slot, orig.slot, `indirect table slot mismatch at entry ${i}`);
		if (!removedImpFuncIdxs.has(orig.funcIdx)) {
			const expectedIdx = remap(orig.funcIdx);
			assert.equal(
				wrapped.funcIdx,
				expectedIdx,
				`indirect table slot ${orig.slot} funcIdx mismatch: expected ${expectedIdx}, got ${wrapped.funcIdx}`
			);
			const origName = origInfo.funcNames.get(orig.funcIdx);
			if (origName) {
				assert.equal(
					wrappedInfo.funcNames.get(wrapped.funcIdx),
					origName,
					`indirect table slot ${orig.slot} function name mismatch`
				);
			}
		}
	}
}

const SYNTHETIC_PING_PONG_WAT = `
(module
  (import "env" "memory" (memory 2 16))
  (import "unkernel" "wasm_switch_to" (func $wasm_switch_to (param i64 i64 i32 i32) (result i64)))
  (import "unkernel" "wasm_stack_drop" (func $wasm_stack_drop (param i64)))
  (import "unkernel" "wasm_cpu_count" (func $wasm_cpu_count (result i32)))

  (table $ift 4 4 funcref)
  (export "__indirect_function_table" (table $ift))

  (global $__stack_pointer (mut i64) (i64.const 65536))
  (global $current (mut i64) (i64.const 100))
  (global $banner i64 (i64.const 4096))

  (func $indirect_target_a (result i32) (i32.const 11))
  (func $indirect_target_b (result i32) (i32.const 22))
  (elem (i32.const 1) func $indirect_target_a $indirect_target_b)

  ;; Task A (_start): forks Task B (ptr=200), ping-pongs twice, then exits.
  (func $_start (export "_start")
    (local $last i64)
    (i32.store (i32.const 0) (i32.add (i32.load (i32.const 0)) (i32.const 1)))
    ;; Self-switch fast path check:
    (drop (call $wasm_switch_to (i64.const 100) (i64.const 100) (i32.const 0) (i32.const 0)))
    ;; Spawn Task B (is_new = 1):
    (local.set $last (call $wasm_switch_to (i64.const 100) (i64.const 200) (i32.const 1) (i32.const 0)))
    (i64.store (i32.const 8) (local.get $last))
    ;; Symmetric switch back to live Task B (is_new = 0, prev_dead = 0):
    (local.set $last (call $wasm_switch_to (i64.const 100) (i64.const 200) (i32.const 0) (i32.const 0)))
    (i64.store (i32.const 16) (local.get $last))
    ;; Drop any stale SMP slot (exercises internalized wasm_stack_drop):
    (call $wasm_stack_drop (i64.const 999))
    (drop (call $wasm_cpu_count))
  )

  ;; Task B (ret_from_fork): records prev/next, switches back to Task A, then exits with prev_dead=1.
  (func $ret_from_fork (export "ret_from_fork") (param $prev i64) (param $next i64)
    (local $from i64)
    (i64.store (i32.const 24) (local.get $prev))
    (i64.store (i32.const 32) (local.get $next))
    (local.set $from (call $wasm_switch_to (local.get $next) (local.get $prev) (i32.const 0) (i32.const 0)))
    (i64.store (i32.const 40) (local.get $from))
    ;; Final exit (prev_dead = 1 -> unwinds into LIFO continuation recycle pool):
    (drop (call $wasm_switch_to (local.get $next) (local.get $prev) (i32.const 0) (i32.const 1)))
  )

  (func $kw_resume (export "kw_resume")
    (call $_start)
  )

  (export "linux_banner" (global $banner))
)
`;

test("synthetic 2-task cooperative ping-pong module wraps, validates, and emits symmetric switch + LIFO pool", () => {
	const origBytes = parseWat(SYNTHETIC_PING_PONG_WAT);
	const origInfo = inspectModule(origBytes);

	const { bytes: wrapped, stats } = wrapWasmStackSwitching(origBytes);
	const validation = validateWithWasmTools(wrapped);
	assert.equal(validation.ok, true, `wasm-tools validate failed: ${validation.stderr}`);

	assert.equal(stats.origImpFuncs, 3);
	assert.equal(stats.newImpFuncs, 1);
	assert.deepEqual(stats.eliminatedImports, ["unkernel.wasm_switch_to", "unkernel.wasm_stack_drop"]);
	assert.equal(stats.contTableIdx, 1);
	assert.equal(stats.contTableSize, CONT_TABLE_SIZE);
	assert.equal(stats.idlePoolTableIdx, 2);
	assert.equal(stats.recyclePoolCap, DEFAULT_RECYCLE_POOL_CAP);
	assert.equal(stats.symmetricSwitch, true);
	assert.equal(stats.keyMemIdx, 1);

	const wrappedInfo = inspectModule(wrapped);
	// Task-switch host imports are completely gone; unrelated import preserved.
	assert.equal(
		wrappedInfo.imports.some((i) => i.mod === "unkernel" && i.name === "wasm_switch_to"),
		false
	);
	assert.equal(
		wrappedInfo.imports.some((i) => i.mod === "unkernel" && i.name === "wasm_stack_drop"),
		false
	);
	assert.equal(
		wrappedInfo.imports.some((i) => i.mod === "unkernel" && i.name === "wasm_cpu_count"),
		true
	);

	// Existing global/table/memory indices unshifted.
	assert.equal(wrappedInfo.exports.find((e) => e.name === "__indirect_function_table")?.idx, 0);
	assert.equal(wrappedInfo.exports.find((e) => e.name === "linux_banner")?.idx, 2);
	assert.ok(wrappedInfo.exports.some((e) => e.name === KW_VCPU_CONT_RUN_EXPORT));
	assert.ok(wrappedInfo.exports.some((e) => e.name === KW_CONT_DROP_TASK_EXPORT));
	assert.ok(wrappedInfo.exports.some((e) => e.name === KW_CONT_ACTIVE_COUNT_EXPORT));
	assert.ok(wrappedInfo.exports.some((e) => e.name === KW_CONT_POOL_COUNT_EXPORT));

	assertIndirectTableInvariant(origInfo, wrappedInfo, new Set([0, 1]));

	// Verify marker custom section contents.
	const marker = readMarkerPayload(wrapped);
	assert.equal(marker.magic, KW_STACK_SWITCH_MAGIC);
	assert.equal(marker.version, KW_STACK_SWITCH_FORMAT_VERSION);
	assert.equal(marker.tableSize, CONT_TABLE_SIZE);
	assert.equal(marker.origImpFuncs, 3);
	assert.equal(marker.eliminatedImports, 2);
	assert.ok((marker.flags & FLAG_HAS_STACK_DROP) !== 0);
	assert.ok((marker.flags & FLAG_HAS_RESUME) !== 0);
	assert.ok((marker.flags & FLAG_HAS_SYMMETRIC_SWITCH) !== 0);
	assert.ok((marker.flags & FLAG_HAS_LIFO_RECYCLE_POOL) !== 0);

	// Verify exact Wasm 3.0 instructions appear in `wasm-tools print`.
	const wat = printWasm(wrapped);
	assert.match(wat, /\bcont\.new\b/, "expected cont.new in printed WAT");
	assert.match(wat, /\bsuspend\b/, "expected suspend in printed WAT");
	assert.match(wat, /\bresume\b/, "expected resume in printed WAT");
	assert.match(wat, /\bswitch\b/, "expected symmetric switch in printed WAT");
	assert.match(wat, /\bresume_throw\b/, "expected resume_throw for LIFO stack recycling in printed WAT");
	assert.match(wat, /\btry_table\b/, "expected try_table in recyclable worker loop");

	// Double-wrapping must fail cleanly.
	assert.throws(() => wrapWasmStackSwitching(wrapped), /already wrapped/);

	// Tight-memory mode (`--pool-cap 0`) must also validate cleanly with 2 tables total.
	const { bytes: noPoolBytes, stats: noPoolStats } = wrapWasmStackSwitching(origBytes, { poolCap: 0 });
	assert.equal(validateWithWasmTools(noPoolBytes).ok, true);
	assert.equal(noPoolStats.idlePoolTableIdx, null);
	assert.equal(inspectModule(noPoolBytes).origTableCount, 2);
});

const REAL_KERNELS = [
	{
		label: "UP kernel (vendor/build/kernel/vmlinux32.wasm)",
		path: join(REPO_ROOT, "vendor/build/kernel/vmlinux32.wasm"),
		required: true,
		expectSmp: false,
	},
	{
		label: "UP headless kernel (vendor/build/kernel-headless/vmlinux32.wasm)",
		path: join(REPO_ROOT, "vendor/build/kernel-headless/vmlinux32.wasm"),
		required: false,
		expectSmp: false,
	},
	{
		label: "SMP kernel (vendor/build/kernel-smp/vmlinux32.wasm)",
		path: join(REPO_ROOT, "vendor/build/kernel-smp/vmlinux32.wasm"),
		required: false,
		expectSmp: true,
	},
];

for (const k of REAL_KERNELS) {
	test(`real Linux 7.4 ${k.label}`, (t) => {
		if (!existsSync(k.path)) {
			if (k.required) {
				assert.fail(`required kernel binary not found: ${k.path}`);
			}
			t.skip(`optional kernel not built: ${k.path}`);
			return;
		}
		const origBytes = readFileSync(k.path);
		const origInfo = inspectModule(origBytes);
		const { bytes: wrapped, stats } = wrapWasmStackSwitching(origBytes);

		// 1. Strict Wasm 3.0 validation via `wasm-tools validate --features all` (exit 0).
		const validation = validateWithWasmTools(wrapped);
		assert.equal(validation.ok, true, `wasm-tools validate failed on ${k.label}: ${validation.stderr}`);

		// 2. Verify task-switch host imports are eliminated & remaining imports intact.
		const wrappedInfo = inspectModule(wrapped);
		assert.equal(
			wrappedInfo.imports.some((i) => i.mod === "unkernel" && i.name === "wasm_switch_to"),
			false,
			"unkernel.wasm_switch_to must be eliminated"
		);
		assert.equal(
			wrappedInfo.imports.some((i) => i.mod === "unkernel" && i.name === "wasm_stack_drop"),
			false,
			"unkernel.wasm_stack_drop must be eliminated"
		);
		const expectedElim = k.expectSmp ? 2 : 1;
		assert.equal(stats.eliminatedImports.length, expectedElim);
		assert.equal(wrappedInfo.nImpFuncs, origInfo.nImpFuncs - expectedElim);

		// 3. Verify `__indirect_function_table` slot indices and targets are 100% invariant!
		const removedIdxs = new Set(
			origInfo.imports
				.filter(
					(i) =>
						i.kind === 0 &&
						i.mod === "unkernel" &&
						(i.name === "wasm_switch_to" || i.name === "wasm_stack_drop")
				)
				.map((i) => i.kindIdx)
		);
		assert.ok(origInfo.indirectTableEntries.length > 5000, "real kernel must have thousands of indirect table slots");
		assertIndirectTableInvariant(origInfo, wrappedInfo, removedIdxs);

		// 4. Verify all original exports & custom sections are preserved + new exports/marker added.
		for (const ex of origInfo.exports) {
			const wex = wrappedInfo.exports.find((e) => e.name === ex.name);
			assert.ok(wex, `missing preserved export "${ex.name}"`);
			assert.equal(wex.kind, ex.kind);
			if (ex.kind !== 0) {
				assert.equal(wex.idx, ex.idx, `non-func export "${ex.name}" index must not shift`);
			}
		}
		assert.ok(wrappedInfo.exports.some((e) => e.name === KW_VCPU_CONT_RUN_EXPORT));
		assert.ok(wrappedInfo.exports.some((e) => e.name === KW_CONT_DROP_TASK_EXPORT));
		assert.ok(wrappedInfo.exports.some((e) => e.name === KW_CONT_ACTIVE_COUNT_EXPORT));
		assert.ok(wrappedInfo.exports.some((e) => e.name === KW_CONT_POOL_COUNT_EXPORT));

		for (const cname of ["name", "producers", "target_features"]) {
			if (origInfo.customSecs.some((c) => c.customName === cname)) {
				assert.ok(
					wrappedInfo.customSecs.some((c) => c.customName === cname),
					`custom section "${cname}" must be preserved`
				);
			}
		}

		// 5. Verify `"kw.stack_switch"` marker metadata.
		const marker = readMarkerPayload(wrapped);
		assert.equal(marker.magic, KW_STACK_SWITCH_MAGIC);
		assert.equal(marker.version, KW_STACK_SWITCH_FORMAT_VERSION);
		assert.equal(marker.tableSize, CONT_TABLE_SIZE);
		assert.equal(marker.origImpFuncs, origInfo.nImpFuncs);
		assert.equal(marker.eliminatedImports, expectedElim);
		assert.ok((marker.flags & FLAG_HAS_SYMMETRIC_SWITCH) !== 0);
		assert.ok((marker.flags & FLAG_HAS_LIFO_RECYCLE_POOL) !== 0);
		assert.equal(Boolean(marker.flags & FLAG_HAS_STACK_DROP), k.expectSmp);
		assert.equal(Boolean(marker.flags & FLAG_HAS_SECONDARY_ENTRY), k.expectSmp);

		// 6. Verify `cont.new`, `suspend`, `resume`, `switch`, `resume_throw` are present in `wasm-tools print`.
		//    Note: the large `(data ...)` section appears at the end of `wasm-tools print`,
		//    so slice the code region right before `(data ` (or search the full printed WAT).
		const printRes = spawnSync("wasm-tools", ["print", "-"], {
			input: wrapped,
			maxBuffer: 512 * 1024 * 1024,
		});
		assert.equal(printRes.status, 0, `wasm-tools print failed on ${k.label}`);
		const printed = printRes.stdout.toString("utf8");
		const dataIdx = printed.indexOf("\n  (data ");
		const codeTailStart = Math.max(0, (dataIdx > 0 ? dataIdx : printed.length) - 64 * 1024);
		const codeTail = printed.slice(codeTailStart, dataIdx > 0 ? dataIdx : printed.length);
		assert.match(codeTail, /\bcont\.new\b/, `cont.new missing in ${k.label}`);
		assert.match(codeTail, /\bsuspend\b/, `suspend missing in ${k.label}`);
		assert.match(codeTail, /\bresume\b/, `resume missing in ${k.label}`);
		assert.match(codeTail, /\bswitch\b/, `switch missing in ${k.label}`);
		assert.match(codeTail, /\bresume_throw\b/, `resume_throw missing in ${k.label}`);
		assert.equal(
			printed.slice(0, 128 * 1024).includes('"wasm_switch_to"'),
			false,
			`wasm_switch_to import still present in ${k.label}`
		);
	});
}
