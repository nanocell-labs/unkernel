#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
//
// Spec-compliant WebAssembly 3.0 stack-switching binary wrapper for Linux 7.4
// `arch/wasm` (`vmlinux32.wasm` -> `vmlinux32-cont.wasm`, UP & SMP).
//
// Transforms host-imported cooperative task switching (`unkernel.wasm_switch_to`
// and, on SMP, `unkernel.wasm_stack_drop`) into pure in-Wasm Wasm 3.0
// continuations so every vCPU runs inside a single Wasmtime `Store` + `Instance`
// + `__indirect_function_table`:
//   - Zero shifting of existing type, table, memory, global, or tag indices.
//   - `__indirect_function_table` slot numbers are 100% invariant (only stored
//     function indices are remapped to account for eliminated switch imports).
//   - Eliminates `unkernel.wasm_switch_to` (and `unkernel.wasm_stack_drop` on
//     SMP) from the import section.
//   - **Symmetric 1-hop `switch` fast path (`is_new == 0 && prev_dead == 0`)**:
//     when switching to an already-live parked continuation (99% of context
//     switches), invokes Wasm 3.0 `switch $sym_cont $kw_switch` directly (1
//     stack switch instead of 2 through the trampoline; 0 host exits).
//   - **In-Wasm bounded LIFO continuation-stack recycling (`<= 16` warm stacks
//     per vCPU by default)**: `$kw_cont_entry` wraps task execution in a
//     recyclable worker loop (`try_table (catch $kw_task_exit)` + `suspend
//     $kw_recycle`). Exiting/dropped tasks unwind via `resume_throw` into the
//     bounded LIFO idle pool (`$idle_pool`) so `fork`/`pthread_create` pops a
//     warm stack without calling `cont.new`; excess tasks return cleanly so
//     Wasmtime frees excess stacks on 256/512 MiB containers.
//   - Preserves `"name"`, `"producers"`, `"target_features"`, and any other
//     custom sections, and appends a `"kw.stack_switch"` marker section.
//
// Usage:
//   node kernel/tools/stack-switch-wrap.mjs <in.wasm> -o <out.wasm> \
//        [--slots 4096] [--pool-cap 16] [--verify] [--json]

import { readFileSync, writeFileSync, renameSync } from "node:fs";
import { spawnSync } from "node:child_process";

export const CONT_TABLE_SIZE = 4096;
export const DEFAULT_RECYCLE_POOL_CAP = 16;

export const KW_STACK_SWITCH_CUSTOM_SECTION = "kw.stack_switch";
export const KW_STACK_SWITCH_MAGIC = "KWSS";
export const KW_STACK_SWITCH_FORMAT_VERSION = 1;

export const FLAG_HAS_STACK_DROP = 1 << 0;
export const FLAG_HAS_RESUME = 1 << 1;
export const FLAG_HAS_SECONDARY_ENTRY = 1 << 2;
export const FLAG_HAS_SYMMETRIC_SWITCH = 1 << 3;
export const FLAG_HAS_LIFO_RECYCLE_POOL = 1 << 4;

export const KW_VCPU_CONT_RUN_EXPORT = "kw_vcpu_cont_run";
export const KW_CONT_DROP_TASK_EXPORT = "kw_cont_drop_task";
export const KW_CONT_ACTIVE_COUNT_EXPORT = "kw_cont_active_count";
export const KW_CONT_POOL_COUNT_EXPORT = "kw_cont_pool_count";

export const ENTRY_MODE_START = 0;
export const ENTRY_MODE_FORK = 1;
export const ENTRY_MODE_RESUME = 2;
export const ENTRY_MODE_SECONDARY_ENTRY = 3;
export const ENTRY_MODE_SECONDARY_RESUME = 4;

// Canonical Wasm 3.0 section order (excluding custom section 0).
const SECTION_ORDER = [1, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12, 10, 11];

class Writer {
	constructor(cap = 65536) {
		this.buf = new Uint8Array(cap);
		this.n = 0;
	}
	grow(k) {
		if (this.n + k <= this.buf.length) return;
		const b = new Uint8Array(Math.max(this.buf.length * 2, this.n + k));
		b.set(this.buf.subarray(0, this.n));
		this.buf = b;
	}
	byte(v) {
		this.grow(1);
		this.buf[this.n++] = v & 0xff;
	}
	bytes(u8, s = 0, e = u8.length) {
		const len = e - s;
		if (len <= 0) return;
		this.grow(len);
		if (len < 24) {
			for (let i = 0; i < len; i++) this.buf[this.n + i] = u8[s + i];
		} else {
			this.buf.set(u8.subarray(s, e), this.n);
		}
		this.n += len;
	}
	uleb(v) {
		this.grow(10);
		do {
			let b = v % 128;
			v = Math.floor(v / 128);
			if (v) b |= 0x80;
			this.buf[this.n++] = b;
		} while (v);
	}
	sleb(v) {
		// Signed LEB128 (supports safe JS integers up to 53 bits, including s33 heap/block types).
		this.grow(10);
		let val = BigInt(v);
		while (true) {
			const b = Number(val & 0x7fn);
			val >>= 7n;
			const done = (val === 0n && (b & 0x40) === 0) || (val === -1n && (b & 0x40) !== 0);
			this.buf[this.n++] = done ? b : (b | 0x80);
			if (done) break;
		}
	}
	u16le(v) {
		this.grow(2);
		this.buf[this.n++] = v & 0xff;
		this.buf[this.n++] = (v >>> 8) & 0xff;
	}
	u32le(v) {
		this.grow(4);
		this.buf[this.n++] = v & 0xff;
		this.buf[this.n++] = (v >>> 8) & 0xff;
		this.buf[this.n++] = (v >>> 16) & 0xff;
		this.buf[this.n++] = (v >>> 24) & 0xff;
	}
	str(s) {
		const b = Buffer.from(s, "utf8");
		this.uleb(b.length);
		this.bytes(b);
	}
	section(id, payload) {
		this.byte(id);
		this.uleb(payload.length);
		this.bytes(payload);
	}
	finish() {
		return this.buf.subarray(0, this.n);
	}
}

function readUleb(w, state) {
	let v = 0, m = 1, c;
	do {
		if (state.p >= w.length) throw new Error("unexpected EOF reading uleb128");
		c = w[state.p++];
		v += (c & 0x7f) * m;
		m *= 128;
	} while (c & 0x80);
	return v;
}

function skipUleb(w, state) {
	while (w[state.p++] & 0x80) {}
}

function skipSleb(w, state) {
	while (w[state.p++] & 0x80) {}
}

function readStr(w, state) {
	const n = readUleb(w, state);
	const r = Buffer.from(w.buffer, w.byteOffset + state.p, n).toString("utf8");
	state.p += n;
	return r;
}

function skipValType(w, state) {
	const b = w[state.p++];
	if (b === 0x63 || b === 0x64) {
		skipSleb(w, state); // heaptype (s33)
	}
}

function skipFieldType(w, state) {
	const b = w[state.p];
	if (b === 0x78 || b === 0x77) { // i8, i16 packed storage types
		state.p++;
	} else {
		skipValType(w, state);
	}
	state.p++; // mutability
}

function skipSubType(w, state) {
	let form = w[state.p++];
	if (form === 0x50 || form === 0x4f) { // sub / sub final
		const nSuper = readUleb(w, state);
		for (let i = 0; i < nSuper; i++) skipUleb(w, state);
		form = w[state.p++];
	}
	if (form === 0x60) { // func
		const np = readUleb(w, state);
		for (let i = 0; i < np; i++) skipValType(w, state);
		const nr = readUleb(w, state);
		for (let i = 0; i < nr; i++) skipValType(w, state);
	} else if (form === 0x5f) { // struct
		const nf = readUleb(w, state);
		for (let i = 0; i < nf; i++) skipFieldType(w, state);
	} else if (form === 0x5e) { // array
		skipFieldType(w, state);
	} else if (form === 0x5d) { // cont
		skipUleb(w, state);
	} else {
		throw new Error(`stack-switch-wrap: unknown type form 0x${form.toString(16)} at ${state.p - 1}`);
	}
}

function skipLimits(w, state) {
	const fl = readUleb(w, state);
	skipUleb(w, state); // min
	if (fl & 1) skipUleb(w, state); // max
	if (fl & 8) skipUleb(w, state); // custom page size log2
}

function skipMemarg(w, state) {
	const align = readUleb(w, state);
	if (align & 0x40) skipUleb(w, state); // multi-memory index
	skipUleb(w, state); // offset
}

function skipBlocktype(w, state) {
	const b = w[state.p];
	if (b === 0x40 || (b >= 0x65 && b <= 0x7f)) {
		state.p++;
	} else if (b === 0x63 || b === 0x64) {
		state.p++;
		skipSleb(w, state);
	} else {
		skipSleb(w, state); // concrete typeidx (s33)
	}
}

/**
 * Walk a Wasm instruction sequence and invoke `onFuncRef(start, end, funcIdx)`
 * for every `call`, `return_call`, and `ref.func` immediate.
 */
export function walkInstructions(w, state, end, onFuncRef, stopAtEnd = false) {
	let depth = 0;
	while (state.p < end) {
		const op = w[state.p++];
		if (op === 0x0b) { // end
			if (stopAtEnd && depth === 0) return;
			if (depth > 0) depth--;
			continue;
		}
		if (op === 0x02 || op === 0x03 || op === 0x04) { // block, loop, if
			depth++;
			skipBlocktype(w, state);
			continue;
		}
		if (op === 0x1f) { // try_table
			depth++;
			skipBlocktype(w, state);
			const n = readUleb(w, state);
			for (let i = 0; i < n; i++) {
				const kind = w[state.p++];
				if (kind === 0 || kind === 1) skipUleb(w, state); // tagidx
				skipUleb(w, state); // labelidx
			}
			continue;
		}
		if (op <= 0x01 || op === 0x05 || op === 0x0f || op === 0x1a || op === 0x1b ||
			(op >= 0x45 && op <= 0xc4) || op === 0xd1 || op === 0xd3 || op === 0xd4) {
			continue;
		}
		switch (op) {
		case 0x08: // throw
		case 0x0c: case 0x0d: case 0x14: case 0x15:
		case 0x20: case 0x21: case 0x22:
		case 0x23: case 0x24: case 0x25: case 0x26:
		case 0x3f: case 0x40:
		case 0xd5: case 0xd6: // br_on_null, br_on_non_null
		case 0xe0: case 0xe2: // cont.new, suspend
			skipUleb(w, state);
			break;
		case 0xe1: // cont.bind
		case 0xe6: // switch
			skipUleb(w, state);
			skipUleb(w, state);
			break;
		case 0xe3: // resume
		case 0xe4: // resume_throw
		{
			skipUleb(w, state); // cont typeidx
			if (op === 0xe4) skipUleb(w, state); // tagidx
			const nh = readUleb(w, state);
			for (let i = 0; i < nh; i++) {
				const hkind = w[state.p++];
				skipUleb(w, state); // tagidx
				if (hkind === 0) skipUleb(w, state); // labelidx
			}
			break;
		}
		case 0x0e: { // br_table
			const n = readUleb(w, state);
			for (let i = 0; i <= n; i++) skipUleb(w, state);
			break;
		}
		case 0x10: // call
		case 0x12: // return_call
		case 0xd2: // ref.func
		{
			const s = state.p;
			const idx = readUleb(w, state);
			onFuncRef(s, state.p, idx);
			break;
		}
		case 0x11: // call_indirect
		case 0x13: // return_call_indirect
			skipUleb(w, state);
			skipUleb(w, state);
			break;
		case 0x1c: { // select t*
			const n = readUleb(w, state);
			for (let i = 0; i < n; i++) skipValType(w, state);
			break;
		}
		case 0x41: case 0x42:
			skipSleb(w, state);
			break;
		case 0x43:
			state.p += 4;
			break;
		case 0x44:
			state.p += 8;
			break;
		case 0xd0: // ref.null heaptype
			skipSleb(w, state);
			break;
		case 0xfc: {
			const sub = readUleb(w, state);
			if (sub <= 7) break;
			if (sub === 9 || sub === 11 || sub === 13 || sub === 15 || sub === 16 || sub === 17) {
				skipUleb(w, state);
			} else if (sub === 8 || sub === 10 || sub === 12 || sub === 14) {
				skipUleb(w, state);
				skipUleb(w, state);
			} else {
				throw new Error(`stack-switch-wrap: unknown 0xfc sub-opcode ${sub} at ${state.p - 1}`);
			}
			break;
		}
		case 0xfd: { // SIMD + relaxed SIMD
			const sub = readUleb(w, state);
			if (sub <= 11 || sub === 92 || sub === 93) {
				skipMemarg(w, state);
			} else if (sub === 12 || sub === 13) {
				state.p += 16;
			} else if (sub >= 21 && sub <= 34) {
				state.p += 1;
			} else if (sub >= 84 && sub <= 91) {
				skipMemarg(w, state);
				state.p += 1;
			}
			break;
		}
		case 0xfe: { // Threads / Atomics
			const sub = readUleb(w, state);
			if (sub === 3) {
				state.p += 1; // atomic.fence reserved 0x00
			} else {
				skipMemarg(w, state);
			}
			break;
		}
		default:
			if (op >= 0x28 && op <= 0x3e) {
				skipMemarg(w, state);
			} else {
				throw new Error(`stack-switch-wrap: unknown opcode 0x${op.toString(16)} at ${state.p - 1}`);
			}
			break;
		}
	}
}

function rewriteExprSlice(w, start, end, oldToNew) {
	const state = { p: start };
	const edits = [];
	walkInstructions(w, state, end, (s, e, idx) => {
		const nidx = oldToNew[idx];
		if (nidx !== idx) edits.push([s, e, nidx]);
	}, false);
	if (edits.length === 0) return { bytes: w.subarray(start, end), rewrittenRefs: 0 };
	const out = new Writer(end - start + 32);
	let last = start;
	for (const [s, e, nidx] of edits) {
		out.bytes(w, last, s);
		out.uleb(nidx);
		last = e;
	}
	out.bytes(w, last, end);
	return { bytes: out.finish(), rewrittenRefs: edits.length };
}

function rewriteInitExpr(w, state, limit, oldToNew) {
	const start = state.p;
	const edits = [];
	walkInstructions(w, state, limit, (s, e, idx) => {
		const nidx = oldToNew[idx];
		if (nidx !== idx) edits.push([s, e, nidx]);
	}, true);
	const end = state.p;
	if (edits.length === 0) return w.subarray(start, end);
	const out = new Writer(end - start + 16);
	let last = start;
	for (const [s, e, nidx] of edits) {
		out.bytes(w, last, s);
		out.uleb(nidx);
		last = e;
	}
	out.bytes(w, last, end);
	return out.finish();
}

/**
 * Inspect top-level Wasm binary metadata (sections, types, rec-groups, imports,
 * exports, tables, memories, globals, tags, function counts, and
 * `__indirect_function_table` element slots).
 */
export function inspectModule(w) {
	if (w.length < 8 || w[0] !== 0 || w[1] !== 0x61 || w[2] !== 0x73 || w[3] !== 0x6d) {
		throw new Error("not a WebAssembly module");
	}
	const secs = [];
	const secsById = new Map();
	const customSecs = [];
	const state = { p: 8 };

	let origTypeSectionEntries = 0;
	let origTypeCount = 0;
	let typeEntriesStart = 0;
	let typeEntriesEnd = 0;

	const imports = [];
	let nImpFuncs = 0, nImpTables = 0, nImpMems = 0, nImpGlobals = 0, nImpTags = 0;
	let nDefFuncs = 0, nDefTables = 0, nDefMems = 0, nDefGlobals = 0, nDefTags = 0;

	const funcTypeIds = [];
	const exports = [];
	const bodies = [];
	const funcNames = new Map();
	const indirectTableEntries = [];

	while (state.p < w.length) {
		const start = state.p;
		const id = w[state.p++];
		const size = readUleb(w, state);
		const payloadStart = state.p;
		const end = payloadStart + size;
		let customName = null;

		if (id === 0) {
			const ns = { p: payloadStart };
			customName = readStr(w, ns);
			if (customName === "name") {
				while (ns.p < end) {
					const sub = w[ns.p++];
					const ssz = readUleb(w, ns);
					const se = ns.p + ssz;
					if (sub === 1) {
						const count = readUleb(w, ns);
						for (let i = 0; i < count; i++) {
							const idx = readUleb(w, ns);
							funcNames.set(idx, readStr(w, ns));
						}
					}
					ns.p = se;
				}
			}
			customSecs.push({ id, customName, start, payloadStart, end });
		} else if (id === 1) {
			const s = { p: payloadStart };
			origTypeSectionEntries = readUleb(w, s);
			typeEntriesStart = s.p;
			typeEntriesEnd = end;
			for (let i = 0; i < origTypeSectionEntries; i++) {
				if (w[s.p] === 0x4e) { // explicit rec group
					s.p++;
					const m = readUleb(w, s);
					for (let j = 0; j < m; j++) {
						skipSubType(w, s);
						origTypeCount++;
					}
				} else {
					skipSubType(w, s);
					origTypeCount++;
				}
			}
		} else if (id === 2) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) {
				const entryStart = s.p;
				const mod = readStr(w, s);
				const name = readStr(w, s);
				const kind = w[s.p++];
				let kindIdx = -1;
				let typeIdx = -1;
				if (kind === 0) {
					typeIdx = readUleb(w, s);
					kindIdx = nImpFuncs++;
				} else if (kind === 1) {
					skipValType(w, s);
					skipLimits(w, s);
					kindIdx = nImpTables++;
				} else if (kind === 2) {
					skipLimits(w, s);
					kindIdx = nImpMems++;
				} else if (kind === 3) {
					skipValType(w, s);
					s.p++; // mutability
					kindIdx = nImpGlobals++;
				} else if (kind === 4) {
					s.p++; // tag attribute
					typeIdx = readUleb(w, s);
					kindIdx = nImpTags++;
				} else {
					throw new Error(`stack-switch-wrap: unknown import kind ${kind}`);
				}
				imports.push({ mod, name, kind, kindIdx, typeIdx, entryStart, entryEnd: s.p });
			}
		} else if (id === 3) {
			const s = { p: payloadStart };
			nDefFuncs = readUleb(w, s);
			for (let i = 0; i < nDefFuncs; i++) funcTypeIds.push(readUleb(w, s));
		} else if (id === 4) {
			const s = { p: payloadStart };
			nDefTables = readUleb(w, s);
		} else if (id === 5) {
			const s = { p: payloadStart };
			nDefMems = readUleb(w, s);
		} else if (id === 13) {
			const s = { p: payloadStart };
			nDefTags = readUleb(w, s);
		} else if (id === 6) {
			const s = { p: payloadStart };
			nDefGlobals = readUleb(w, s);
		} else if (id === 7) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) {
				const name = readStr(w, s);
				const kind = w[s.p++];
				const idx = readUleb(w, s);
				exports.push({ name, kind, idx });
			}
		} else if (id === 9) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) {
				const flags = readUleb(w, s);
				let tableIdx = 0;
				let offset = 0;
				if (flags === 2 || flags === 6) tableIdx = readUleb(w, s);
				if (flags === 0 || flags === 2 || flags === 4 || flags === 6) {
					const exprStart = s.p;
					if (w[exprStart] === 0x41) {
						const os = { p: exprStart + 1 };
						offset = readUleb(w, os);
					}
					walkInstructions(w, s, end, () => {}, true);
				}
				if (flags === 1 || flags === 2 || flags === 3) {
					s.p++; // elemkind
				} else if (flags === 5 || flags === 6 || flags === 7) {
					skipValType(w, s);
				}
				const n = readUleb(w, s);
				if (flags <= 3) {
					for (let k = 0; k < n; k++) {
						const fidx = readUleb(w, s);
						if ((flags === 0 || flags === 2) && tableIdx === 0) {
							indirectTableEntries.push({ slot: offset + k, funcIdx: fidx });
						}
					}
				} else {
					for (let k = 0; k < n; k++) {
						walkInstructions(w, s, end, () => {}, true);
					}
				}
			}
		} else if (id === 10) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) {
				const bsz = readUleb(w, s);
				bodies.push([s.p, s.p + bsz]);
				s.p += bsz;
			}
		}

		const rec = { id, customName, start, payloadStart, end };
		secs.push(rec);
		if (id !== 0) secsById.set(id, rec);
		state.p = end;
	}

	return {
		secs,
		secsById,
		customSecs,
		origTypeSectionEntries,
		origTypeCount,
		typeEntriesStart,
		typeEntriesEnd,
		imports,
		nImpFuncs,
		nImpTables,
		nImpMems,
		nImpGlobals,
		nImpTags,
		nDefFuncs,
		nDefTables,
		nDefMems,
		nDefGlobals,
		nDefTags,
		origTableCount: nImpTables + nDefTables,
		origMemCount: nImpMems + nDefMems,
		origGlobalCount: nImpGlobals + nDefGlobals,
		origTagCount: nImpTags + nDefTags,
		funcTypeIds,
		exports,
		bodies,
		funcNames,
		indirectTableEntries,
	};
}

function encodeFuncBody(localsSpec, codeWriter) {
	const body = new Writer(codeWriter.n + 32);
	body.uleb(localsSpec.length);
	for (const loc of localsSpec) {
		body.uleb(loc.count);
		body.bytes(loc.typeBytes);
	}
	const code = codeWriter.finish();
	body.bytes(code);
	body.byte(0x0b); // end of function
	return body.finish();
}

function encodeRefNullType(typeIdx) {
	const w = new Writer(8);
	w.byte(0x63); // (ref null $t)
	w.sleb(typeIdx);
	return w.finish();
}

function emitMemI64Load(cw, memIdx) {
	cw.byte(0x29); // i64.load
	cw.uleb(0x40 | 3); // align = 2^3 = 8 bytes, multi-memory bit set
	cw.uleb(memIdx);
	cw.uleb(0);
}

function emitMemI64Store(cw, memIdx) {
	cw.byte(0x37); // i64.store
	cw.uleb(0x40 | 3); // align = 2^3 = 8 bytes, multi-memory bit set
	cw.uleb(memIdx);
	cw.uleb(0);
}

function emitHashKey(cw, keyLocal, hashLocal, mask) {
	cw.byte(0x20); cw.uleb(keyLocal);
	cw.byte(0x42); cw.sleb(3);
	cw.byte(0x88); // i64.shr_u
	cw.byte(0xa7); // i32.wrap_i64
	cw.byte(0x41); cw.sleb(-1640531527); // golden ratio hash constant
	cw.byte(0x6c); // i32.mul
	cw.byte(0x41); cw.sleb(mask);
	cw.byte(0x71); // i32.and
	cw.byte(0x21); cw.uleb(hashLocal);
}

function buildSlotFindBody(keyMemIdx, tableSize) {
	const mask = tableSize - 1;
	const cw = new Writer(128);
	// param 0: key (i64)
	// local 1: hash (i32), 2: i (i32), 3: slot (i32), 4: k (i64)
	emitHashKey(cw, 0, 1, mask);
	cw.byte(0x03); cw.byte(0x40); // loop $probe
	{
		cw.byte(0x20); cw.uleb(1);
		cw.byte(0x20); cw.uleb(2);
		cw.byte(0x6a);
		cw.byte(0x41); cw.sleb(mask);
		cw.byte(0x71);
		cw.byte(0x22); cw.uleb(3); // slot

		cw.byte(0x41); cw.sleb(3);
		cw.byte(0x74);
		emitMemI64Load(cw, keyMemIdx);
		cw.byte(0x22); cw.uleb(4); // k

		cw.byte(0x20); cw.uleb(0);
		cw.byte(0x51); // i64.eq
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(3);
			cw.byte(0x0f);
		}
		cw.byte(0x0b);

		cw.byte(0x20); cw.uleb(4);
		cw.byte(0x50); // i64.eqz
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x41); cw.sleb(-1);
			cw.byte(0x0f);
		}
		cw.byte(0x0b);

		cw.byte(0x20); cw.uleb(2);
		cw.byte(0x41); cw.sleb(1);
		cw.byte(0x6a);
		cw.byte(0x22); cw.uleb(2);
		cw.byte(0x41); cw.sleb(tableSize);
		cw.byte(0x49); // i32.lt_u
		cw.byte(0x0d); cw.uleb(0);
	}
	cw.byte(0x0b);
	cw.byte(0x41); cw.sleb(-1);
	return encodeFuncBody(
		[
			{ count: 3, typeBytes: Uint8Array.of(0x7f) },
			{ count: 1, typeBytes: Uint8Array.of(0x7e) },
		],
		cw
	);
}

function buildSlotInsertBody(keyMemIdx, contTableIdx, gActiveCnt, tableSize) {
	const mask = tableSize - 1;
	const cw = new Writer(256);
	// param 0: key (i64), param 1: cont (ref null $tySymCont)
	// local 2: hash (i32), 3: i (i32), 4: slot (i32), 5: first_tomb (i32), 6: dst (i32), 7: k (i64)
	cw.byte(0x41); cw.sleb(-1);
	cw.byte(0x21); cw.uleb(5); // first_tomb = -1
	emitHashKey(cw, 0, 2, mask);

	cw.byte(0x03); cw.byte(0x40); // loop $probe
	{
		cw.byte(0x20); cw.uleb(2);
		cw.byte(0x20); cw.uleb(3);
		cw.byte(0x6a);
		cw.byte(0x41); cw.sleb(mask);
		cw.byte(0x71);
		cw.byte(0x22); cw.uleb(4); // slot

		cw.byte(0x41); cw.sleb(3);
		cw.byte(0x74);
		emitMemI64Load(cw, keyMemIdx);
		cw.byte(0x22); cw.uleb(7); // k

		// Existing key match: update slot in place.
		cw.byte(0x20); cw.uleb(0);
		cw.byte(0x51);
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(4);
			cw.byte(0x20); cw.uleb(1);
			cw.byte(0x26); cw.uleb(contTableIdx);
			cw.byte(0x20); cw.uleb(4);
			cw.byte(0x0f);
		}
		cw.byte(0x0b);

		// Empty slot: insert at first_tomb >= 0 ? first_tomb : slot.
		cw.byte(0x20); cw.uleb(7);
		cw.byte(0x50);
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(5);
			cw.byte(0x20); cw.uleb(4);
			cw.byte(0x20); cw.uleb(5);
			cw.byte(0x41); cw.sleb(0);
			cw.byte(0x4e); // i32.ge_s
			cw.byte(0x1b); // select
			cw.byte(0x22); cw.uleb(6); // dst

			cw.byte(0x41); cw.sleb(3);
			cw.byte(0x74);
			cw.byte(0x20); cw.uleb(0);
			emitMemI64Store(cw, keyMemIdx);

			cw.byte(0x20); cw.uleb(6);
			cw.byte(0x20); cw.uleb(1);
			cw.byte(0x26); cw.uleb(contTableIdx);

			cw.byte(0x23); cw.uleb(gActiveCnt);
			cw.byte(0x41); cw.sleb(1);
			cw.byte(0x6a);
			cw.byte(0x24); cw.uleb(gActiveCnt);

			cw.byte(0x20); cw.uleb(6);
			cw.byte(0x0f);
		}
		cw.byte(0x0b);

		// Track first tombstone (-1).
		cw.byte(0x20); cw.uleb(7);
		cw.byte(0x42); cw.sleb(-1);
		cw.byte(0x51);
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(5);
			cw.byte(0x41); cw.sleb(0);
			cw.byte(0x48);
			cw.byte(0x04); cw.byte(0x40);
			{
				cw.byte(0x20); cw.uleb(4);
				cw.byte(0x21); cw.uleb(5);
			}
			cw.byte(0x0b);
		}
		cw.byte(0x0b);

		cw.byte(0x20); cw.uleb(3);
		cw.byte(0x41); cw.sleb(1);
		cw.byte(0x6a);
		cw.byte(0x22); cw.uleb(3);
		cw.byte(0x41); cw.sleb(tableSize);
		cw.byte(0x49);
		cw.byte(0x0d); cw.uleb(0);
	}
	cw.byte(0x0b);

	cw.byte(0x20); cw.uleb(5);
	cw.byte(0x41); cw.sleb(0);
	cw.byte(0x4e);
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x20); cw.uleb(5);
		cw.byte(0x41); cw.sleb(3);
		cw.byte(0x74);
		cw.byte(0x20); cw.uleb(0);
		emitMemI64Store(cw, keyMemIdx);

		cw.byte(0x20); cw.uleb(5);
		cw.byte(0x20); cw.uleb(1);
		cw.byte(0x26); cw.uleb(contTableIdx);

		cw.byte(0x23); cw.uleb(gActiveCnt);
		cw.byte(0x41); cw.sleb(1);
		cw.byte(0x6a);
		cw.byte(0x24); cw.uleb(gActiveCnt);

		cw.byte(0x20); cw.uleb(5);
		cw.byte(0x0f);
	}
	cw.byte(0x0b);

	cw.byte(0x00); // unreachable (4096 live parked tasks exceeded)
	return encodeFuncBody(
		[
			{ count: 5, typeBytes: Uint8Array.of(0x7f) },
			{ count: 1, typeBytes: Uint8Array.of(0x7e) },
		],
		cw
	);
}

function buildSlotTakeBody(fnSlotFind, keyMemIdx, contTableIdx, tySymCont, gActiveCnt) {
	const cw = new Writer(96);
	// param 0: key (i64) -> (ref null $tySymCont)
	// local 1: slot (i32), local 2: c (ref null $tySymCont)
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0x10); cw.uleb(fnSlotFind);
	cw.byte(0x22); cw.uleb(1);

	cw.byte(0x41); cw.sleb(0);
	cw.byte(0x48); // i32.lt_s
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0xd0); cw.sleb(tySymCont);
		cw.byte(0x0f);
	}
	cw.byte(0x0b);

	cw.byte(0x20); cw.uleb(1);
	cw.byte(0x25); cw.uleb(contTableIdx);
	cw.byte(0x21); cw.uleb(2);

	cw.byte(0x20); cw.uleb(1);
	cw.byte(0xd0); cw.sleb(tySymCont);
	cw.byte(0x26); cw.uleb(contTableIdx);

	cw.byte(0x20); cw.uleb(1);
	cw.byte(0x41); cw.sleb(3);
	cw.byte(0x74);
	cw.byte(0x42); cw.sleb(-1);
	emitMemI64Store(cw, keyMemIdx);

	cw.byte(0x23); cw.uleb(gActiveCnt);
	cw.byte(0x41); cw.sleb(1);
	cw.byte(0x6b);
	cw.byte(0x24); cw.uleb(gActiveCnt);

	cw.byte(0x20); cw.uleb(2);
	return encodeFuncBody(
		[
			{ count: 1, typeBytes: Uint8Array.of(0x7f) },
			{ count: 1, typeBytes: encodeRefNullType(tySymCont) },
		],
		cw
	);
}

/**
 * Unwind a dead/dropped continuation via `resume_throw $sym_cont $kw_task_exit`
 * and push its clean, empty `VMContinuationStack` onto the bounded LIFO idle
 * pool (`$idle_pool[0..poolCap-1]`). When the pool is full (`$gPoolSp >= poolCap`),
 * simply drops the continuation so Wasmtime frees the excess stack immediately.
 */
function buildTryRecycleBody({
	tySymCont,
	tyTaskCont,
	tyOnRecycleBlk,
	exitTagIdx,
	recycleTagIdx,
	idlePoolTableIdx,
	gPoolSp,
	poolCap,
}) {
	const cw = new Writer(112);
	// param 0: dead (ref null $tySymCont)
	// local 1: warm (ref null $tyTaskCont), local 2: sp (i32)
	if (poolCap <= 0) {
		return encodeFuncBody([], cw);
	}
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0xd1); // ref.is_null
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x0f);
	}
	cw.byte(0x0b);

	cw.byte(0x23); cw.uleb(gPoolSp);
	cw.byte(0x41); cw.sleb(poolCap);
	cw.byte(0x49); // i32.lt_u
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x02); cw.sleb(tyOnRecycleBlk); // block $on_recycle (result (ref $tyTaskCont))
		{
			cw.byte(0x20); cw.uleb(0);
			cw.byte(0xe4); cw.uleb(tySymCont); cw.uleb(exitTagIdx); // resume_throw $tySymCont $kw_task_exit
			cw.uleb(1);                                             // 1 handler
			cw.byte(0x00); cw.uleb(recycleTagIdx); cw.uleb(0);      // on $kw_recycle -> $on_recycle
			cw.byte(0x0f); // if task returned cleanly without suspending, nothing to pool
		}
		cw.byte(0x0b);

		cw.byte(0x21); cw.uleb(1); // warm
		cw.byte(0x23); cw.uleb(gPoolSp);
		cw.byte(0x22); cw.uleb(2); // sp
		cw.byte(0x20); cw.uleb(1);
		cw.byte(0x26); cw.uleb(idlePoolTableIdx); // table.set $idle_pool[sp] = warm

		cw.byte(0x20); cw.uleb(2);
		cw.byte(0x41); cw.sleb(1);
		cw.byte(0x6a);
		cw.byte(0x24); cw.uleb(gPoolSp); // gPoolSp = sp + 1
	}
	cw.byte(0x0b);

	return encodeFuncBody(
		[
			{ count: 1, typeBytes: encodeRefNullType(tyTaskCont) },
			{ count: 1, typeBytes: Uint8Array.of(0x7f) },
		],
		cw
	);
}

function buildSlotDropBody(fnSlotTake, fnTryRecycle, tySymCont) {
	const cw = new Writer(48);
	// param 0: key (i64)
	// local 1: c (ref null $tySymCont)
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0x10); cw.uleb(fnSlotTake);
	cw.byte(0x22); cw.uleb(1);
	cw.byte(0xd1); // ref.is_null
	cw.byte(0x45); // !is_null
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x20); cw.uleb(1);
		cw.byte(0x10); cw.uleb(fnTryRecycle);
	}
	cw.byte(0x0b);
	return encodeFuncBody([{ count: 1, typeBytes: encodeRefNullType(tySymCont) }], cw);
}

/**
 * Replaces `unkernel.wasm_switch_to(prev, next, is_new, prev_dead) -> i64`:
 *  1. Self-switch (`prev == next && is_new == 0 && prev_dead == 0`): immediate
 *     `return prev` (0 stack switches).
 *  2. Symmetric fast path (`is_new == 0 && prev_dead == 0` and `next` is parked):
 *     ONE single Wasm 3.0 `switch $sym_cont $kw_switch` directly into `next`,
 *     passing `(prev, self_cont)` with 0 trampoline round-trips and 0 host exits!
 *  3. Slow path (`is_new != 0 || prev_dead != 0 || target == null`): suspends
 *     on `$kw_yield` to `$kw_vcpu_cont_run` for fork/recycle/exit handling.
 */
function buildInternalSwitchBody({
	tySymCont,
	switchTagIdx,
	yieldTagIdx,
	fnSlotInsert,
	fnSlotTake,
}) {
	const cw = new Writer(192);
	// param 0: prev (i64), 1: next (i64), 2: is_new (i32), 3: prev_dead (i32) -> i64
	// local 4: target (ref null $tySymCont), 5: from (i64), 6: from_cont (ref null $tySymCont)

	// 1. Fast path: self-switch (0 stack switches).
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0x20); cw.uleb(1);
	cw.byte(0x51); // prev == next
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x20); cw.uleb(2);
		cw.byte(0x20); cw.uleb(3);
		cw.byte(0x72); // is_new | prev_dead
		cw.byte(0x45); // == 0
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(0);
			cw.byte(0x0f); // return prev
		}
		cw.byte(0x0b);
	}
	cw.byte(0x0b);

	// 2. Fast path: symmetric 1-hop `switch` directly to already-live parked `next`.
	cw.byte(0x20); cw.uleb(2);
	cw.byte(0x20); cw.uleb(3);
	cw.byte(0x72); // is_new | prev_dead
	cw.byte(0x45); // == 0
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x20); cw.uleb(1);
		cw.byte(0x10); cw.uleb(fnSlotTake);
		cw.byte(0x22); cw.uleb(4); // target = slot_take(next)
		cw.byte(0xd1); // ref.is_null
		cw.byte(0x45); // !is_null
		cw.byte(0x04); cw.byte(0x40);
		{
			// Symmetric 1-hop switch directly to `target`, passing `(prev, self_cont)`!
			cw.byte(0x20); cw.uleb(0);
			cw.byte(0x20); cw.uleb(4);
			cw.byte(0xe6); cw.uleb(tySymCont); cw.uleb(switchTagIdx); // switch $sym_cont $kw_switch
			cw.byte(0x21); cw.uleb(6); // from_cont
			cw.byte(0x21); cw.uleb(5); // from

			// Park the task that switched to us if it handed over a live continuation.
			cw.byte(0x20); cw.uleb(6);
			cw.byte(0xd1);
			cw.byte(0x45);
			cw.byte(0x04); cw.byte(0x40);
			{
				cw.byte(0x20); cw.uleb(5);
				cw.byte(0x20); cw.uleb(6);
				cw.byte(0x10); cw.uleb(fnSlotInsert);
				cw.byte(0x1a); // drop slot idx
			}
			cw.byte(0x0b);

			cw.byte(0x20); cw.uleb(5);
			cw.byte(0x0f); // return from
		}
		cw.byte(0x0b);
	}
	cw.byte(0x0b);

	// 3. Slow path (is_new != 0, prev_dead != 0, or missing target): suspend to trampoline.
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0x20); cw.uleb(1);
	cw.byte(0x20); cw.uleb(2);
	cw.byte(0x20); cw.uleb(3);
	cw.byte(0xe2); cw.uleb(yieldTagIdx); // suspend $kw_yield -> (from, from_cont)
	cw.byte(0x21); cw.uleb(6); // from_cont
	cw.byte(0x21); cw.uleb(5); // from

	cw.byte(0x20); cw.uleb(6);
	cw.byte(0xd1);
	cw.byte(0x45);
	cw.byte(0x04); cw.byte(0x40);
	{
		cw.byte(0x20); cw.uleb(5);
		cw.byte(0x20); cw.uleb(6);
		cw.byte(0x10); cw.uleb(fnSlotInsert);
		cw.byte(0x1a);
	}
	cw.byte(0x0b);

	cw.byte(0x20); cw.uleb(5);
	return encodeFuncBody(
		[
			{ count: 1, typeBytes: encodeRefNullType(tySymCont) },
			{ count: 1, typeBytes: Uint8Array.of(0x7e) },
			{ count: 1, typeBytes: encodeRefNullType(tySymCont) },
		],
		cw
	);
}

/**
 * Recyclable worker entry (`$kw_cont_entry(mode: i32)`):
 * Runs the requested kernel task entrypoint inside `try_table (catch $kw_task_exit)`.
 * When a dying task is unwound via `resume_throw`, this loop parks the now-empty
 * warm continuation stack in the LIFO pool via `suspend $kw_recycle` (if below
 * `poolCap`) and loops straight into the next forked task with zero `cont.new`!
 */
function buildContEntryBody(entries, gForkPrev, gForkNext, gPoolSp, exitTagIdx, recycleTagIdx, poolCap) {
	const cw = new Writer(160);
	// param 0: mode (i32)
	// local 1: cur_mode (i32)
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0x21); cw.uleb(1);

	cw.byte(0x03); cw.byte(0x40); // loop $worker
	{
		cw.byte(0x02); cw.byte(0x40); // block $on_exit
		{
			// try_table (catch $kw_task_exit $on_exit)
			cw.byte(0x1f); cw.byte(0x40);
			cw.uleb(1); // 1 catch clause
			cw.byte(0x00); cw.uleb(exitTagIdx); cw.uleb(0); // catch $kw_task_exit -> $on_exit
			{
				if (entries.start >= 0) {
					cw.byte(0x20); cw.uleb(1);
					cw.byte(0x45); // mode == 0
					cw.byte(0x04); cw.byte(0x40);
					{
						cw.byte(0x10); cw.uleb(entries.start);
						cw.byte(0x0f); // normal return exits vCPU cleanly
					}
					cw.byte(0x0b);
				}
				if (entries.retFromFork >= 0) {
					cw.byte(0x20); cw.uleb(1);
					cw.byte(0x41); cw.sleb(ENTRY_MODE_FORK);
					cw.byte(0x46);
					cw.byte(0x04); cw.byte(0x40);
					{
						cw.byte(0x23); cw.uleb(gForkPrev);
						cw.byte(0x23); cw.uleb(gForkNext);
						cw.byte(0x10); cw.uleb(entries.retFromFork);
						cw.byte(0x0f);
					}
					cw.byte(0x0b);
				}
				if (entries.kwResume >= 0) {
					cw.byte(0x20); cw.uleb(1);
					cw.byte(0x41); cw.sleb(ENTRY_MODE_RESUME);
					cw.byte(0x46);
					cw.byte(0x04); cw.byte(0x40);
					{
						cw.byte(0x10); cw.uleb(entries.kwResume);
						cw.byte(0x0f);
					}
					cw.byte(0x0b);
				}
				if (entries.kwSecondaryEntry >= 0) {
					cw.byte(0x20); cw.uleb(1);
					cw.byte(0x41); cw.sleb(ENTRY_MODE_SECONDARY_ENTRY);
					cw.byte(0x46);
					cw.byte(0x04); cw.byte(0x40);
					{
						cw.byte(0x23); cw.uleb(gForkNext);
						cw.byte(0x10); cw.uleb(entries.kwSecondaryEntry);
						cw.byte(0x0f);
					}
					cw.byte(0x0b);
				}
				if (entries.kwSecondaryResume >= 0) {
					cw.byte(0x20); cw.uleb(1);
					cw.byte(0x41); cw.sleb(ENTRY_MODE_SECONDARY_RESUME);
					cw.byte(0x46);
					cw.byte(0x04); cw.byte(0x40);
					{
						cw.byte(0x23); cw.uleb(gForkNext);
						cw.byte(0x10); cw.uleb(entries.kwSecondaryResume);
						cw.byte(0x0f);
					}
					cw.byte(0x0b);
				}
				cw.byte(0x00); // unreachable for unknown entry mode
			}
			cw.byte(0x0b); // end try_table
			cw.byte(0x0f); // return cleanly
		}
		cw.byte(0x0b); // end block $on_exit

		// Unwound dying task: return (dropping stack) if idle pool is already full.
		if (poolCap <= 0) {
			cw.byte(0x0f);
		} else {
			cw.byte(0x23); cw.uleb(gPoolSp);
			cw.byte(0x41); cw.sleb(poolCap);
			cw.byte(0x4f); // i32.ge_u
			cw.byte(0x04); cw.byte(0x40);
			{
				cw.byte(0x0f);
			}
			cw.byte(0x0b);

			// Park clean warm continuation into LIFO idle pool; resume receives next mode.
			cw.byte(0xe2); cw.uleb(recycleTagIdx); // suspend $kw_recycle -> i32
			cw.byte(0x21); cw.uleb(1);
			cw.byte(0x0c); cw.uleb(0); // br $worker
		}
	}
	cw.byte(0x0b); // end loop $worker
	return encodeFuncBody([{ count: 1, typeBytes: Uint8Array.of(0x7f) }], cw);
}

function buildVcpuContRunBody({
	tyTaskCont,
	tySymCont,
	tyOnYieldBlk,
	switchTagIdx,
	yieldTagIdx,
	idlePoolTableIdx,
	gForkPrev,
	gForkNext,
	gPoolSp,
	fnContEntry,
	fnSlotInsert,
	fnSlotTake,
	fnSlotDrop,
	fnTryRecycle,
	poolCap,
}) {
	const cw = new Writer(320);
	// param 0: entry_mode (i32), param 1: initial_arg (i64) -> i32
	// local 2: use_fresh (i32), 3: fresh_mode (i32), 4: is_new (i32), 5: prev_dead (i32), 6: sp (i32)
	// local 7: prev (i64), 8: next (i64), 9: resume_val (i64)
	// local 10: cur_cont (ref null $tySymCont), 11: prev_cont (ref null $tySymCont)
	// local 12: fresh_cont (ref null $tyTaskCont)

	cw.byte(0x42); cw.sleb(0);
	cw.byte(0x24); cw.uleb(gForkPrev);
	cw.byte(0x20); cw.uleb(1);
	cw.byte(0x24); cw.uleb(gForkNext);
	cw.byte(0x41); cw.sleb(1);
	cw.byte(0x21); cw.uleb(2); // use_fresh = 1
	cw.byte(0x20); cw.uleb(0);
	cw.byte(0x21); cw.uleb(3); // fresh_mode = entry_mode

	cw.byte(0x03); cw.byte(0x40); // loop $sched
	{
		cw.byte(0x02); cw.sleb(tyOnYieldBlk); // block $on_yield (result i64 i64 i32 i32 (ref $tySymCont))
		{
			cw.byte(0x20); cw.uleb(2); // if (use_fresh)
			cw.byte(0x04); cw.byte(0x40);
			{
				// Pop warm recycled stack from LIFO idle pool if available; else cont.new.
				if (poolCap > 0) {
					cw.byte(0x23); cw.uleb(gPoolSp);
					cw.byte(0x41); cw.sleb(0);
					cw.byte(0x4b); // i32.gt_u
					cw.byte(0x04); cw.byte(0x40);
					{
						cw.byte(0x23); cw.uleb(gPoolSp);
						cw.byte(0x41); cw.sleb(1);
						cw.byte(0x6b);
						cw.byte(0x22); cw.uleb(6); // sp = pool_sp - 1
						cw.byte(0x24); cw.uleb(gPoolSp);

						cw.byte(0x20); cw.uleb(6);
						cw.byte(0x25); cw.uleb(idlePoolTableIdx);
						cw.byte(0x21); cw.uleb(12); // fresh_cont

						cw.byte(0x20); cw.uleb(6);
						cw.byte(0xd0); cw.sleb(tyTaskCont);
						cw.byte(0x26); cw.uleb(idlePoolTableIdx);
					}
					cw.byte(0x05);
					{
						cw.byte(0xd2); cw.uleb(fnContEntry);
						cw.byte(0xe0); cw.uleb(tyTaskCont); // cont.new $tyTaskCont
						cw.byte(0x21); cw.uleb(12);
					}
					cw.byte(0x0b);
				} else {
					cw.byte(0xd2); cw.uleb(fnContEntry);
					cw.byte(0xe0); cw.uleb(tyTaskCont);
					cw.byte(0x21); cw.uleb(12);
				}

				// resume $tyTaskCont (on $kw_yield $on_yield) (on $kw_switch switch) (fresh_mode) (fresh_cont)
				cw.byte(0x20); cw.uleb(3);
				cw.byte(0x20); cw.uleb(12);
				cw.byte(0xd0); cw.sleb(tyTaskCont);
				cw.byte(0x21); cw.uleb(12); // clear local ref before resume
				cw.byte(0xe3); cw.uleb(tyTaskCont);
				cw.uleb(2);                                        // 2 handlers
				cw.byte(0x00); cw.uleb(yieldTagIdx); cw.uleb(1);   // on $kw_yield -> $on_yield (depth 1)
				cw.byte(0x01); cw.uleb(switchTagIdx);              // on $kw_switch switch (1-hop symmetric fast path!)
			}
			cw.byte(0x05); // else
			{
				// resume $tySymCont (on $kw_yield $on_yield) (on $kw_switch switch) (resume_val) (null) (cur_cont)
				cw.byte(0x20); cw.uleb(9);
				cw.byte(0xd0); cw.sleb(tySymCont); // from_cont = null (already parked/recycled by trampoline)
				cw.byte(0x20); cw.uleb(10);
				cw.byte(0xd0); cw.sleb(tySymCont);
				cw.byte(0x21); cw.uleb(10); // clear local ref before resume
				cw.byte(0xe3); cw.uleb(tySymCont);
				cw.uleb(2);                                        // 2 handlers
				cw.byte(0x00); cw.uleb(yieldTagIdx); cw.uleb(1);   // on $kw_yield -> $on_yield (depth 1)
				cw.byte(0x01); cw.uleb(switchTagIdx);              // on $kw_switch switch
			}
			cw.byte(0x0b); // end if

			// Active task completed normally -> exit vCPU cleanly.
			cw.byte(0x41); cw.sleb(0);
			cw.byte(0x0f);
		}
		cw.byte(0x0b); // end block $on_yield

		// Stack: [prev: i64, next: i64, is_new: i32, prev_dead: i32, prev_cont: (ref $tySymCont)]
		cw.byte(0x21); cw.uleb(11); // prev_cont
		cw.byte(0x21); cw.uleb(5);  // prev_dead
		cw.byte(0x21); cw.uleb(4);  // is_new
		cw.byte(0x21); cw.uleb(8);  // next
		cw.byte(0x21); cw.uleb(7);  // prev

		// Park or recycle prev continuation.
		cw.byte(0x20); cw.uleb(5); // if (prev_dead != 0)
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(7);
			cw.byte(0x10); cw.uleb(fnSlotDrop);
			cw.byte(0x20); cw.uleb(11);
			cw.byte(0x10); cw.uleb(fnTryRecycle); // recycle warm stack into LIFO pool if < poolCap
		}
		cw.byte(0x05);
		{
			cw.byte(0x20); cw.uleb(7);
			cw.byte(0x20); cw.uleb(11);
			cw.byte(0x10); cw.uleb(fnSlotInsert);
			cw.byte(0x1a);
		}
		cw.byte(0x0b);

		// Release prev_cont local reference before resuming next.
		cw.byte(0xd0); cw.sleb(tySymCont);
		cw.byte(0x21); cw.uleb(11);

		// Transition to next task (0 host exits).
		cw.byte(0x20); cw.uleb(4); // if (is_new != 0)
		cw.byte(0x04); cw.byte(0x40);
		{
			cw.byte(0x20); cw.uleb(8);
			cw.byte(0x10); cw.uleb(fnSlotDrop);
			cw.byte(0x20); cw.uleb(7);
			cw.byte(0x24); cw.uleb(gForkPrev);
			cw.byte(0x20); cw.uleb(8);
			cw.byte(0x24); cw.uleb(gForkNext);
			cw.byte(0x41); cw.sleb(1);
			cw.byte(0x21); cw.uleb(2);
			cw.byte(0x41); cw.sleb(ENTRY_MODE_FORK);
			cw.byte(0x21); cw.uleb(3);
			cw.byte(0x0c); cw.uleb(1); // br $sched
		}
		cw.byte(0x05);
		{
			cw.byte(0x20); cw.uleb(8);
			cw.byte(0x10); cw.uleb(fnSlotTake);
			cw.byte(0x22); cw.uleb(10); // cur_cont
			cw.byte(0xd1);
			cw.byte(0x04); cw.byte(0x40);
			{
				cw.byte(0x41); cw.sleb(1);
				cw.byte(0x0f); // return 1 (missing parked task -> exit to host)
			}
			cw.byte(0x0b);
			cw.byte(0x20); cw.uleb(7);
			cw.byte(0x21); cw.uleb(9); // resume_val = prev
			cw.byte(0x41); cw.sleb(0);
			cw.byte(0x21); cw.uleb(2);
			cw.byte(0x0c); cw.uleb(1); // br $sched
		}
		cw.byte(0x0b);
	}
	cw.byte(0x0b); // end loop $sched

	cw.byte(0x41); cw.sleb(0);
	return encodeFuncBody(
		[
			{ count: 5, typeBytes: Uint8Array.of(0x7f) },
			{ count: 3, typeBytes: Uint8Array.of(0x7e) },
			{ count: 2, typeBytes: encodeRefNullType(tySymCont) },
			{ count: 1, typeBytes: encodeRefNullType(tyTaskCont) },
		],
		cw
	);
}

function buildGlobalI32GetterBody(globalIdx) {
	const cw = new Writer(16);
	cw.byte(0x23); cw.uleb(globalIdx);
	return encodeFuncBody([], cw);
}

function buildMarkerCustomSection({
	hasStackDrop,
	hasResume,
	hasSecondaryEntry,
	hasSymmetricSwitch,
	hasLifoPool,
	tableSize,
	origImpFuncs,
	eliminatedImports,
}) {
	const w = new Writer(64);
	w.str(KW_STACK_SWITCH_CUSTOM_SECTION);
	w.bytes(Buffer.from(KW_STACK_SWITCH_MAGIC, "ascii")); // 4B magic "KWSS"
	w.byte(KW_STACK_SWITCH_FORMAT_VERSION);               // 1B format version = 1
	let flags = 0;
	if (hasStackDrop) flags |= FLAG_HAS_STACK_DROP;
	if (hasResume) flags |= FLAG_HAS_RESUME;
	if (hasSecondaryEntry) flags |= FLAG_HAS_SECONDARY_ENTRY;
	if (hasSymmetricSwitch) flags |= FLAG_HAS_SYMMETRIC_SWITCH;
	if (hasLifoPool) flags |= FLAG_HAS_LIFO_RECYCLE_POOL;
	w.byte(flags);                                        // 1B capability flags
	w.u16le(tableSize);                                   // 2B cont_slots count
	w.u32le(origImpFuncs);                                // 4B original import func count
	w.u32le(eliminatedImports);                           // 4B eliminated switch imports
	return w.finish();
}

/**
 * Wrap a Wasm module (`vmlinux32.wasm` or synthetic cooperative module) with
 * Wasm 3.0 stack-switching continuations (symmetric 1-hop `switch` fast path +
 * bounded LIFO continuation-stack recycling pool).
 *
 * @param {Uint8Array} wasmBytes
 * @param {{ tableSize?: number, poolCap?: number, switchImportModule?: string, switchImportName?: string, dropImportName?: string }} [options]
 * @returns {{ bytes: Uint8Array, stats: object }}
 */
export function wrapWasmStackSwitching(wasmBytes, options = {}) {
	const w = wasmBytes instanceof Uint8Array ? wasmBytes : new Uint8Array(wasmBytes);
	const tableSize = options.tableSize ?? CONT_TABLE_SIZE;
	const poolCap = options.poolCap ?? DEFAULT_RECYCLE_POOL_CAP;
	if ((tableSize & (tableSize - 1)) !== 0 || tableSize < 16 || tableSize > 65536) {
		throw new Error(`stack-switch-wrap: tableSize must be a power of 2 in [16..65536], got ${tableSize}`);
	}
	if (!Number.isInteger(poolCap) || poolCap < 0 || poolCap > 1024) {
		throw new Error(`stack-switch-wrap: poolCap must be an integer in [0..1024], got ${poolCap}`);
	}
	const switchMod = options.switchImportModule ?? "unkernel";
	const switchName = options.switchImportName ?? "wasm_switch_to";
	const dropName = options.dropImportName ?? "wasm_stack_drop";

	const info = inspectModule(w);

	// Guard against double-wrapping.
	if (info.exports.some((e) => e.name === KW_VCPU_CONT_RUN_EXPORT) ||
		info.customSecs.some((c) => c.customName === KW_STACK_SWITCH_CUSTOM_SECTION)) {
		throw new Error("stack-switch-wrap: input module is already wrapped with stack switching");
	}

	const switchImp = info.imports.find(
		(imp) => imp.kind === 0 && imp.mod === switchMod && imp.name === switchName
	);
	if (!switchImp) {
		throw new Error(`stack-switch-wrap: required import ${switchMod}.${switchName} not found`);
	}
	const dropImp = info.imports.find(
		(imp) => imp.kind === 0 && imp.mod === switchMod && imp.name === dropName
	) ?? null;

	const removedImpFuncIdxs = new Set([switchImp.kindIdx]);
	if (dropImp) removedImpFuncIdxs.add(dropImp.kindIdx);
	const eliminatedImports = removedImpFuncIdxs.size;

	const totalOrigFuncs = info.nImpFuncs + info.nDefFuncs;
	const newImpFuncs = info.nImpFuncs - eliminatedImports;
	const baseNewFunc = newImpFuncs + info.nDefFuncs;

	// Appended function indices (strictly after all existing defined functions).
	const fnSlotFind = baseNewFunc + 0;
	const fnSlotInsert = baseNewFunc + 1;
	const fnSlotTake = baseNewFunc + 2;
	const fnTryRecycle = baseNewFunc + 3;
	const fnSlotDrop = baseNewFunc + 4;
	const fnInternalSwitch = baseNewFunc + 5;
	const fnContEntry = baseNewFunc + 6;
	const fnVcpuContRun = baseNewFunc + 7;
	const fnActiveCount = baseNewFunc + 8;
	const fnPoolCount = baseNewFunc + 9;
	const addedFuncCount = 10;

	// Build oldToNew function index mapping:
	const oldToNew = new Int32Array(totalOrigFuncs);
	const sortedRemoved = [...removedImpFuncIdxs].sort((a, b) => a - b);
	for (let i = 0; i < totalOrigFuncs; i++) {
		if (i === switchImp.kindIdx) {
			oldToNew[i] = fnInternalSwitch;
		} else if (dropImp && i === dropImp.kindIdx) {
			oldToNew[i] = fnSlotDrop;
		} else {
			let shift = 0;
			for (const r of sortedRemoved) {
				if (r < i) shift++;
			}
			oldToNew[i] = i - shift;
		}
	}

	// Appended types (zero shifting of existing type indices 0..origTypeCount-1).
	// Entry 0 is an explicit 2-type rec group defining tySymFn & tySymCont mutually.
	const T = info.origTypeCount;
	const tySymFn = T + 0;        // (func (param i64 (ref null $tySymCont)))
	const tySymCont = T + 1;      // (cont $tySymFn)
	const tyTaskFn = T + 2;       // (func (param i32))
	const tyTaskCont = T + 3;     // (cont $tyTaskFn)
	const tyEmptyFn = T + 4;      // (func)
	const tyYieldTag = T + 5;     // (func (param i64 i64 i32 i32) (result i64 (ref null $tySymCont)))
	const tySwitchApi = T + 6;    // (func (param i64 i64 i32 i32) (result i64))
	const tyOnYieldBlk = T + 7;   // (func (result i64 i64 i32 i32 (ref $tySymCont)))
	const tyOnRecycleBlk = T + 8; // (func (result (ref $tyTaskCont)))
	const tySlotFind = T + 9;     // (func (param i64) (result i32))
	const tySlotInsert = T + 10;  // (func (param i64 (ref null $tySymCont)) (result i32))
	const tySlotTake = T + 11;    // (func (param i64) (result (ref null $tySymCont)))
	const tyTryRecycle = T + 12;  // (func (param (ref null $tySymCont)))
	const tySlotDrop = T + 13;    // (func (param i64))
	const tyVcpuRun = T + 14;     // (func (param i32 i64) (result i32))
	const tyGetI32 = T + 15;      // (func (result i32))
	const addedTypeCount = 16;
	const addedTypeSectionEntries = 15; // 1 explicit 2-type rec group + 14 singleton types

	// Appended tables, memory, tags, globals (zero shifting of existing indices!).
	const contTableIdx = info.origTableCount + 0;
	const idlePoolTableIdx = info.origTableCount + 1;
	const addedTableCount = poolCap > 0 ? 2 : 1;

	const keyMemIdx = info.origMemCount;

	const switchTagIdx = info.origTagCount + 0;  // $kw_switch ()
	const yieldTagIdx = info.origTagCount + 1;   // $kw_yield (i64 i64 i32 i32) -> (i64, ref null $sym_cont)
	const exitTagIdx = info.origTagCount + 2;    // $kw_task_exit ()
	const recycleTagIdx = info.origTagCount + 3; // $kw_recycle () -> (i32)
	const addedTagCount = 4;

	const gForkPrev = info.origGlobalCount + 0;
	const gForkNext = info.origGlobalCount + 1;
	const gActiveCnt = info.origGlobalCount + 2;
	const gPoolSp = info.origGlobalCount + 3;
	const addedGlobalCount = 4;

	// Locate task entry exports (remapped to new function indices).
	const findExportFunc = (name) => {
		const ex = info.exports.find((e) => e.kind === 0 && e.name === name);
		return ex ? oldToNew[ex.idx] : -1;
	};
	const entries = {
		start: findExportFunc("_start"),
		retFromFork: findExportFunc("ret_from_fork"),
		kwResume: findExportFunc("kw_resume"),
		kwSecondaryEntry: findExportFunc("kw_secondary_entry"),
		kwSecondaryResume: findExportFunc("kw_secondary_resume"),
	};
	if (entries.start < 0 && entries.retFromFork < 0 && entries.kwResume < 0 && entries.kwSecondaryEntry < 0) {
		throw new Error("stack-switch-wrap: module exports none of _start, ret_from_fork, kw_resume, or kw_secondary_entry");
	}

	const out = new Writer(w.length + 65536);
	out.bytes(w, 0, 8); // magic + version

	let totalRewrittenCodeRefs = 0;

	// Emit standard sections in canonical Wasm 3.0 order.
	for (const secId of SECTION_ORDER) {
		const sec = info.secsById.get(secId);

		if (secId === 1) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 192);
			sw.uleb(info.origTypeSectionEntries + addedTypeSectionEntries);
			if (sec) {
				sw.bytes(w, info.typeEntriesStart, info.typeEntriesEnd);
			}
			// Rec group: tySymFn + tySymCont
			sw.bytes(Uint8Array.of(0x4e, 0x02));
			// tySymFn: (func (param i64 (ref null $tySymCont)))
			sw.bytes(Uint8Array.of(0x60, 0x02, 0x7e, 0x63));
			sw.sleb(tySymCont);
			sw.byte(0x00);
			// tySymCont: (cont $tySymFn)
			sw.byte(0x5d); sw.uleb(tySymFn);

			// tyTaskFn: (func (param i32))
			sw.bytes(Uint8Array.of(0x60, 0x01, 0x7f, 0x00));
			// tyTaskCont: (cont $tyTaskFn)
			sw.byte(0x5d); sw.uleb(tyTaskFn);
			// tyEmptyFn: (func)
			sw.bytes(Uint8Array.of(0x60, 0x00, 0x00));
			// tyYieldTag: (func (param i64 i64 i32 i32) (result i64 (ref null $tySymCont)))
			sw.bytes(Uint8Array.of(0x60, 0x04, 0x7e, 0x7e, 0x7f, 0x7f, 0x02, 0x7e, 0x63));
			sw.sleb(tySymCont);
			// tySwitchApi: (func (param i64 i64 i32 i32) (result i64))
			sw.bytes(Uint8Array.of(0x60, 0x04, 0x7e, 0x7e, 0x7f, 0x7f, 0x01, 0x7e));
			// tyOnYieldBlk: (func (result i64 i64 i32 i32 (ref $tySymCont)))
			sw.bytes(Uint8Array.of(0x60, 0x00, 0x05, 0x7e, 0x7e, 0x7f, 0x7f, 0x64));
			sw.sleb(tySymCont);
			// tyOnRecycleBlk: (func (result (ref $tyTaskCont)))
			sw.bytes(Uint8Array.of(0x60, 0x00, 0x01, 0x64));
			sw.sleb(tyTaskCont);
			// tySlotFind: (func (param i64) (result i32))
			sw.bytes(Uint8Array.of(0x60, 0x01, 0x7e, 0x01, 0x7f));
			// tySlotInsert: (func (param i64 (ref null $tySymCont)) (result i32))
			sw.bytes(Uint8Array.of(0x60, 0x02, 0x7e, 0x63));
			sw.sleb(tySymCont);
			sw.bytes(Uint8Array.of(0x01, 0x7f));
			// tySlotTake: (func (param i64) (result (ref null $tySymCont)))
			sw.bytes(Uint8Array.of(0x60, 0x01, 0x7e, 0x01, 0x63));
			sw.sleb(tySymCont);
			// tyTryRecycle: (func (param (ref null $tySymCont)))
			sw.bytes(Uint8Array.of(0x60, 0x01, 0x63));
			sw.sleb(tySymCont);
			sw.byte(0x00);
			// tySlotDrop: (func (param i64))
			sw.bytes(Uint8Array.of(0x60, 0x01, 0x7e, 0x00));
			// tyVcpuRun: (func (param i32 i64) (result i32))
			sw.bytes(Uint8Array.of(0x60, 0x02, 0x7f, 0x7e, 0x01, 0x7f));
			// tyGetI32: (func (result i32))
			sw.bytes(Uint8Array.of(0x60, 0x00, 0x01, 0x7f));

			out.section(1, sw.finish());
		} else if (secId === 2) {
			const kept = info.imports.filter(
				(imp) => !(imp.kind === 0 && removedImpFuncIdxs.has(imp.kindIdx))
			);
			if (kept.length > 0) {
				const sw = new Writer(sec.end - sec.payloadStart);
				sw.uleb(kept.length);
				for (const imp of kept) {
					sw.bytes(w, imp.entryStart, imp.entryEnd);
				}
				out.section(2, sw.finish());
			}
		} else if (secId === 3) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 64);
			sw.uleb(info.nDefFuncs + addedFuncCount);
			for (const ti of info.funcTypeIds) sw.uleb(ti);
			sw.uleb(tySlotFind);
			sw.uleb(tySlotInsert);
			sw.uleb(tySlotTake);
			sw.uleb(tyTryRecycle);
			sw.uleb(tySlotDrop);
			sw.uleb(tySwitchApi);   // fnInternalSwitch
			sw.uleb(tyTaskFn);      // fnContEntry
			sw.uleb(tyVcpuRun);     // fnVcpuContRun
			sw.uleb(tyGetI32);      // fnActiveCount
			sw.uleb(tyGetI32);      // fnPoolCount
			out.section(3, sw.finish());
		} else if (secId === 4) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 48);
			sw.uleb(info.nDefTables + addedTableCount);
			if (sec) {
				const s = { p: sec.payloadStart };
				readUleb(w, s);
				sw.bytes(w, s.p, sec.end);
			}
			// table[contTableIdx]: (table $cont_slots 4096 4096 (ref null $tySymCont))
			sw.byte(0x63);
			sw.sleb(tySymCont);
			sw.byte(0x01);
			sw.uleb(tableSize);
			sw.uleb(tableSize);

			if (poolCap > 0) {
				// table[idlePoolTableIdx]: (table $idle_pool 16 16 (ref null $tyTaskCont))
				sw.byte(0x63);
				sw.sleb(tyTaskCont);
				sw.byte(0x01);
				sw.uleb(poolCap);
				sw.uleb(poolCap);
			}
			out.section(4, sw.finish());
		} else if (secId === 5) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 16);
			sw.uleb(info.nDefMems + 1);
			if (sec) {
				const s = { p: sec.payloadStart };
				readUleb(w, s);
				sw.bytes(w, s.p, sec.end);
			}
			// (memory 1 1) unshared private key table (64 KiB for 4096 x i64 keys)
			sw.bytes(Uint8Array.of(0x01, 0x01, 0x01));
			out.section(5, sw.finish());
		} else if (secId === 13) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 32);
			sw.uleb(info.nDefTags + addedTagCount);
			if (sec) {
				const s = { p: sec.payloadStart };
				readUleb(w, s);
				sw.bytes(w, s.p, sec.end);
			}
			// $kw_switch ()
			sw.byte(0x00); sw.uleb(tyEmptyFn);
			// $kw_yield (i64 i64 i32 i32) -> (i64, ref null $sym_cont)
			sw.byte(0x00); sw.uleb(tyYieldTag);
			// $kw_task_exit ()
			sw.byte(0x00); sw.uleb(tyEmptyFn);
			// $kw_recycle () -> (i32)
			sw.byte(0x00); sw.uleb(tyGetI32);
			out.section(13, sw.finish());
		} else if (secId === 6) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 64);
			sw.uleb(info.nDefGlobals + addedGlobalCount);
			if (sec) {
				const s = { p: sec.payloadStart };
				const count = readUleb(w, s);
				for (let i = 0; i < count; i++) {
					const vtStart = s.p;
					skipValType(w, s);
					s.p++;
					sw.bytes(w, vtStart, s.p);
					sw.bytes(rewriteInitExpr(w, s, sec.end, oldToNew));
				}
			}
			// $kw_fork_prev (mut i64) = 0
			sw.bytes(Uint8Array.of(0x7e, 0x01, 0x42, 0x00, 0x0b));
			// $kw_fork_next (mut i64) = 0
			sw.bytes(Uint8Array.of(0x7e, 0x01, 0x42, 0x00, 0x0b));
			// $kw_active_cnt (mut i32) = 0
			sw.bytes(Uint8Array.of(0x7f, 0x01, 0x41, 0x00, 0x0b));
			// $kw_pool_sp (mut i32) = 0
			sw.bytes(Uint8Array.of(0x7f, 0x01, 0x41, 0x00, 0x0b));
			out.section(6, sw.finish());
		} else if (secId === 7) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 160);
			sw.uleb(info.exports.length + 4);
			for (const ex of info.exports) {
				sw.str(ex.name);
				sw.byte(ex.kind);
				sw.uleb(ex.kind === 0 ? oldToNew[ex.idx] : ex.idx);
			}
			sw.str(KW_VCPU_CONT_RUN_EXPORT);
			sw.byte(0x00);
			sw.uleb(fnVcpuContRun);

			sw.str(KW_CONT_DROP_TASK_EXPORT);
			sw.byte(0x00);
			sw.uleb(fnSlotDrop);

			sw.str(KW_CONT_ACTIVE_COUNT_EXPORT);
			sw.byte(0x00);
			sw.uleb(fnActiveCount);

			sw.str(KW_CONT_POOL_COUNT_EXPORT);
			sw.byte(0x00);
			sw.uleb(fnPoolCount);

			out.section(7, sw.finish());
		} else if (secId === 8) {
			if (sec) {
				const s = { p: sec.payloadStart };
				const idx = readUleb(w, s);
				const sw = new Writer(8);
				sw.uleb(oldToNew[idx]);
				out.section(8, sw.finish());
			}
		} else if (secId === 9) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 1024);
			let origCount = 0;
			const s = sec ? { p: sec.payloadStart } : null;
			if (sec) origCount = readUleb(w, s);
			sw.uleb(origCount + 1);
			if (sec) {
				for (let i = 0; i < origCount; i++) {
					const flags = readUleb(w, s);
					sw.uleb(flags);
					if (flags === 2 || flags === 6) {
						sw.uleb(readUleb(w, s));
					}
					if (flags === 0 || flags === 2 || flags === 4 || flags === 6) {
						sw.bytes(rewriteInitExpr(w, s, sec.end, oldToNew));
					}
					if (flags === 1 || flags === 2 || flags === 3) {
						sw.byte(w[s.p++]);
					} else if (flags === 5 || flags === 6 || flags === 7) {
						const vtStart = s.p;
						skipValType(w, s);
						sw.bytes(w, vtStart, s.p);
					}
					const n = readUleb(w, s);
					sw.uleb(n);
					if (flags <= 3) {
						for (let k = 0; k < n; k++) {
							const fidx = readUleb(w, s);
							sw.uleb(oldToNew[fidx]);
						}
					} else {
						for (let k = 0; k < n; k++) {
							sw.bytes(rewriteInitExpr(w, s, sec.end, oldToNew));
						}
					}
				}
			}
			// Declarative segment (flags=3, elemkind=0x00, count=1, funcidx=$fnContEntry).
			sw.byte(0x03);
			sw.byte(0x00);
			sw.uleb(1);
			sw.uleb(fnContEntry);
			out.section(9, sw.finish());
		} else if (secId === 12) {
			if (sec) out.bytes(w, sec.start, sec.end);
		} else if (secId === 10) {
			const sw = new Writer((sec ? sec.end - sec.payloadStart : 0) + 65536);
			sw.uleb(info.nDefFuncs + addedFuncCount);
			for (let i = 0; i < info.nDefFuncs; i++) {
				const [bStart, bEnd] = info.bodies[i];
				const st = { p: bStart };
				const nl = readUleb(w, st);
				for (let k = 0; k < nl; k++) {
					skipUleb(w, st);
					skipValType(w, st);
				}
				const codeStart = st.p;
				const { bytes: rewrittenCode, rewrittenRefs } = rewriteExprSlice(w, codeStart, bEnd, oldToNew);
				totalRewrittenCodeRefs += rewrittenRefs;
				const localsLen = codeStart - bStart;
				sw.uleb(localsLen + rewrittenCode.length);
				sw.bytes(w, bStart, codeStart);
				sw.bytes(rewrittenCode);
			}

			const addedBodies = [
				buildSlotFindBody(keyMemIdx, tableSize),
				buildSlotInsertBody(keyMemIdx, contTableIdx, gActiveCnt, tableSize),
				buildSlotTakeBody(fnSlotFind, keyMemIdx, contTableIdx, tySymCont, gActiveCnt),
				buildTryRecycleBody({
					tySymCont,
					tyTaskCont,
					tyOnRecycleBlk,
					exitTagIdx,
					recycleTagIdx,
					idlePoolTableIdx,
					gPoolSp,
					poolCap,
				}),
				buildSlotDropBody(fnSlotTake, fnTryRecycle, tySymCont),
				buildInternalSwitchBody({
					tySymCont,
					switchTagIdx,
					yieldTagIdx,
					fnSlotInsert,
					fnSlotTake,
				}),
				buildContEntryBody(entries, gForkPrev, gForkNext, gPoolSp, exitTagIdx, recycleTagIdx, poolCap),
				buildVcpuContRunBody({
					tyTaskCont,
					tySymCont,
					tyOnYieldBlk,
					switchTagIdx,
					yieldTagIdx,
					idlePoolTableIdx,
					gForkPrev,
					gForkNext,
					gPoolSp,
					fnContEntry,
					fnSlotInsert,
					fnSlotTake,
					fnSlotDrop,
					fnTryRecycle,
					poolCap,
				}),
				buildGlobalI32GetterBody(gActiveCnt),
				buildGlobalI32GetterBody(gPoolSp),
			];
			for (const body of addedBodies) {
				sw.uleb(body.length);
				sw.bytes(body);
			}
			out.section(10, sw.finish());
		} else if (secId === 11) {
			if (sec) out.bytes(w, sec.start, sec.end);
		}
	}

	// Preserve all custom sections, remapping `"name"` subsections 1/2/3 cleanly.
	const addedFuncNames = [
		[fnSlotFind, "kw_cont_slot_find"],
		[fnSlotInsert, "kw_cont_slot_insert"],
		[fnSlotTake, "kw_cont_slot_take"],
		[fnTryRecycle, "kw_cont_try_recycle"],
		[fnSlotDrop, "kw_cont_slot_drop"],
		[fnInternalSwitch, "kw_internal_switch_to"],
		[fnContEntry, "kw_cont_entry"],
		[fnVcpuContRun, KW_VCPU_CONT_RUN_EXPORT],
		[fnActiveCount, KW_CONT_ACTIVE_COUNT_EXPORT],
		[fnPoolCount, KW_CONT_POOL_COUNT_EXPORT],
	];

	for (const csec of info.customSecs) {
		if (csec.customName === "name") {
			const s = { p: csec.payloadStart };
			readStr(w, s);
			const sw = new Writer(csec.end - csec.payloadStart + 512);
			sw.str("name");
			let sawFuncNames = false;
			while (s.p < csec.end) {
				const sub = w[s.p++];
				const ssz = readUleb(w, s);
				const subStart = s.p;
				const subEnd = subStart + ssz;
				if (sub === 1) {
					sawFuncNames = true;
					const count = readUleb(w, s);
					const nameEntries = [];
					for (let i = 0; i < count; i++) {
						const idx = readUleb(w, s);
						const nm = readStr(w, s);
						if (removedImpFuncIdxs.has(idx)) continue;
						nameEntries.push([oldToNew[idx], nm]);
					}
					for (const pair of addedFuncNames) nameEntries.push(pair);
					nameEntries.sort((a, b) => a[0] - b[0]);
					const subw = new Writer(ssz + 256);
					subw.uleb(nameEntries.length);
					for (const [nidx, nm] of nameEntries) {
						subw.uleb(nidx);
						subw.str(nm);
					}
					const subBuf = subw.finish();
					sw.byte(1);
					sw.uleb(subBuf.length);
					sw.bytes(subBuf);
				} else if (sub === 2 || sub === 3) {
					const count = readUleb(w, s);
					const mapEntries = [];
					for (let i = 0; i < count; i++) {
						const idx = readUleb(w, s);
						const mapStart = s.p;
						const mcount = readUleb(w, s);
						for (let k = 0; k < mcount; k++) {
							skipUleb(w, s);
							readStr(w, s);
						}
						if (removedImpFuncIdxs.has(idx)) continue;
						mapEntries.push([oldToNew[idx], w.subarray(mapStart, s.p)]);
					}
					mapEntries.sort((a, b) => a[0] - b[0]);
					const subw = new Writer(ssz + 64);
					subw.uleb(mapEntries.length);
					for (const [nidx, rawMap] of mapEntries) {
						subw.uleb(nidx);
						subw.bytes(rawMap);
					}
					const subBuf = subw.finish();
					sw.byte(sub);
					sw.uleb(subBuf.length);
					sw.bytes(subBuf);
				} else {
					sw.byte(sub);
					sw.uleb(ssz);
					sw.bytes(w, subStart, subEnd);
				}
				s.p = subEnd;
			}
			if (!sawFuncNames) {
				const subw = new Writer(256);
				subw.uleb(addedFuncNames.length);
				for (const [nidx, nm] of addedFuncNames) {
					subw.uleb(nidx);
					subw.str(nm);
				}
				const subBuf = subw.finish();
				sw.byte(1);
				sw.uleb(subBuf.length);
				sw.bytes(subBuf);
			}
			out.section(0, sw.finish());
		} else {
			out.bytes(w, csec.start, csec.end);
		}
	}

	// Append custom marker section `"kw.stack_switch"` for O(1) runtime detection.
	const markerPayload = buildMarkerCustomSection({
		hasStackDrop: Boolean(dropImp),
		hasResume: entries.kwResume >= 0,
		hasSecondaryEntry: entries.kwSecondaryEntry >= 0,
		hasSymmetricSwitch: true,
		hasLifoPool: poolCap > 0,
		tableSize,
		origImpFuncs: info.nImpFuncs,
		eliminatedImports,
	});
	out.section(0, markerPayload);

	const result = out.finish();
	return {
		bytes: result,
		stats: {
			inputBytes: w.length,
			outputBytes: result.length,
			deltaBytes: result.length - w.length,
			origImpFuncs: info.nImpFuncs,
			newImpFuncs,
			eliminatedImports: [
				`${switchImp.mod}.${switchImp.name}`,
				...(dropImp ? [`${dropImp.mod}.${dropImp.name}`] : []),
			],
			origDefFuncs: info.nDefFuncs,
			addedFuncs: addedFuncCount,
			origTypeCount: info.origTypeCount,
			addedTypes: addedTypeCount,
			contTableIdx,
			contTableSize: tableSize,
			idlePoolTableIdx: poolCap > 0 ? idlePoolTableIdx : null,
			recyclePoolCap: poolCap,
			symmetricSwitch: true,
			keyMemIdx,
			switchTagIdx,
			yieldTagIdx,
			exitTagIdx,
			recycleTagIdx,
			rewrittenCodeRefs: totalRewrittenCodeRefs,
			indirectTableSlots: info.indirectTableEntries.length,
			entries,
		},
	};
}

/**
 * Validate a Wasm binary using `wasm-tools validate --features all`.
 */
export function validateWithWasmTools(wasmBytes) {
	const r = spawnSync("wasm-tools", ["validate", "--features", "all", "-"], {
		input: wasmBytes,
		maxBuffer: 16 * 1024 * 1024,
	});
	return {
		ok: r.status === 0,
		status: r.status,
		stderr: (r.stderr || "").toString("utf8").trim(),
	};
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const args = process.argv.slice(2);
	let outPath = null;
	let verify = false;
	let json = false;
	let tableSize = CONT_TABLE_SIZE;
	let poolCap = DEFAULT_RECYCLE_POOL_CAP;
	const pos = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "-o" || a === "--output") outPath = args[++i];
		else if (a === "--verify") verify = true;
		else if (a === "--json") json = true;
		else if (a === "--slots") tableSize = Number(args[++i]);
		else if (a === "--pool-cap") poolCap = Number(args[++i]);
		else if (a === "-h" || a === "--help") {
			console.log("Usage: stack-switch-wrap.mjs <in.wasm> -o <out.wasm> [--slots 4096] [--pool-cap 16] [--verify] [--json]");
			process.exit(0);
		} else {
			pos.push(a);
		}
	}
	if (pos.length !== 1 || !outPath) {
		console.error("Usage: stack-switch-wrap.mjs <in.wasm> -o <out.wasm> [--slots 4096] [--pool-cap 16] [--verify] [--json]");
		process.exit(2);
	}
	const input = readFileSync(pos[0]);
	const { bytes, stats } = wrapWasmStackSwitching(input, { tableSize, poolCap });
	if (verify) {
		const v = validateWithWasmTools(bytes);
		if (!v.ok) {
			console.error(`wasm-tools validate --features all FAILED (exit ${v.status}):\n${v.stderr}`);
			process.exit(1);
		}
		stats.validated = true;
	}
	writeFileSync(outPath + ".tmp", bytes);
	renameSync(outPath + ".tmp", outPath);
	if (json) {
		console.log(JSON.stringify(stats, null, 2));
	} else {
		console.log(
			`wrapped ${pos[0]} -> ${outPath}: ` +
			`bytes=${stats.inputBytes} -> ${stats.outputBytes} (${stats.deltaBytes >= 0 ? "+" : ""}${stats.deltaBytes}), ` +
			`impFuncs=${stats.origImpFuncs} -> ${stats.newImpFuncs} (eliminated: ${stats.eliminatedImports.join(", ")}), ` +
			`contTable=table[${stats.contTableIdx}](${stats.contTableSize}), ` +
			`idlePool=${stats.idlePoolTableIdx !== null ? `table[${stats.idlePoolTableIdx}](${stats.recyclePoolCap})` : "disabled"}, ` +
			`symmetricSwitch=on, keyMem=mem[${stats.keyMemIdx}], ` +
			`tags=[switch:${stats.switchTagIdx},yield:${stats.yieldTagIdx},exit:${stats.exitTagIdx},recycle:${stats.recycleTagIdx}], ` +
			`indirectSlots=${stats.indirectTableSlots}` +
			(verify ? ", wasm-tools validate --features all: PASS" : "")
		);
	}
}
