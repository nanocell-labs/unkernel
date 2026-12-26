#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
//
// Spec-compliant WebAssembly binary function reorderer for vmlinux32.wasm (UP & SMP).
//
// Why this exists:
//   wasm-ld does not implement ELF LLD's `--symbol-ordering-file=` flag. However,
//   Wasmtime Cranelift (and V8 Liftoff/TurboFan) compiles defined Wasm functions in
//   module function-index order and emits their native machine code sequentially into
//   the `.cwasm` ELF `.text` section. Reordering defined functions post-link places
//   hot Linux 7.4 kernel paths (arch/wasm entry/uaccess/kwemu bridge, hot syscalls,
//   pipe, mm faults, sched, v9fs/9p, ext4/erofs/overlayfs, kwblk/kwnet/kwvsock) into
//   contiguous front-of-module hot pages to slash host L1 I-cache & iTLB misses.
//
// Safety invariants preserved:
//   - Imported function indices [0 .. nImpFuncs-1] are never moved (Wasm spec).
//   - `__indirect_function_table` slot indices in the element section are NEVER moved
//     (only the function indices stored in each slot are remapped), so C function
//     pointers and kwemu's 4096 JIT stub table slots are 100% unchanged.
//   - All JSPI suspending imports, exports, start function, global/elem/data init
//     expressions, custom sections ("name", "producers", "target_features",
//     "unkernel.*"), and atomic instructions (0xfe) are preserved intact.
//
// Usage:
//   node kernel/tools/pgo/reorder-wasm-funcs.mjs <in.wasm> <hot-funcs.order> -o <out.wasm> [--cold-tail] [--json]

import { readFileSync, writeFileSync, renameSync } from "node:fs";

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
	let v = 0, s = 1, c;
	do {
		c = w[state.p++];
		v += (c & 0x7f) * s;
		s *= 128;
	} while (c & 0x80);
	return v;
}

function skipSleb(w, state) {
	while (w[state.p++] & 0x80) {}
}

function skipUleb(w, state) {
	while (w[state.p++] & 0x80) {}
}

function readStr(w, state) {
	const n = readUleb(w, state);
	const r = Buffer.from(w.buffer, w.byteOffset + state.p, n).toString("utf8");
	state.p += n;
	return r;
}

function skipMemarg(w, state) {
	const align = readUleb(w, state);
	if (align & 0x40) skipUleb(w, state); // multi-memory index
	skipUleb(w, state); // offset (u32 or u64)
}

function skipBlocktype(w, state) {
	const b = w[state.p];
	if (b === 0x40 || (b >= 0x6f && b <= 0x7f)) {
		state.p++;
	} else {
		skipSleb(w, state);
	}
}

/**
 * Walk a Wasm instruction sequence (function body instructions or constant init expr)
 * from `state.p` until `end` (or until matching depth-0 `0x0b` when `stopAtEnd` is true).
 * Calls `onFuncRef(startOffset, endOffset, funcIdx)` for every `call`, `return_call`,
 * and `ref.func` immediate.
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
		if (op <= 0x01 || op === 0x05 || op === 0x0f || op === 0x1a || op === 0x1b ||
			(op >= 0x45 && op <= 0xc4) || op === 0xd1) {
			continue;
		}
		switch (op) {
		case 0x0c: case 0x0d: case 0x20: case 0x21: case 0x22:
		case 0x23: case 0x24: case 0x25: case 0x26: case 0x3f: case 0x40:
			skipUleb(w, state);
			break;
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
			state.p += n;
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
				throw new Error(`reorder-wasm-funcs: unknown 0xfc sub-opcode ${sub} at ${state.p - 1}`);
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
			// All other SIMD & relaxed-SIMD ops have 0 immediates.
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
				throw new Error(`reorder-wasm-funcs: unknown opcode 0x${op.toString(16)} at ${state.p - 1}`);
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
	if (edits.length === 0) return w.subarray(start, end);
	const out = new Writer(end - start + 32);
	let last = start;
	for (const [s, e, nidx] of edits) {
		out.bytes(w, last, s);
		out.uleb(nidx);
		last = e;
	}
	out.bytes(w, last, end);
	return out.finish();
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

/** Parse basic metadata (sections, imported func count, defined func names & body sizes). */
export function parseModuleInfo(w) {
	if (w.length < 8 || w[0] !== 0 || w[1] !== 0x61 || w[2] !== 0x73 || w[3] !== 0x6d) {
		throw new Error("not a WebAssembly module");
	}
	const secs = [];
	const state = { p: 8 };
	let nImpFuncs = 0;
	const funcTypeIds = [];
	const bodies = [];
	const funcNames = new Map();
	while (state.p < w.length) {
		const start = state.p;
		const id = w[state.p++];
		const size = readUleb(w, state);
		const payloadStart = state.p;
		const end = payloadStart + size;
		let customName;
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
		} else if (id === 2) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) {
				readStr(w, s);
				readStr(w, s);
				const kind = w[s.p++];
				if (kind === 0) { skipUleb(w, s); nImpFuncs++; }
				else if (kind === 1) { s.p++; const fl = readUleb(w, s); skipUleb(w, s); if (fl & 1) skipUleb(w, s); }
				else if (kind === 2) { const fl = readUleb(w, s); skipUleb(w, s); if (fl & 1) skipUleb(w, s); }
				else if (kind === 3) { s.p += 2; }
				else if (kind === 4) { s.p++; skipUleb(w, s); }
				else throw new Error(`unknown import kind ${kind}`);
			}
		} else if (id === 3) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) funcTypeIds.push(readUleb(w, s));
		} else if (id === 10) {
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			for (let i = 0; i < count; i++) {
				const bsz = readUleb(w, s);
				bodies.push([s.p, s.p + bsz]);
				s.p += bsz;
			}
		}
		secs.push({ id, customName, start, payloadStart, end });
		state.p = end;
	}
	return { secs, nImpFuncs, nDefFuncs: funcTypeIds.length, funcTypeIds, bodies, funcNames };
}

/** Extract direct static call graph: Map<callerFuncIdx, Set<calleeFuncIdx>>. */
export function extractCallGraph(w, info) {
	const adj = new Map();
	for (let i = 0; i < info.nDefFuncs; i++) {
		const caller = info.nImpFuncs + i;
		const [start, end] = info.bodies[i];
		const state = { p: start };
		const nl = readUleb(w, state);
		for (let k = 0; k < nl; k++) { skipUleb(w, state); state.p++; }
		let callees = null;
		walkInstructions(w, state, end, (_s, _e, idx) => {
			if (idx >= info.nImpFuncs) {
				if (!callees) callees = new Set();
				callees.add(idx);
			}
		}, false);
		if (callees) adj.set(caller, callees);
	}
	return adj;
}

const COLD_NAME_RE = /(?:^_start$|_init$|_initcall|_setup$|_early_setup$|_exit$|_destroy$|_kill_super$|_fill_super$|_ioctl$|^panic$|^__warn|^warn_slowpath|^dump_stack|^show_stack|^vprintk|_selftest|_debugfs|_proc_show$|^early_init|^start_kernel$|^rest_init$|^kernel_init$|^do_basic_setup$|^init_)/;

/**
 * Reorder defined functions of a Wasm module according to an ordered list of
 * hot function names (`orderNames`). Returns `{ bytes, stats }`.
 */
export function reorderWasmFunctions(w, orderNames, { coldTail = true } = {}) {
	const info = parseModuleInfo(w);
	const { secs, nImpFuncs, nDefFuncs, funcTypeIds, bodies, funcNames } = info;
	const totalFuncs = nImpFuncs + nDefFuncs;

	// Map name -> list of defined func indices (usually 1, could be >1 if duplicated).
	const nameToIdxs = new Map();
	for (let i = 0; i < nDefFuncs; i++) {
		const idx = nImpFuncs + i;
		const nm = funcNames.get(idx);
		if (!nm) continue;
		let arr = nameToIdxs.get(nm);
		if (!arr) { arr = []; nameToIdxs.set(nm, arr); }
		arr.push(idx);
	}

	const placed = new Uint8Array(totalFuncs);
	const newOrder = []; // list of old defined func indices in their new order
	let matchedNames = 0;
	let hotBytes = 0;
	let origMinHot = Infinity;
	let origMaxHot = -1;

	for (const nm of orderNames) {
		const idxs = nameToIdxs.get(nm);
		if (!idxs) continue;
		let hit = false;
		for (const idx of idxs) {
			if (placed[idx]) continue;
			placed[idx] = 1;
			newOrder.push(idx);
			const [s, e] = bodies[idx - nImpFuncs];
			hotBytes += (e - s);
			if (idx < origMinHot) origMinHot = idx;
			if (idx > origMaxHot) origMaxHot = idx;
			hit = true;
		}
		if (hit) matchedNames++;
	}

	const hotCount = newOrder.length;
	const coldFuncs = [];
	for (let i = 0; i < nDefFuncs; i++) {
		const idx = nImpFuncs + i;
		if (placed[idx]) continue;
		const nm = funcNames.get(idx) || "";
		if (coldTail && COLD_NAME_RE.test(nm)) {
			coldFuncs.push(idx);
		} else {
			newOrder.push(idx);
		}
	}
	for (const idx of coldFuncs) newOrder.push(idx);

	if (newOrder.length !== nDefFuncs) {
		throw new Error(`internal error: newOrder length ${newOrder.length} !== nDefFuncs ${nDefFuncs}`);
	}

	// Build oldToNew mapping for all function indices [0 .. totalFuncs - 1].
	const oldToNew = new Int32Array(totalFuncs);
	for (let i = 0; i < nImpFuncs; i++) oldToNew[i] = i;
	for (let newDef = 0; newDef < nDefFuncs; newDef++) {
		oldToNew[newOrder[newDef]] = nImpFuncs + newDef;
	}

	const out = new Writer(w.length + 65536);
	out.bytes(w, 0, 8); // magic + version

	for (const sec of secs) {
		const { id, customName, start, payloadStart, end } = sec;
		if (id === 3) {
			// Function section: permute type indices
			const sw = new Writer(end - payloadStart + 16);
			sw.uleb(nDefFuncs);
			for (let newDef = 0; newDef < nDefFuncs; newDef++) {
				const oldDef = newOrder[newDef] - nImpFuncs;
				sw.uleb(funcTypeIds[oldDef]);
			}
			out.section(3, sw.finish());
		} else if (id === 6) {
			// Global section: rewrite any ref.func in init expr
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			const sw = new Writer(end - payloadStart + 16);
			sw.uleb(count);
			for (let i = 0; i < count; i++) {
				sw.bytes(w, s.p, s.p + 2); // valtype + mutability
				s.p += 2;
				sw.bytes(rewriteInitExpr(w, s, end, oldToNew));
			}
			out.section(6, sw.finish());
		} else if (id === 7) {
			// Export section: remap function export indices (kind === 0)
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			const sw = new Writer(end - payloadStart + 16);
			sw.uleb(count);
			for (let i = 0; i < count; i++) {
				const nm = readStr(w, s);
				const kind = w[s.p++];
				const idx = readUleb(w, s);
				sw.str(nm);
				sw.byte(kind);
				sw.uleb(kind === 0 ? oldToNew[idx] : idx);
			}
			out.section(7, sw.finish());
		} else if (id === 8) {
			// Start section: remap start func index
			const s = { p: payloadStart };
			const idx = readUleb(w, s);
			const sw = new Writer(8);
			sw.uleb(oldToNew[idx]);
			out.section(8, sw.finish());
		} else if (id === 9) {
			// Element section: remap function indices while preserving exact table slots!
			const s = { p: payloadStart };
			const count = readUleb(w, s);
			const sw = new Writer(end - payloadStart + 1024);
			sw.uleb(count);
			for (let i = 0; i < count; i++) {
				const flags = readUleb(w, s);
				sw.uleb(flags);
				if (flags === 2 || flags === 6) {
					sw.uleb(readUleb(w, s)); // tableidx
				}
				if (flags === 0 || flags === 2 || flags === 4 || flags === 6) {
					sw.bytes(rewriteInitExpr(w, s, end, oldToNew)); // offset expr
				}
				if (flags === 1 || flags === 2 || flags === 3) {
					sw.byte(w[s.p++]); // elemkind 0x00
				} else if (flags === 5 || flags === 6 || flags === 7) {
					sw.byte(w[s.p++]); // reftype
				}
				const n = readUleb(w, s);
				sw.uleb(n);
				if (flags <= 3) {
					for (let k = 0; k < n; k++) {
						const idx = readUleb(w, s);
						sw.uleb(oldToNew[idx]);
					}
				} else {
					for (let k = 0; k < n; k++) {
						sw.bytes(rewriteInitExpr(w, s, end, oldToNew));
					}
				}
			}
			out.section(9, sw.finish());
		} else if (id === 10) {
			// Code section: emit bodies in newOrder, rewriting call/return_call/ref.func immediates
			const sw = new Writer(end - payloadStart + 65536);
			sw.uleb(nDefFuncs);
			for (let newDef = 0; newDef < nDefFuncs; newDef++) {
				const oldDef = newOrder[newDef] - nImpFuncs;
				const [bStart, bEnd] = bodies[oldDef];
				const st = { p: bStart };
				const nl = readUleb(w, st);
				for (let k = 0; k < nl; k++) { skipUleb(w, st); st.p++; }
				const codeStart = st.p;
				const rewrittenCode = rewriteExprSlice(w, codeStart, bEnd, oldToNew);
				const localsLen = codeStart - bStart;
				sw.uleb(localsLen + rewrittenCode.length);
				sw.bytes(w, bStart, codeStart);
				sw.bytes(rewrittenCode);
			}
			out.section(10, sw.finish());
		} else if (id === 0 && customName === "name") {
			// Custom "name" section: remap subsections 1 (funcs), 2 (locals), 3 (labels) & sort ascending
			const s = { p: payloadStart };
			readStr(w, s); // skip "name"
			const sw = new Writer(end - payloadStart + 1024);
			sw.str("name");
			while (s.p < end) {
				const sub = w[s.p++];
				const ssz = readUleb(w, s);
				const subStart = s.p;
				const subEnd = subStart + ssz;
				if (sub === 1) {
					const count = readUleb(w, s);
					const entries = [];
					for (let i = 0; i < count; i++) {
						const idx = readUleb(w, s);
						const nm = readStr(w, s);
						entries.push([oldToNew[idx], nm]);
					}
					entries.sort((a, b) => a[0] - b[0]);
					const subw = new Writer(ssz + 64);
					subw.uleb(entries.length);
					for (const [nidx, nm] of entries) {
						subw.uleb(nidx);
						subw.str(nm);
					}
					const subBuf = subw.finish();
					sw.byte(1);
					sw.uleb(subBuf.length);
					sw.bytes(subBuf);
				} else if (sub === 2 || sub === 3) {
					const count = readUleb(w, s);
					const entries = [];
					for (let i = 0; i < count; i++) {
						const idx = readUleb(w, s);
						const mapStart = s.p;
						const mcount = readUleb(w, s);
						for (let k = 0; k < mcount; k++) { skipUleb(w, s); readStr(w, s); }
						entries.push([oldToNew[idx], w.subarray(mapStart, s.p)]);
					}
					entries.sort((a, b) => a[0] - b[0]);
					const subw = new Writer(ssz + 64);
					subw.uleb(entries.length);
					for (const [nidx, rawMap] of entries) {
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
			out.section(0, sw.finish());
		} else {
			// All other sections (Type, Import, Table, Memory, DataCount, Data, producers, target_features, unkernel.*)
			out.bytes(w, start, end);
		}
	}

	const result = out.finish();
	const totalCodeBytes = bodies.reduce((s, [a, b]) => s + (b - a), 0);
	return {
		bytes: result,
		stats: {
			inputBytes: w.length,
			outputBytes: result.length,
			deltaBytes: result.length - w.length,
			nImpFuncs,
			nDefFuncs,
			orderEntries: orderNames.length,
			matchedNames,
			hotFuncsPlaced: hotCount,
			coldTailFuncs: coldFuncs.length,
			hotCodeBytes: hotBytes,
			totalCodeBytes,
			hotCodePct: totalCodeBytes ? Number(((100 * hotBytes) / totalCodeBytes).toFixed(2)) : 0,
			origHotIndexSpan: hotCount ? [origMinHot, origMaxHot] : null,
			newHotIndexSpan: hotCount ? [nImpFuncs, nImpFuncs + hotCount - 1] : null,
		},
	};
}

export function loadOrderFile(path) {
	const text = readFileSync(path, "utf8");
	const out = [];
	const seen = new Set();
	for (const raw of text.split(/\r?\n/)) {
		const line = raw.replace(/#.*$/, "").trim();
		if (!line || seen.has(line)) continue;
		seen.add(line);
		out.push(line);
	}
	return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const args = process.argv.slice(2);
	let outPath = null;
	let coldTail = true;
	let json = false;
	const pos = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "-o" || a === "--output") outPath = args[++i];
		else if (a === "--no-cold-tail") coldTail = false;
		else if (a === "--cold-tail") coldTail = true;
		else if (a === "--json") json = true;
		else if (a === "-h" || a === "--help") {
			console.log("Usage: reorder-wasm-funcs.mjs <in.wasm> <hot-funcs.order> -o <out.wasm> [--no-cold-tail] [--json]");
			process.exit(0);
		} else pos.push(a);
	}
	if (pos.length !== 2 || !outPath) {
		console.error("Usage: reorder-wasm-funcs.mjs <in.wasm> <hot-funcs.order> -o <out.wasm> [--no-cold-tail] [--json]");
		process.exit(2);
	}
	const wasm = readFileSync(pos[0]);
	const order = loadOrderFile(pos[1]);
	const { bytes, stats } = reorderWasmFunctions(wasm, order, { coldTail });
	writeFileSync(outPath + ".tmp", bytes);
	renameSync(outPath + ".tmp", outPath);
	if (json) {
		console.log(JSON.stringify(stats, null, 2));
	} else {
		console.log(
			`reordered ${pos[0]} -> ${outPath}: ${stats.hotFuncsPlaced}/${stats.nDefFuncs} hot funcs ` +
			`(${(stats.hotCodeBytes / 1024).toFixed(1)} KiB = ${stats.hotCodePct}% of code) ` +
			`span [${stats.origHotIndexSpan?.[0]}..${stats.origHotIndexSpan?.[1]}] -> ` +
			`[${stats.newHotIndexSpan?.[0]}..${stats.newHotIndexSpan?.[1]}], ` +
			`cold-tail=${stats.coldTailFuncs}, bytes=${stats.inputBytes} -> ${stats.outputBytes} (${stats.deltaBytes >= 0 ? "+" : ""}${stats.deltaBytes})`
		);
	}
}
