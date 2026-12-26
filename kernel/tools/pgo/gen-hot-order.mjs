#!/usr/bin/env node
// SPDX-License-Identifier: GPL-2.0-or-later
// Copyright (C) 2026 unkernel contributors
//
// Generate `hot-funcs.order` for Linux 7.4 `vmlinux32.wasm` (UP & SMP) by combining:
//   1. Prioritized Linux 7.4 kernel hot-path tiers (arch/wasm entry/uaccess/fault/kwemu
//      bridge, hot syscalls, pipes, anonymous/COW faults, sched, v9fs/9p, ext4/erofs/
//      overlayfs, kwvsock/kwnet/kwblk),
//   2. Optional live V8 `--cpu-prof` sample weights (`--cpuprof <file.cpuprofile>`), and
//   3. Static 1-hop direct call-graph expansion from Tier 0..2 hot roots (pulling small
//      leaf/helper callees into the same contiguous front-of-module L1 I-cache pages,
//      while excluding cold init/setup/ioctl/panic/printk functions).
//
// Format:
//   Standard one-symbol-per-line ordering file (compatible with both `reorder-wasm-funcs.mjs`
//   and LLD `--symbol-ordering-file=` if wasm-ld gains symbol ordering support).
//
// Usage:
//   node kernel/tools/pgo/gen-hot-order.mjs <vmlinux32.wasm> [--smp <smp-vmlinux32.wasm>] \
//        [--cpuprof <file.cpuprofile>]... -o <hot-funcs.order>

import { readFileSync, writeFileSync } from "node:fs";
import { parseModuleInfo, extractCallGraph } from "./reorder-wasm-funcs.mjs";

const COLD_EXCLUDE_RE = /(?:^_start$|_init$|_initcall|_setup$|_early_setup$|_exit$|_destroy$|_kill_super$|_fill_super$|_ioctl$|_debugfs|_proc_show$|_show$|^panic$|^__warn|^warn_slowpath|^dump_stack|^show_stack|^vprintk|^printk|^_printk|_selftest|^early_init|^start_kernel$|^rest_init$|^kernel_init$|^do_basic_setup$|_alloc_super$|^kw_cpu_setup$|^kw_isa_init$|^kw_isa_param$|^kw_park_|^\.La64\.jit\.|^\.Lemu\.jitcore\.Jit\([^)]*\)\.(?:install|Emit\.|emitMember|expandRegion))/;

/**
 * Tier definitions ordered from hottest (front of module / L1 I-cache page 0) to warm.
 * Each tier matches symbol names present in UP and/or SMP `vmlinux32.wasm`.
 */
const TIERS = [
	{
		name: "Tier 0: arch/wasm entry, uaccess fast-path, fault/TLB & kwemu execution bridge",
		exact: [
			"user_mode_loop",
			"kw_run",
			"exit_to_user_mode_loop",
			"kw_user_addr",
			"kw_user_addr_slow",
			"raw_copy_from_user",
			"raw_copy_to_user",
			"strncpy_from_user",
			"strnlen_user",
			"__clear_user",
			"kw_handle_fault",
			"kw_flush_tlb_range",
			"kw_flush_tlb_all",
			"kw_set_pgd",
			"kw_clear_reservation",
			"__switch_to",
			"ret_from_fork",
			"wasm_poll_irqs_at",
			"wasm_poll_irqs",
			"kw_yield_now",
			"kw_resume",
			"kw_secondary_entry",
			"kw_secondary_resume",
			"kw_abi_version",
			"irqentry_enter",
			"irqentry_exit",
			"wasm_clock_read",
		],
		patterns: [
			/^\.Lemu\.kwemu\.Cpu\.(?:run|flushAll|flushPage|flushRange|setPgd|jitLoad|jitStore|hwOnFirstJitEnter)/,
			/^\.La64\.tier\.Blocks\.(?:validate|lookup|get|exec)/,
			/^\.La64\.decode\.(?:exec|route)$/,
			/^\.La64\.opexec\.(?:execGeneric|jitGeneric|ldSlow|stSlow|stNSlow)/,
			/^\.La64\.fp\.exec$/,
			/^\.La64\.simd_(?:arith|mem|shift|misc)\./,
			/^\.Lemu\.jitcore\.Jit\([^)]*\)\.(?:checkedEntry|hotGuest|candidate)$/,
			/^kw_uaccess_/,
			/^kw_tlb_/,
			/^kw_flush_/,
			/^kw_smp_/,
		],
	},
	{
		name: "Tier 1: Hot syscalls (getpid/clock_gettime/pipe/read/write/open/stat/mmap/futex/clone/exec/wait)",
		exact: [
			"__wasm_sys_getpid",
			"__wasm_sys_getppid",
			"__wasm_sys_gettid",
			"__wasm_sys_clock_gettime",
			"__wasm_sys_gettimeofday",
			"__wasm_sys_pipe2",
			"do_pipe2",
			"__do_pipe_flags",
			"anon_pipe_read",
			"anon_pipe_write",
			"fifo_pipe_read",
			"fifo_pipe_write",
			"wakeup_pipe_readers",
			"wakeup_pipe_writers",
			"__wasm_sys_read",
			"__wasm_sys_write",
			"__wasm_sys_pread64",
			"__wasm_sys_pwrite64",
			"__wasm_sys_readv",
			"__wasm_sys_writev",
			"__wasm_sys_openat",
			"__wasm_sys_close",
			"__wasm_sys_newfstatat",
			"__wasm_sys_fstat",
			"__wasm_sys_statx",
			"__wasm_sys_getdents64",
			"__wasm_sys_lseek",
			"__wasm_sys_fcntl",
			"__wasm_sys_ioctl",
			"__wasm_sys_dup",
			"__wasm_sys_dup3",
			"__wasm_sys_mmap",
			"__wasm_sys_munmap",
			"__wasm_sys_mprotect",
			"__wasm_sys_brk",
			"__wasm_sys_futex",
			"__wasm_sys_clone",
			"__wasm_sys_clone3",
			"__wasm_sys_execve",
			"__wasm_sys_wait4",
			"__wasm_sys_waitid",
			"__wasm_sys_exit",
			"__wasm_sys_exit_group",
			"__wasm_sys_epoll_wait",
			"__wasm_sys_epoll_pwait",
			"__wasm_sys_epoll_ctl",
			"__wasm_sys_ppoll",
			"__wasm_sys_pselect6",
			"__wasm_sys_rt_sigaction",
			"__wasm_sys_rt_sigprocmask",
			"__wasm_sys_rt_sigreturn",
			"__wasm_sys_nanosleep",
			"__wasm_sys_clock_nanosleep",
			"__wasm_sys_sched_yield",
			"__wasm_sys_getcwd",
			"__wasm_sys_faccessat",
			"__wasm_sys_readlinkat",
			"__wasm_sys_copy_file_range",
			"__wasm_sys_splice",
		],
		patterns: [
			/^ktime_get/,
			/^posix_clock_/,
			/^pc_clock_gettime$/,
			/^do_futex/,
			/^futex_(?:wait|wake|hash|q_lock)/,
			/^pipe_(?:read|write|poll|release|buf)/,
			/^do_sys_openat2$/,
			/^ksys_(?:read|write|mmap|open)/,
		],
	},
	{
		name: "Tier 2: Scheduler, MM page faults, TLB/VMA, slab/page allocator, fork/exec & locking",
		exact: [
			"schedule",
			"__schedule",
			"try_to_wake_up",
			"finish_task_switch",
			"__cond_resched",
			"update_se",
			"reweight_eevdf",
			"handle_mm_fault",
			"__handle_mm_fault",
			"do_pte_missing",
			"do_anonymous_page",
			"do_wp_page",
			"wp_page_copy",
			"copy_page_range",
			"__zap_vma_range",
			"zap_pte_range",
			"unmap_page_range",
			"exit_mmap",
			"free_pgd_range",
			"tlb_flush_mmu",
			"__tlb_remove_folio_pages_size",
			"get_page_from_freelist",
			"prep_new_page",
			"__free_pages_ok",
			"free_one_page",
			"copy_process",
			"load_elf_binary",
			"kfree",
			"__kmalloc_cache_noprof",
			"__kmalloc_noprof",
			"kmem_cache_alloc_noprof",
			"kmem_cache_free",
			"down_read",
			"up_read",
			"down_write",
			"up_write",
			"mutex_lock",
			"mutex_unlock",
			"mt_find",
		],
		patterns: [
			/^(?:pick_next_task|enqueue_task|dequeue_task|update_curr|select_task_rq|ttwu_|wake_up|__wake_up)/,
			/^(?:do_fault|do_read_fault|do_shared_fault|fault_around|mmap_region|do_mmap|do_vmi_munmap|vma_|__anon_vma_prepare|anon_rmap_)/,
			/^(?:folio_(?:add_|remove_|alloc|put|batch|mark)|__alloc_frozen_pages|alloc_pages|rmqueue|free_unref_page)/,
			/^(?:kmem_cache_alloc|__kmalloc|kvfree|slab_)/,
			/^(?:mas_(?:walk|find|next|prev|store)|rcu_read|__rcu_|hrtimer_|tick_)/,
			/^(?:bprm_|exec_binprm|flush_old_exec|begin_new_exec|commit_creds|prepare_creds)/,
			/^(?:memcmp|memcpy|memset|memmove|strlen|strcmp|strncmp|_find_next_(?:zero_)?bit)$/,
		],
	},
	{
		name: "Tier 3: VFS, dcache, page cache, 9P/v9fs, ext4, erofs, overlayfs & tmpfs",
		exact: [
			"link_path_walk",
			"path_lookupat",
			"path_openat",
			"do_filp_open",
			"lookup_fast",
			"__d_lookup",
			"__d_lookup_rcu",
			"d_lookup",
			"dput",
			"d_splice_alias_ops",
			"vfs_read",
			"vfs_write",
			"vfs_open",
			"vfs_statx",
			"vfs_getattr_nosec",
			"filldir64",
			"iterate_dir",
			"filemap_map_pages",
			"filemap_read",
			"filemap_get_pages",
			"filemap_get_entry",
			"filemap_fault",
			"generic_file_read_iter",
			"copy_folio_from_iter_atomic",
			"p9_client_rpc",
			"p9_client_prepare_req",
			"p9_client_cb",
			"p9_client_walk",
			"p9_client_getattr_dotl",
			"p9_client_read",
			"p9_client_read_once",
			"p9_client_write",
			"p9_client_readdir",
			"p9_client_open",
			"p9_client_clunk",
			"p9_client_copy_file_range",
			"p9_fd_request",
		],
		patterns: [
			/^v9fs_(?:vfs_|file_|dir_|fid_|dentry_|stat|cache|refresh|inode)/,
			/^p9_(?:client_|fd_|req_|tag_|parse_|check_|pdu|zc_)/,
			/^p9pdu_/,
			/^erofs_(?:read|map|iget|lookup|namei|file|readdir|getattr|bread|get_metabuf|put_metabuf)/,
			/^z_erofs_(?:read|runqueue|decompress|lz4|pcluster|map)/,
			/^ovl_(?:lookup|open|read|write|getattr|dentry|real|path|copy_up|iterate|permission|inode)/,
			/^ext4_(?:file_|lookup|iget|map_blocks|ext_map|read|write|dirty_inode|mark_inode|journal|da_|bh_|find_entry|readdir|getattr|unlink|create|mkdir)/,
			/^jbd2_journal_(?:start|stop|get_write_access|dirty_metadata|extend)/,
			/^shmem_(?:file_|get_folio|fault|write|read|mmap)/,
			/^(?:fget|fdget|fput|__fput|get_unused_fd|fd_install|close_fd|alloc_empty_file|d_alloc|__d_alloc|inode_permission|generic_permission|nd_jump_root|step_into|walk_component|terminate_walk)/,
		],
	},
	{
		name: "Tier 4: Host virtual I/O drivers & networking (kwvsock, kwnet, kwblk, hvc_wasm, sockets)",
		exact: [
			"kwvsock_rx_drain_one",
			"kwvsock_tx_work",
			"kwvsock_rx_work",
			"kwvsock_irq",
			"kwnet_poll",
			"kwnet_xmit",
			"kwnet_irq",
			"kwblk_queue_rq",
			"kwblk_irq",
		],
		patterns: [
			/^kwvsock_/,
			/^vsock_(?:stream_|connect|poll|release|sendmsg|recvmsg)/,
			/^kwnet_/,
			/^kwblk_/,
			/^hvc_wasm/,
			/^blk_mq_(?:submit_bio|run_hw_queue|complete_request|end_request|start_request|get_tag|put_tag)/,
			/^(?:submit_bio|bio_alloc|bio_put|bio_endio)/,
			/^(?:unix_stream_|sock_sendmsg|sock_recvmsg|sock_read_iter|sock_write_iter|__sys_sendto|__sys_recvfrom|__wasm_sys_socket|__wasm_sys_connect|__wasm_sys_sendto|__wasm_sys_recvfrom)/,
			/^(?:tcp_(?:sendmsg|recvmsg|rcv_|write_xmit|ack|transmit_skb|poll)|ip_(?:rcv|output|local_deliver|finish_output)|__dev_queue_xmit|netif_rx|napi_|__alloc_skb|kfree_skb|skb_)/,
		],
	},
];

function loadCpuProfHits(paths) {
	const hits = new Map();
	for (const p of paths) {
		const prof = JSON.parse(readFileSync(p, "utf8"));
		for (const n of prof.nodes || []) {
			if (!n.hitCount) continue;
			const cf = n.callFrame;
			if (!cf || !cf.url || !cf.url.startsWith("wasm://")) continue;
			const nm = cf.functionName || "";
			if (!nm || nm.startsWith("wasm-function[")) continue;
			if (COLD_EXCLUDE_RE.test(nm)) continue;
			hits.set(nm, (hits.get(nm) || 0) + n.hitCount);
		}
	}
	return hits;
}

function generateHotOrder(wasmPath, { smpPath = null, cpuProfs = [], maxCalleeBytes = 8192 } = {}) {
	const w = readFileSync(wasmPath);
	const info = parseModuleInfo(w);
	const adj = extractCallGraph(w, info);

	// Collect all defined function names and body sizes across UP (+ optional SMP).
	const allNames = new Set();
	const nameSize = new Map();
	const nameToIdx = new Map();
	for (let i = 0; i < info.nDefFuncs; i++) {
		const idx = info.nImpFuncs + i;
		const nm = info.funcNames.get(idx);
		if (!nm) continue;
		allNames.add(nm);
		const [s, e] = info.bodies[i];
		nameSize.set(nm, e - s);
		if (!nameToIdx.has(nm)) nameToIdx.set(nm, idx);
	}
	if (smpPath) {
		const sw = readFileSync(smpPath);
		const sinfo = parseModuleInfo(sw);
		for (let i = 0; i < sinfo.nDefFuncs; i++) {
			const idx = sinfo.nImpFuncs + i;
			const nm = sinfo.funcNames.get(idx);
			if (!nm) continue;
			allNames.add(nm);
			if (!nameSize.has(nm)) {
				const [s, e] = sinfo.bodies[i];
				nameSize.set(nm, e - s);
			}
		}
	}

	const profHits = loadCpuProfHits(cpuProfs);
	const ordered = [];
	const seen = new Set();
	const sectionsOut = [];

	const add = (nm, bucket) => {
		if (!allNames.has(nm) || seen.has(nm) || COLD_EXCLUDE_RE.test(nm)) return false;
		seen.add(nm);
		ordered.push(nm);
		bucket.push(nm);
		return true;
	};

	// First: if live CPU profile hits exist, promote top sampled hot functions at the very front of Tier 0
	if (profHits.size > 0) {
		const profBucket = [];
		const sortedProf = [...profHits.entries()].sort((a, b) => b[1] - a[1]);
		for (const [nm, hits] of sortedProf) {
			if (hits >= 2) add(nm, profBucket);
		}
		if (profBucket.length > 0) {
			sectionsOut.push({ title: "Profiled Hot Roots (live V8 --cpu-prof samples >= 2)", funcs: profBucket });
		}
	}

	// Next: each architectural hot-path tier
	const tier02Roots = [];
	for (let t = 0; t < TIERS.length; t++) {
		const tier = TIERS[t];
		const bucket = [];
		for (const nm of tier.exact) {
			if (add(nm, bucket) && t <= 2) tier02Roots.push(nm);
		}
		// Match regex patterns, sorting by profile hits desc then smaller size first (better cache packing)
		const matched = [];
		for (const nm of allNames) {
			if (seen.has(nm) || COLD_EXCLUDE_RE.test(nm)) continue;
			if (tier.patterns.some((re) => re.test(nm))) matched.push(nm);
		}
		matched.sort((a, b) => {
			const ha = profHits.get(a) || 0;
			const hb = profHits.get(b) || 0;
			if (ha !== hb) return hb - ha;
			const sa = nameSize.get(a) || 0;
			const sb = nameSize.get(b) || 0;
			if (sa !== sb) return sa - sb;
			return a.localeCompare(b);
		});
		for (const nm of matched) {
			if (add(nm, bucket) && t <= 2) tier02Roots.push(nm);
		}
		sectionsOut.push({ title: tier.name, funcs: bucket });
	}

	// Tier 5: Static 1-hop direct callees of Tier 0..2 hot roots (compact helpers <= maxCalleeBytes)
	const calleeFreq = new Map();
	for (const rootNm of tier02Roots) {
		const rIdx = nameToIdx.get(rootNm);
		if (rIdx === undefined) continue;
		const callees = adj.get(rIdx);
		if (!callees) continue;
		for (const cIdx of callees) {
			const cNm = info.funcNames.get(cIdx);
			if (!cNm || seen.has(cNm) || COLD_EXCLUDE_RE.test(cNm)) continue;
			const sz = nameSize.get(cNm) || 0;
			if (sz > maxCalleeBytes) continue;
			calleeFreq.set(cNm, (calleeFreq.get(cNm) || 0) + 1);
		}
	}
	const calleeBucket = [];
	const sortedCallees = [...calleeFreq.entries()].sort((a, b) => {
		if (b[1] !== a[1]) return b[1] - a[1]; // called by more hot roots first
		return (nameSize.get(a[0]) || 0) - (nameSize.get(b[0]) || 0);
	});
	for (const [nm] of sortedCallees) add(nm, calleeBucket);
	sectionsOut.push({
		title: `Tier 5: Static 1-hop direct callees of Tier 0..2 hot roots (<= ${maxCalleeBytes} B, ordered by caller fan-in)`,
		funcs: calleeBucket,
	});

	let hotBytes = 0;
	for (const nm of ordered) hotBytes += nameSize.get(nm) || 0;
	const lines = [
		"# SPDX-License-Identifier: GPL-2.0-or-later",
		"# Linux 7.4 vmlinux32.wasm PGO Hot-Function Ordering File",
		"# Generated by kernel/tools/pgo/gen-hot-order.mjs",
		`# Total hot functions: ${ordered.length} (${(hotBytes / 1024).toFixed(1)} KiB Wasm code placed contiguously at front of module)`,
		"# Format: one symbol name per line (compatible with reorder-wasm-funcs.mjs & LLD --symbol-ordering-file=).",
		"# Note: wasm-ld 22 does not support --symbol-ordering-file (ELF LLD only); apply post-link via",
		"#       node kernel/tools/pgo/reorder-wasm-funcs.mjs <in.wasm> kernel/tools/pgo/hot-funcs.order -o <out.wasm>",
		"",
	];
	for (const sec of sectionsOut) {
		lines.push(`# === ${sec.title} (${sec.funcs.length} funcs) ===`);
		for (const nm of sec.funcs) lines.push(nm);
		lines.push("");
	}
	return { text: lines.join("\n"), count: ordered.length, hotBytes, sections: sectionsOut.map((s) => [s.title, s.funcs.length]) };
}

if (import.meta.url === `file://${process.argv[1]}`) {
	const args = process.argv.slice(2);
	let smpPath = null;
	let outPath = null;
	const cpuProfs = [];
	const pos = [];
	for (let i = 0; i < args.length; i++) {
		const a = args[i];
		if (a === "--smp") smpPath = args[++i];
		else if (a === "--cpuprof") cpuProfs.push(args[++i]);
		else if (a === "-o" || a === "--output") outPath = args[++i];
		else if (a === "-h" || a === "--help") {
			console.log("Usage: gen-hot-order.mjs <vmlinux32.wasm> [--smp <smp.wasm>] [--cpuprof <p.cpuprofile>]... -o <hot-funcs.order>");
			process.exit(0);
		} else pos.push(a);
	}
	if (pos.length !== 1 || !outPath) {
		console.error("Usage: gen-hot-order.mjs <vmlinux32.wasm> [--smp <smp.wasm>] [--cpuprof <p.cpuprofile>]... -o <hot-funcs.order>");
		process.exit(2);
	}
	const r = generateHotOrder(pos[0], { smpPath, cpuProfs });
	writeFileSync(outPath, r.text, "utf8");
	console.log(`wrote ${outPath}: ${r.count} hot functions (${(r.hotBytes / 1024).toFixed(1)} KiB Wasm code)`);
	for (const [title, n] of r.sections) console.log(`  - ${title}: ${n}`);
}
