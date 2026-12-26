// SPDX-License-Identifier: MIT
// Copyright (C) 2026 Pooya Parsa <pooya@pi0.io>
// Wave 17 Correctness Suite B (unkernel): adversarial UP & SMP (--cpus 2)
// invariants for live Linux 7.4 unkernel.wasm:
//   1. fork() COW isolation (parent & child bidirectional)
//   2. mprotect() 4 KiB sub-page boundary fault precision (RW | RO | PROT_NONE | RW)
//   3. madvise(MADV_DONTNEED) zero-repopulate & MADV_FREE safety without neighbor over-zap
//   4. 9P fallback safety (EOPNOTSUPP on TREAD_SMALL/TWRITE_SMALL/TREADDIRPLUS/TCLUNK_BATCH/TCOPY_FILE_RANGE)
//   5. clock_gettime(CLOCK_MONOTONIC) monotonicity (single-thread & cross-CPU lock-ordered)
//   6. clone/pthread multi-thread atomic counters & release-acquire visibility under --cpus 2
//
//   node --test test/w17-os-correctness.test.ts

import test, { after, before, describe } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { bundledKernelUrl, createKernel, MemoryFs, nodeFs } from "../js/node.ts";
import { P9FrameAssembler, serve9p } from "../js/core/9p.ts";
import type { Vsock, VsockConnection, VsockListener } from "../js/core/vsock.ts";

const testKernel = process.env.UNKERNEL_TEST_KERNEL
	? path.resolve(process.env.UNKERNEL_TEST_KERNEL)
	: undefined;
const kernelFile = testKernel ?? fileURLToPath(bundledKernelUrl);
const kernelBytes = readFileSync(kernelFile);
const kernelModule = await WebAssembly.compile(kernelBytes);
const hasSmpPatch =
	WebAssembly.Module.customSections(kernelModule, "unkernel.kernel.smp.kwpatch").length > 0;

const KERNEL_TROUBLE = /WARNING:|BUG:|INFO: rcu| stall|blocked for more|Oops|Call trace|Kernel panic/;
const nprocAt = (n: number) =>
	`i=0; while [ $(nproc) -lt ${n} ] && [ $i -lt 1000 ]; do usleep 10000; i=$((i+1)); done; nproc`;

function sha256Hex(data: Uint8Array | string): string {
	return createHash("sha256").update(data).digest("hex");
}

function findZigBinary(): string {
	const repoZig = fileURLToPath(new URL("../vendor/toolchain/zig/zig", import.meta.url));
	if (existsSync(repoZig)) return repoZig;
	return "zig";
}

// Self-contained AArch64 static musl C probe exercising MMU/COW/mprotect/madvise/clock/clone/copy_file_range.
const W17_PROBE_C = String.raw`
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef MADV_FREE
#define MADV_FREE 8
#endif

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_got_sig = 0;
static volatile uintptr_t g_fault_addr = 0;

static void segv_handler(int sig, siginfo_t *si, void *uctx) {
	(void)uctx;
	g_got_sig = sig;
	g_fault_addr = (uintptr_t)(si ? si->si_addr : NULL);
	siglongjmp(g_jmp, 1);
}

static void install_segv(void) {
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = segv_handler;
	sa.sa_flags = SA_SIGINFO | SA_NODEFER;
	if (sigaction(SIGSEGV, &sa, NULL) != 0) {
		perror("sigaction");
		exit(2);
	}
}

static uint8_t parent_byte(size_t page, size_t off) {
	return (uint8_t)(((page * 37u + (off & 0xffu) + 1u) & 0xffu) | 1u);
}

static int test_fork_cow(void) {
	const size_t npages = 16;
	const size_t len = npages * 4096;
	uint8_t *buf = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (buf == MAP_FAILED) { perror("mmap"); return 1; }

	for (size_t p = 0; p < npages; p++) {
		for (size_t i = 0; i < 4096; i++) {
			buf[p * 4096 + i] = parent_byte(p, i);
		}
	}

	// Phase 1: 4 concurrent children mutate every 4 KiB page; parent must stay bit-exact.
	pid_t pids[4];
	for (int c = 0; c < 4; c++) {
		pid_t pid = fork();
		if (pid < 0) { perror("fork"); return 2; }
		if (pid == 0) {
			for (size_t p = 0; p < npages; p++) {
				for (size_t i = 0; i < 4096; i++) {
					if (buf[p * 4096 + i] != parent_byte(p, i)) _exit(10 + c);
				}
			}
			uint8_t mark = (uint8_t)((c + 1) * 0x11);
			for (size_t p = 0; p < npages; p++) {
				memset(buf + p * 4096, mark ^ (uint8_t)(p + 0x55), 4096);
			}
			for (size_t p = 0; p < npages; p++) {
				uint8_t want = mark ^ (uint8_t)(p + 0x55);
				if (buf[p * 4096] != want || buf[p * 4096 + 2048] != want || buf[p * 4096 + 4095] != want) {
					_exit(20 + c);
				}
			}
			_exit(0);
		}
		pids[c] = pid;
	}
	for (int c = 0; c < 4; c++) {
		int st = 0;
		if (waitpid(pids[c], &st, 0) < 0) { perror("waitpid"); return 3; }
		if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
			fprintf(stderr, "child %d failed status=0x%x\n", c, st);
			return 4;
		}
	}
	for (size_t p = 0; p < npages; p++) {
		for (size_t i = 0; i < 4096; i++) {
			if (buf[p * 4096 + i] != parent_byte(p, i)) {
				fprintf(stderr, "COW leak into parent at page=%zu off=%zu got=0x%02x want=0x%02x\n",
					p, i, buf[p * 4096 + i], parent_byte(p, i));
				return 5;
			}
		}
	}

	// Phase 2: Parent mutates after fork while child (synchronized via pipe) must still read original bytes.
	int pfd[2];
	if (pipe(pfd) != 0) { perror("pipe"); return 6; }
	pid_t pid = fork();
	if (pid < 0) { perror("fork2"); return 7; }
	if (pid == 0) {
		close(pfd[1]);
		char go = 0;
		if (read(pfd[0], &go, 1) != 1) _exit(30);
		close(pfd[0]);
		for (size_t i = 0; i < 4096; i++) {
			if (buf[i] != parent_byte(0, i)) _exit(31);
			if (buf[(npages - 1) * 4096 + i] != parent_byte(npages - 1, i)) _exit(32);
		}
		memset(buf, 0xDD, 4096);
		_exit(0);
	}
	close(pfd[0]);
	memset(buf, 0xEE, 4096);
	memset(buf + (npages - 1) * 4096, 0xEE, 4096);
	if (write(pfd[1], "G", 1) != 1) { perror("write pipe"); return 8; }
	close(pfd[1]);
	int st = 0;
	if (waitpid(pid, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
		fprintf(stderr, "phase2 child failed status=0x%x\n", st);
		return 9;
	}
	for (size_t i = 0; i < 4096; i++) {
		if (buf[i] != 0xEE) {
			fprintf(stderr, "phase2 parent corrupted at %zu got=0x%02x\n", i, buf[i]);
			return 10;
		}
	}

	munmap(buf, len);
	puts("FORK_COW_OK");
	return 0;
}

static int expect_segv_write_u32(volatile uint32_t *ptr, uint32_t val, uintptr_t expected_addr) {
	g_got_sig = 0;
	g_fault_addr = 0;
	if (sigsetjmp(g_jmp, 1) == 0) {
		*ptr = val;
		fprintf(stderr, "FAIL: expected SIGSEGV writing to %p\n", (void *)ptr);
		return -1;
	}
	if (g_got_sig != SIGSEGV) {
		fprintf(stderr, "FAIL: expected SIGSEGV got sig=%d\n", (int)g_got_sig);
		return -1;
	}
	if ((g_fault_addr & ~(uintptr_t)0xfff) != (expected_addr & ~(uintptr_t)0xfff)) {
		fprintf(stderr, "FAIL: wrong fault page got=0x%lx want=0x%lx\n",
			(unsigned long)g_fault_addr, (unsigned long)expected_addr);
		return -1;
	}
	return 0;
}

static int expect_segv_read_u32(volatile uint32_t *ptr, uintptr_t expected_addr) {
	g_got_sig = 0;
	g_fault_addr = 0;
	if (sigsetjmp(g_jmp, 1) == 0) {
		volatile uint32_t v = *ptr;
		(void)v;
		fprintf(stderr, "FAIL: expected SIGSEGV reading from %p\n", (void *)ptr);
		return -1;
	}
	if (g_got_sig != SIGSEGV) {
		fprintf(stderr, "FAIL: expected SIGSEGV got sig=%d\n", (int)g_got_sig);
		return -1;
	}
	if ((g_fault_addr & ~(uintptr_t)0xfff) != (expected_addr & ~(uintptr_t)0xfff)) {
		fprintf(stderr, "FAIL: wrong fault page got=0x%lx want=0x%lx\n",
			(unsigned long)g_fault_addr, (unsigned long)expected_addr);
		return -1;
	}
	return 0;
}

static int expect_segv_straddle_write_u64(volatile uint8_t *ptr) {
	g_got_sig = 0;
	g_fault_addr = 0;
	if (sigsetjmp(g_jmp, 1) == 0) {
		uint64_t val = 0x1122334455667788ULL;
		__asm__ volatile("str %0, [%1]" : : "r"(val), "r"(ptr) : "memory");
		fprintf(stderr, "FAIL: expected SIGSEGV straddle write at %p\n", (void *)ptr);
		return -1;
	}
	return (g_got_sig == SIGSEGV) ? 0 : -1;
}

static int expect_segv_straddle_read_u64(volatile uint8_t *ptr) {
	g_got_sig = 0;
	g_fault_addr = 0;
	if (sigsetjmp(g_jmp, 1) == 0) {
		uint64_t out = 0;
		__asm__ volatile("ldr %0, [%1]" : "=r"(out) : "r"(ptr) : "memory");
		(void)out;
		fprintf(stderr, "FAIL: expected SIGSEGV straddle read at %p\n", (void *)ptr);
		return -1;
	}
	return (g_got_sig == SIGSEGV) ? 0 : -1;
}

static int test_mprotect_4k(void) {
	install_segv();
	// 4 x 4 KiB = 16 KiB (single Apple Silicon host page)
	uint8_t *base = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED) { perror("mmap"); return 1; }

	for (uint32_t p = 0; p < 4; p++) {
		uint32_t *w = (uint32_t *)(base + p * 4096);
		for (uint32_t i = 0; i < 1024; i++) {
			w[i] = 0xA0000000u | (p << 16) | i;
		}
	}

	// Alternating 4 KiB protections: page 0 = RW, page 1 = RO, page 2 = PROT_NONE, page 3 = RW
	if (mprotect(base + 4096, 4096, PROT_READ) != 0) { perror("mprotect RO"); return 2; }
	if (mprotect(base + 8192, 4096, PROT_NONE) != 0) { perror("mprotect NONE"); return 3; }

	// Valid RW sibling sub-pages 0 and 3 must remain fully readable & writable.
	volatile uint32_t *p0_start = (volatile uint32_t *)(base + 0);
	volatile uint32_t *p0_end   = (volatile uint32_t *)(base + 4092);
	volatile uint32_t *p1_start = (volatile uint32_t *)(base + 4096);
	volatile uint32_t *p1_end   = (volatile uint32_t *)(base + 4096 + 4092);
	volatile uint32_t *p2_start = (volatile uint32_t *)(base + 8192);
	volatile uint32_t *p2_end   = (volatile uint32_t *)(base + 8192 + 4092);
	volatile uint32_t *p3_start = (volatile uint32_t *)(base + 12288);
	volatile uint32_t *p3_end   = (volatile uint32_t *)(base + 12288 + 4092);

	*p0_start = 0x12345678u;
	*p0_end   = 0x87654321u;
	*p3_start = 0xCAFEBABEu;
	*p3_end   = 0xDEADBEEFu;
	if (*p0_start != 0x12345678u || *p0_end != 0x87654321u) return 4;
	if (*p3_start != 0xCAFEBABEu || *p3_end != 0xDEADBEEFu) return 5;

	// RO page 1 reads succeed.
	if (*p1_start != 0xA0010000u || *p1_end != (0xA0010000u | 1023u)) return 6;

	// RO page 1 writes MUST trap and NOT mutate memory.
	if (expect_segv_write_u32(p1_start, 0xBAD00001u, (uintptr_t)p1_start) != 0) return 7;
	if (expect_segv_write_u32(p1_end,   0xBAD00002u, (uintptr_t)p1_end)   != 0) return 8;
	if (*p1_start != 0xA0010000u || *p1_end != (0xA0010000u | 1023u)) {
		fprintf(stderr, "RO page 1 mutated after SIGSEGV!\n");
		return 9;
	}

	// PROT_NONE page 2 reads and writes MUST trap.
	if (expect_segv_read_u32(p2_start, (uintptr_t)p2_start) != 0) return 10;
	if (expect_segv_write_u32(p2_end, 0xBAD00003u, (uintptr_t)p2_end) != 0) return 11;

	// Unaligned 8-byte accesses straddling 4 KiB boundaries MUST trap!
	if (expect_segv_straddle_write_u64(base + 4092) != 0) return 12;
	if (*p1_start != 0xA0010000u) {
		fprintf(stderr, "straddle write leaked into RO page 1!\n");
		return 13;
	}
	if (expect_segv_straddle_read_u64(base + 4096 + 4092) != 0) return 14;

	// Upgrade page 1 back to RW -> writes must now succeed.
	if (mprotect(base + 4096, 4096, PROT_READ | PROT_WRITE) != 0) { perror("mprotect RW"); return 15; }
	*p1_start = 0x55AA55AAu;
	if (*p1_start != 0x55AA55AAu) return 16;

	// Upgrade page 2 to RO -> original content must still be intact; then downgrade back to PROT_NONE -> must fault again (TLB invalidation check).
	if (mprotect(base + 8192, 4096, PROT_READ) != 0) { perror("mprotect p2 RO"); return 17; }
	if (*p2_start != 0xA0020000u || *p2_end != (0xA0020000u | 1023u)) return 18;
	if (mprotect(base + 8192, 4096, PROT_NONE) != 0) { perror("mprotect p2 NONE2"); return 19; }
	if (expect_segv_read_u32(p2_start, (uintptr_t)p2_start) != 0) return 20;

	munmap(base, 4 * 4096);
	puts("MPROTECT_4K_OK");
	return 0;
}

static int test_madvise_zero(void) {
	const size_t npages = 8;
	const size_t len = npages * 4096;
	uint8_t *base = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED) { perror("mmap"); return 1; }

	// Fill all 8 pages with non-zero bytes.
	for (size_t p = 0; p < npages; p++) {
		for (size_t i = 0; i < 4096; i++) {
			base[p * 4096 + i] = (uint8_t)(((0xC3u ^ ((p * 17u + i) & 0x7fu)) | 1u));
		}
	}

	// MADV_DONTNEED middle 4 pages (pages 1..=4).
	if (madvise(base + 4096, 4 * 4096, MADV_DONTNEED) != 0) { perror("madvise DONTNEED"); return 2; }

	// Pages 1..=4 MUST repopulate as strictly 0x00!
	for (size_t p = 1; p <= 4; p++) {
		for (size_t i = 0; i < 4096; i++) {
			if (base[p * 4096 + i] != 0) {
				fprintf(stderr, "MADV_DONTNEED non-zero at page=%zu off=%zu got=0x%02x\n",
					p, i, base[p * 4096 + i]);
				return 3;
			}
		}
	}
	// Untouched neighbor pages 0, 5, 6, 7 MUST retain their exact original bytes!
	for (size_t p = 0; p < npages; p++) {
		if (p >= 1 && p <= 4) continue;
		for (size_t i = 0; i < 4096; i++) {
			uint8_t want = (uint8_t)(((0xC3u ^ ((p * 17u + i) & 0x7fu)) | 1u));
			if (base[p * 4096 + i] != want) {
				fprintf(stderr, "MADV_DONTNEED clobbered neighbor page=%zu off=%zu got=0x%02x want=0x%02x\n",
					p, i, base[p * 4096 + i], want);
				return 4;
			}
		}
	}

	// Sub-16KiB single 4 KiB page MADV_DONTNEED (page 2 only while pages 1 and 3 are dirty 0x7E).
	memset(base + 4096, 0x7E, 3 * 4096);
	if (madvise(base + 2 * 4096, 4096, MADV_DONTNEED) != 0) { perror("madvise single 4k"); return 5; }
	for (size_t i = 0; i < 4096; i++) {
		if (base[1 * 4096 + i] != 0x7E) { fprintf(stderr, "single-4k DONTNEED clobbered page 1\n"); return 6; }
		if (base[2 * 4096 + i] != 0x00) { fprintf(stderr, "single-4k DONTNEED non-zero on page 2\n"); return 7; }
		if (base[3 * 4096 + i] != 0x7E) { fprintf(stderr, "single-4k DONTNEED clobbered page 3\n"); return 8; }
	}

	// MADV_FREE on pages 1..=2: must succeed, leave neighbors intact, and bytes must be either 0x5B or 0x00.
	memset(base + 4096, 0x5B, 2 * 4096);
	int rc = madvise(base + 4096, 2 * 4096, MADV_FREE);
	if (rc != 0 && errno != EINVAL) { perror("madvise FREE"); return 9; }
	for (size_t p = 1; p <= 2; p++) {
		uint8_t first = base[p * 4096];
		if (first != 0x5B && first != 0x00) {
			fprintf(stderr, "MADV_FREE garbage byte 0x%02x on page %zu\n", first, p);
			return 10;
		}
		for (size_t i = 0; i < 4096; i++) {
			uint8_t b = base[p * 4096 + i];
			if (b != 0x5B && b != 0x00) {
				fprintf(stderr, "MADV_FREE corrupted page=%zu off=%zu got=0x%02x\n", p, i, b);
				return 11;
			}
		}
	}
	for (size_t i = 0; i < 4096; i++) {
		if (base[3 * 4096 + i] != 0x7E) { fprintf(stderr, "MADV_FREE clobbered page 3\n"); return 12; }
	}

	munmap(base, len);
	puts("MADVISE_ZERO_OK");
	return 0;
}

static uint64_t mono_ns(void) {
	struct timespec ts;
	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
		perror("clock_gettime");
		exit(40);
	}
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

struct clock_ctx {
	pthread_mutex_t mu;
	uint64_t shared_last;
	int fail;
};

static void *clock_worker(void *arg) {
	struct clock_ctx *ctx = (struct clock_ctx *)arg;
	uint64_t prev = mono_ns();
	for (int i = 0; i < 15000; i++) {
		uint64_t cur = mono_ns();
		if (cur < prev) {
			fprintf(stderr, "per-thread CLOCK_MONOTONIC went backwards: %llu < %llu\n",
				(unsigned long long)cur, (unsigned long long)prev);
			ctx->fail = 1;
			return NULL;
		}
		prev = cur;
		if ((i & 255) == 0) {
			pthread_mutex_lock(&ctx->mu);
			uint64_t locked_cur = mono_ns();
			if (locked_cur < ctx->shared_last) {
				fprintf(stderr, "cross-thread CLOCK_MONOTONIC went backwards: %llu < %llu\n",
					(unsigned long long)locked_cur, (unsigned long long)ctx->shared_last);
				ctx->fail = 2;
				pthread_mutex_unlock(&ctx->mu);
				return NULL;
			}
			ctx->shared_last = locked_cur;
			pthread_mutex_unlock(&ctx->mu);
		}
	}
	return NULL;
}

static int test_clock_mono(void) {
	uint64_t t0 = mono_ns();
	uint64_t prev = t0;
	for (int i = 0; i < 20000; i++) {
		uint64_t cur = mono_ns();
		if (cur < prev) {
			fprintf(stderr, "CLOCK_MONOTONIC regressed at iter %d: %llu < %llu\n",
				i, (unsigned long long)cur, (unsigned long long)prev);
			return 1;
		}
		prev = cur;
	}
	struct timespec nap = { .tv_sec = 0, .tv_nsec = 25000000 };
	nanosleep(&nap, NULL);
	uint64_t t1 = mono_ns();
	if (t1 <= t0) {
		fprintf(stderr, "CLOCK_MONOTONIC did not advance: t0=%llu t1=%llu\n",
			(unsigned long long)t0, (unsigned long long)t1);
		return 2;
	}

	struct clock_ctx ctx;
	pthread_mutex_init(&ctx.mu, NULL);
	ctx.shared_last = t1;
	ctx.fail = 0;
	pthread_t th[2];
	for (int k = 0; k < 2; k++) {
		if (pthread_create(&th[k], NULL, clock_worker, &ctx) != 0) { perror("pthread_create"); return 3; }
	}
	for (int k = 0; k < 2; k++) pthread_join(th[k], NULL);
	pthread_mutex_destroy(&ctx.mu);
	if (ctx.fail != 0) return 4;

	printf("CLOCK_MONO_OK delta_us=%llu\n", (unsigned long long)((t1 - t0) / 1000ULL));
	return 0;
}

struct atomic_ctx {
	_Atomic uint64_t ctr_add;
	_Atomic uint64_t ctr_cas;
	pthread_mutex_t mu;
	uint64_t mu_sum;
	_Atomic uint64_t ready;
	_Atomic uint64_t ack;
	uint64_t payload[32];
	int fail;
};

static void *atomic_worker(void *arg) {
	struct atomic_ctx *ctx = (struct atomic_ctx *)arg;
	for (int i = 0; i < 25000; i++) {
		atomic_fetch_add_explicit(&ctx->ctr_add, 1, memory_order_acq_rel);
	}
	for (int i = 0; i < 15000; i++) {
		uint64_t cur = atomic_load_explicit(&ctx->ctr_cas, memory_order_relaxed);
		while (!atomic_compare_exchange_weak_explicit(
			&ctx->ctr_cas, &cur, cur + 1, memory_order_acq_rel, memory_order_relaxed)) {
		}
	}
	for (int i = 0; i < 4000; i++) {
		pthread_mutex_lock(&ctx->mu);
		ctx->mu_sum += 1;
		pthread_mutex_unlock(&ctx->mu);
	}
	return NULL;
}

static void *handoff_consumer(void *arg) {
	struct atomic_ctx *ctx = (struct atomic_ctx *)arg;
	for (uint64_t r = 1; r <= 400; r++) {
		while (atomic_load_explicit(&ctx->ready, memory_order_acquire) < r) {
			sched_yield();
		}
		for (size_t i = 0; i < 32; i++) {
			uint64_t want = r * 0x1000003ULL + i;
			if (ctx->payload[i] != want) {
				fprintf(stderr, "acq-rel visibility failure round=%llu idx=%zu got=%llu want=%llu\n",
					(unsigned long long)r, i, (unsigned long long)ctx->payload[i], (unsigned long long)want);
				ctx->fail = 1;
				atomic_store_explicit(&ctx->ack, 999999, memory_order_release);
				return NULL;
			}
		}
		atomic_store_explicit(&ctx->ack, r, memory_order_release);
	}
	return NULL;
}

static int test_clone_atomics(void) {
	struct atomic_ctx ctx;
	memset(&ctx, 0, sizeof(ctx));
	pthread_mutex_init(&ctx.mu, NULL);

	pthread_t th[4];
	for (int k = 0; k < 4; k++) {
		if (pthread_create(&th[k], NULL, atomic_worker, &ctx) != 0) { perror("pthread_create"); return 1; }
	}
	for (int k = 0; k < 4; k++) pthread_join(th[k], NULL);

	uint64_t got_add = atomic_load(&ctx.ctr_add);
	uint64_t got_cas = atomic_load(&ctx.ctr_cas);
	if (got_add != 100000ULL || got_cas != 60000ULL || ctx.mu_sum != 16000ULL) {
		fprintf(stderr, "atomic mismatch add=%llu cas=%llu mu=%llu\n",
			(unsigned long long)got_add, (unsigned long long)got_cas, (unsigned long long)ctx.mu_sum);
		return 2;
	}

	// Release-acquire cross-thread memory ordering check.
	pthread_t cons;
	if (pthread_create(&cons, NULL, handoff_consumer, &ctx) != 0) { perror("pthread_create cons"); return 3; }
	for (uint64_t r = 1; r <= 400; r++) {
		for (size_t i = 0; i < 32; i++) {
			ctx.payload[i] = r * 0x1000003ULL + i;
		}
		atomic_store_explicit(&ctx.ready, r, memory_order_release);
		while (atomic_load_explicit(&ctx.ack, memory_order_acquire) < r) {
			sched_yield();
		}
		if (ctx.fail) break;
	}
	pthread_join(cons, NULL);
	pthread_mutex_destroy(&ctx.mu);
	if (ctx.fail) return 4;

	printf("CLONE_ATOMICS_OK add=%llu cas=%llu mu=%llu\n",
		(unsigned long long)got_add, (unsigned long long)got_cas, (unsigned long long)ctx.mu_sum);
	return 0;
}

static int test_copy_file_range(const char *src, const char *dst) {
	int in_fd = open(src, O_RDONLY);
	if (in_fd < 0) { perror("open src"); return 1; }
	struct stat st;
	if (fstat(in_fd, &st) != 0) { perror("fstat"); close(in_fd); return 2; }
	int out_fd = open(dst, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (out_fd < 0) { perror("open dst"); close(in_fd); return 3; }

	off_t off_in = 0, off_out = 0;
	size_t rem = (size_t)st.st_size;
	while (rem > 0) {
		ssize_t n = syscall(SYS_copy_file_range, in_fd, &off_in, out_fd, &off_out, rem, 0);
		if (n < 0) {
			fprintf(stderr, "copy_file_range failed errno=%d (%s)\n", errno, strerror(errno));
			close(in_fd);
			close(out_fd);
			return 4;
		}
		if (n == 0) break;
		rem -= (size_t)n;
	}
	close(in_fd);
	close(out_fd);
	if (rem != 0) {
		fprintf(stderr, "copy_file_range short copy rem=%zu\n", rem);
		return 5;
	}
	printf("COPY_FILE_RANGE_OK bytes=%lld\n", (long long)st.st_size);
	return 0;
}

static int test_asid_switch_mm(void) {
	void *hint = mmap(NULL, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (hint == MAP_FAILED) { perror("mmap hint"); return 1; }
	munmap(hint, 4 * 4096);

	int a2b[2], b2a[2];
	if (pipe(a2b) != 0 || pipe(b2a) != 0) { perror("pipe"); return 2; }

	pid_t pa = fork();
	if (pa == 0) {
		close(a2b[0]); close(b2a[1]);
		uint8_t *p = mmap(hint, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		if (p != (uint8_t *)hint) _exit(10);
		memset(p, 0xAA, 4 * 4096);
		for (int r = 0; r < 40; r++) {
			p[r * 64] = (uint8_t)(0xA0 | (r & 0x0f));
			char tok = (char)r;
			if (write(a2b[1], &tok, 1) != 1) _exit(11);
			if (read(b2a[0], &tok, 1) != 1) _exit(12);
			if (p[r * 64] != (uint8_t)(0xA0 | (r & 0x0f)) || p[4096] != 0xAA || p[12288] != 0xAA) _exit(13);
		}
		_exit(0);
	}
	pid_t pb = fork();
	if (pb == 0) {
		close(a2b[1]); close(b2a[0]);
		uint8_t *p = mmap(hint, 4 * 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
		if (p != (uint8_t *)hint) _exit(20);
		memset(p, 0x55, 4 * 4096);
		for (int r = 0; r < 40; r++) {
			char tok = 0;
			if (read(a2b[0], &tok, 1) != 1) _exit(21);
			p[r * 64] = (uint8_t)(0x50 | (r & 0x0f));
			if (p[4096] != 0x55 || p[12288] != 0x55) _exit(22);
			if (write(b2a[1], &tok, 1) != 1) _exit(23);
		}
		_exit(0);
	}
	close(a2b[0]); close(a2b[1]); close(b2a[0]); close(b2a[1]);
	int sa = 0, sb = 0;
	waitpid(pa, &sa, 0);
	waitpid(pb, &sb, 0);
	if (!WIFEXITED(sa) || WEXITSTATUS(sa) != 0 || !WIFEXITED(sb) || WEXITSTATUS(sb) != 0) {
		fprintf(stderr, "asid child failed sa=0x%x sb=0x%x\n", sa, sb);
		return 3;
	}
	puts("ASID_SWITCH_MM_OK");
	return 0;
}

int main(int argc, char **argv) {
	if (argc < 2) { fprintf(stderr, "usage: w17_probe <cmd>\n"); return 2; }
	if (strcmp(argv[1], "fork-cow") == 0) return test_fork_cow();
	if (strcmp(argv[1], "mprotect-4k") == 0) return test_mprotect_4k();
	if (strcmp(argv[1], "madvise-zero") == 0) return test_madvise_zero();
	if (strcmp(argv[1], "asid-switch-mm") == 0) return test_asid_switch_mm();
	if (strcmp(argv[1], "clock-mono") == 0) return test_clock_mono();
	if (strcmp(argv[1], "clone-atomics") == 0) return test_clone_atomics();
	if (strcmp(argv[1], "copy-file-range") == 0 && argc >= 4) return test_copy_file_range(argv[2], argv[3]);
	fprintf(stderr, "unknown cmd: %s\n", argv[1]);
	return 2;
}
`;

// --- Protocol-level 9P fallback helpers (independent of js/core/9p.ts internals) ---

const P9_EOPNOTSUPP = 95;
const P9_RLERROR = 7;
const P9_TVERSION = 100;
const P9_TATTACH = 104;
const P9_TWALK = 110;
const P9_TLOPEN = 12;
const P9_TREAD = 116;
const P9_TCLUNK = 120;
const P9_TCOPY_FILE_RANGE = 80;
const P9_TREAD_SMALL = 82;
const P9_TWRITE_SMALL = 84;
const P9_TREADDIRPLUS = 86;
const P9_TCLUNK_BATCH = 88;

const textEnc = new TextEncoder();
const textDec = new TextDecoder();

class P9Enc {
	parts: number[] = [];
	u8(v: number) { this.parts.push(v & 0xff); return this; }
	u16(v: number) { return this.u8(v).u8(v >> 8); }
	u32(v: number) { return this.u16(v & 0xffff).u16(v >>> 16); }
	u64(v: number) { return this.u32(v % 2 ** 32).u32(Math.floor(v / 2 ** 32)); }
	str(s: string) {
		const b = textEnc.encode(s);
		this.u16(b.length);
		for (const x of b) this.u8(x);
		return this;
	}
	frame(type: number, tag: number): Uint8Array {
		const n = this.parts.length + 7;
		return Uint8Array.from([
			n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24,
			type, tag & 0xff, tag >> 8,
			...this.parts,
		]);
	}
}

class FakeVsock implements Vsock {
	guestCid = 3;
	stats = { open: 0, accepted: 0, connected: 0, refused: 0, resets: 0, bytesIn: 0, bytesOut: 0, violations: 0 };
	handler: ((c: VsockConnection) => void) | undefined;

	listen(port: number, onConnection?: (conn: VsockConnection) => void): VsockListener {
		this.handler = onConnection;
		return {
			port,
			accept: () => Promise.resolve(null),
			close() {},
			async *[Symbol.asyncIterator]() {},
		};
	}

	connect(): Promise<VsockConnection> {
		return Promise.reject(new Error("unused"));
	}

	open() {
		const c2s = new TransformStream<Uint8Array, Uint8Array>();
		const s2c = new TransformStream<Uint8Array, Uint8Array>();
		let resolveClosed!: (how: "closed" | "reset") => void;
		const end = (how: "closed" | "reset") => {
			void c2s.writable.abort().catch(() => {});
			void s2c.writable.abort().catch(() => {});
			resolveClosed(how);
		};
		const conn: VsockConnection = {
			localPort: 564,
			remotePort: 2001,
			readable: c2s.readable,
			writable: s2c.writable,
			close() { end("closed"); },
			reset() { end("reset"); },
			closed: new Promise((r) => (resolveClosed = r)),
		};
		this.handler!(conn);
		return { toServer: c2s.writable, fromServer: s2c.readable };
	}
}

describe("Wave 17 OS Correctness Suite B (unkernel)", () => {
	let workDir = "";
	let probeBytes: Uint8Array;

	before(() => {
		workDir = mkdtempSync(path.join(tmpdir(), "w17-unkernel-correct-"));
		const srcPath = path.join(workDir, "w17_probe.c");
		const binPath = path.join(workDir, "w17_probe");
		writeFileSync(srcPath, W17_PROBE_C, "utf8");
		execFileSync(findZigBinary(), [
			"cc", "-target", "aarch64-linux-musl", "-static", "-O2", "-pthread",
			"-o", binPath, srcPath,
		], { stdio: "pipe" });
		probeBytes = readFileSync(binPath);
	});

	after(() => {
		if (workDir) rmSync(workDir, { recursive: true, force: true });
	});

	test("9P protocol: standard Node 9P server returns EOPNOTSUPP for vendor batch/small ops without breaking session", async () => {
		const vsock = new FakeVsock();
		const srv = serve9p(vsock);
		const mem = new MemoryFs({ "hello.txt": "fallback-exact-body\n" });
		const exp = srv.add(mem);
		const { toServer, fromServer } = vsock.open();
		const writer = toServer.getWriter();
		const reader = fromServer.getReader();
		const asm = new P9FrameAssembler(1 << 20);

		const sendRpc = async (frame: Uint8Array): Promise<Uint8Array> => {
			await writer.write(frame);
			for (;;) {
				const existing = asm.next();
				if (existing) return existing;
				const { done, value } = await reader.read();
				assert.equal(done, false, "9P server unexpectedly closed connection");
				asm.push(value!);
			}
		};

		try {
			// Tversion + Tattach
			const rver = await sendRpc(new P9Enc().u32(128 * 1024).str("9P2000.L").frame(P9_TVERSION, 0xffff));
			assert.equal(rver[4], P9_TVERSION + 1);
			const ratt = await sendRpc(new P9Enc().u32(0).u32(0xffffffff).str("root").str(exp.name).u32(0).frame(P9_TATTACH, 1));
			assert.equal(ratt[4], P9_TATTACH + 1);

			// Probe every new Wave 16/17 vendor opcode: each MUST return Rlerror(EOPNOTSUPP = 95).
			const vendorProbes: Array<[string, number, P9Enc]> = [
				["TREAD_SMALL", P9_TREAD_SMALL, new P9Enc().u32(0).u16(1).str("hello.txt").u32(65536)],
				["TWRITE_SMALL", P9_TWRITE_SMALL, new P9Enc().u32(0).u16(1).str("new.txt").u32(0o644).u32(3).u8(65).u8(66).u8(67)],
				["TREADDIRPLUS", P9_TREADDIRPLUS, new P9Enc().u32(0).u64(0).u32(8192)],
				["TCLUNK_BATCH", P9_TCLUNK_BATCH, new P9Enc().u16(1).u32(99)],
				["TCOPY_FILE_RANGE", P9_TCOPY_FILE_RANGE, new P9Enc().u32(0).u64(0).u32(0).u64(0).u64(16).u32(0)],
			];
			let tag = 10;
			for (const [name, op, body] of vendorProbes) {
				const rep = await sendRpc(body.frame(op, tag++));
				assert.equal(rep[4], P9_RLERROR, `${name} (${op}) must reply Rlerror`);
				const errno = new DataView(rep.buffer, rep.byteOffset, rep.byteLength).getUint32(7, true);
				assert.equal(errno, P9_EOPNOTSUPP, `${name} (${op}) must return EOPNOTSUPP (95), got ${errno}`);
			}

			// Standard 9P2000.L walk + lopen + read + clunk MUST still succeed cleanly after all EOPNOTSUPP probes!
			const rwalk = await sendRpc(new P9Enc().u32(0).u32(1).u16(1).str("hello.txt").frame(P9_TWALK, tag++));
			assert.equal(rwalk[4], P9_TWALK + 1);
			const ropen = await sendRpc(new P9Enc().u32(1).u32(0).frame(P9_TLOPEN, tag++));
			assert.equal(ropen[4], P9_TLOPEN + 1);
			const rread = await sendRpc(new P9Enc().u32(1).u64(0).u32(4096).frame(P9_TREAD, tag++));
			assert.equal(rread[4], P9_TREAD + 1);
			const dv = new DataView(rread.buffer, rread.byteOffset, rread.byteLength);
			const count = dv.getUint32(7, true);
			assert.equal(textDec.decode(rread.subarray(11, 11 + count)), "fallback-exact-body\n");
			const rclunk = await sendRpc(new P9Enc().u32(1).frame(P9_TCLUNK, tag++));
			assert.equal(rclunk[4], P9_TCLUNK + 1);
		} finally {
			srv.close();
		}
	});

	function buildFixtures(hostSubdir: string) {
		const mem = new MemoryFs();
		const expectedHashes = new Map<string, string>();
		const expectedFindPaths = [
			"/mnt/mem9p",
			"/mnt/mem9p/alpha",
			"/mnt/mem9p/alpha/deep",
			"/mnt/mem9p/beta",
		];

		mem.mkdir("/alpha", 0o755);
		mem.mkdir("/alpha/deep", 0o755);
		mem.mkdir("/beta", 0o755);
		mkdirSync(path.join(hostSubdir, "sub"), { recursive: true });

		// 24 small files (spanning 1B..16 KiB) + 1 large 96 KiB file
		for (let i = 0; i < 24; i++) {
			const size = i === 0 ? 1 : (i * 521 + 17) % 16384;
			const buf = new Uint8Array(size);
			for (let j = 0; j < size; j++) buf[j] = (i * 31 + j * 17 + 7) & 0xff;
			const rel = i < 8
				? `/alpha/f_${String(i).padStart(2, "0")}.bin`
				: i < 16
					? `/alpha/deep/d_${String(i).padStart(2, "0")}.bin`
					: `/beta/b_${String(i).padStart(2, "0")}.bin`;
			mem.writeFile(rel, buf);
			expectedHashes.set(`/mnt/mem9p${rel}`, sha256Hex(buf));
			expectedFindPaths.push(`/mnt/mem9p${rel}`);
		}
		const largeBuf = new Uint8Array(96 * 1024);
		for (let j = 0; j < largeBuf.length; j++) largeBuf[j] = (j * 73 + 19) & 0xff;
		mem.writeFile("/large.bin", largeBuf);
		expectedHashes.set("/mnt/mem9p/large.bin", sha256Hex(largeBuf));
		expectedFindPaths.push("/mnt/mem9p/large.bin");
		expectedFindPaths.sort();

		// Host nodeFs fixture files
		const hostSmall = Buffer.from("nodefs-small-payload-0123456789\n");
		writeFileSync(path.join(hostSubdir, "sub", "host_small.txt"), hostSmall);

		const probeFs = new MemoryFs();
		probeFs.writeFile("/w17_probe", probeBytes);
		probeFs.setattr("/w17_probe", { mode: 0o755 });

		return { mem, probeFs, expectedHashes, expectedFindPaths, hostSmall };
	}

	const modes: Array<{ name: string; cpus: number; worker: boolean; skip?: string | false }> = [
		{ name: "UP (cpus=1, inline)", cpus: 1, worker: false },
		{
			name: "SMP (cpus=2, worker)",
			cpus: 2,
			worker: true,
			skip: !hasSmpPatch && "bundle has no SMP kernel patch",
		},
	];

	for (const mode of modes) {
		describe(`live unkernel.wasm invariants — ${mode.name}`, { skip: mode.skip, concurrency: 1 }, () => {
			let hostDir = "";
			let mem!: MemoryFs;
			let expectedHashes!: Map<string, string>;
			let expectedFindPaths!: string[];
			let hostSmall!: Buffer;
			let vm!: Awaited<ReturnType<typeof createKernel>>;

			before(async () => {
				hostDir = mkdtempSync(path.join(workDir, `host9p-c${mode.cpus}-`));
				const fx = buildFixtures(hostDir);
				mem = fx.mem;
				expectedHashes = fx.expectedHashes;
				expectedFindPaths = fx.expectedFindPaths;
				hostSmall = fx.hostSmall;
				vm = await createKernel({
					kernel: testKernel,
					cpus: mode.cpus,
					worker: mode.worker,
					memoryMiB: 512,
					log: () => {},
					mounts: {
						"/mnt/probes": { fs: fx.probeFs, readOnly: true },
						"/mnt/mem9p": mem,
						"/mnt/host9p": nodeFs(hostDir),
					},
				});
				if (mode.cpus > 1) {
					const r = await vm.exec("sh", ["-c", nprocAt(mode.cpus)], { timeout: 60000 });
					assert.equal(r.exitCode, 0, `nproc wait stderr=${r.stderr}`);
					assert.equal(r.stdout.trim(), String(mode.cpus), "expected all SMP CPUs online");
				}
			});

			after(async () => {
				await vm?.stop({ reason: "w17 correctness cleanup" });
			});

			test("fork() COW isolation (concurrent children + bidirectional parent/child mutations)", async () => {
				const r = await vm.exec("/mnt/probes/w17_probe", ["fork-cow"], { timeout: 60000 });
				assert.equal(r.exitCode, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`);
				assert.match(r.stdout, /FORK_COW_OK/);
			});

			test("mprotect() 4 KiB sub-page fault precision (RW | RO | PROT_NONE | RW + unaligned straddle + TLB downgrade)", async () => {
				const r = await vm.exec("/mnt/probes/w17_probe", ["mprotect-4k"], { timeout: 60000 });
				assert.equal(r.exitCode, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`);
				assert.match(r.stdout, /MPROTECT_4K_OK/);
			});

			test("madvise(MADV_DONTNEED) zero-repopulate & MADV_FREE safety without neighbor over-zap", async () => {
				const r = await vm.exec("/mnt/probes/w17_probe", ["madvise-zero"], { timeout: 60000 });
				assert.equal(r.exitCode, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`);
				assert.match(r.stdout, /MADVISE_ZERO_OK/);
			});

			test("ASID / switch_mm fixed-VA cross-process isolation across 40 pipe ping-pong rounds", async () => {
				const r = await vm.exec("/mnt/probes/w17_probe", ["asid-switch-mm"], { timeout: 60000 });
				assert.equal(r.exitCode, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`);
				assert.match(r.stdout, /ASID_SWITCH_MM_OK/);
			});

			test("9P fallback safety against standard Node 9P host (small read/write, find, copy_file_range, concurrent readers)", async () => {
				// 1. Exact directory tree traversal (exercises TREADDIRPLUS -> fallback Treaddir)
				const findRes = await vm.exec("sh", ["-c", "find /mnt/mem9p | sort"], { timeout: 60000 });
				assert.equal(findRes.exitCode, 0, `find stderr=${findRes.stderr}`);
				const gotPaths = findRes.stdout.trim().split("\n").filter(Boolean);
				assert.deepEqual(gotPaths, expectedFindPaths);

				// 2. Exact SHA-256 of every small file (exercises TREAD_SMALL -> fallback) + 96 KiB file
				const hashRes = await vm.exec(
					"sh",
					["-c", "find /mnt/mem9p -type f | sort | xargs sha256sum"],
					{ timeout: 60000 },
				);
				assert.equal(hashRes.exitCode, 0, `sha256sum stderr=${hashRes.stderr}`);
				const lines = hashRes.stdout.trim().split("\n").filter(Boolean);
				assert.equal(lines.length, expectedHashes.size);
				for (const line of lines) {
					const [hash, filePath] = line.trim().split(/\s+/);
					assert.equal(hash, expectedHashes.get(filePath!), `mismatch for ${filePath}`);
				}

				// 3. Small-file writes & overwrites (exercises TWRITE_SMALL -> fallback) on both MemoryFs & nodeFs
				const writeRes = await vm.exec("sh", ["-c", `
					set -e
					printf 'small-write-v1' > /mnt/mem9p/w_small.txt
					printf 'small-write-v2-longer' > /mnt/mem9p/w_small.txt
					printf 'append-line\\n' >> /mnt/mem9p/w_small.txt
					cat /mnt/host9p/sub/host_small.txt
					printf 'host-written-9p-fallback\\n' > /mnt/host9p/sub/written.txt
					ls -laR /mnt/mem9p >/dev/null
				`], { timeout: 60000 });
				assert.equal(writeRes.exitCode, 0, `write stderr=${writeRes.stderr}`);
				assert.equal(writeRes.stdout, hostSmall.toString("utf8"));
				assert.equal(
					textDec.decode(mem.readFile("/w_small.txt")),
					"small-write-v2-longerappend-line\n",
				);
				assert.equal(
					readFileSync(path.join(hostDir, "sub", "written.txt"), "utf8"),
					"host-written-9p-fallback\n",
				);

				// 4. copy_file_range(2) over standard Node 9P (exercises TCOPY_FILE_RANGE -> EOPNOTSUPP fallback)
				const cfrSmall = await vm.exec(
					"/mnt/probes/w17_probe",
					["copy-file-range", "/mnt/mem9p/alpha/f_05.bin", "/mnt/mem9p/cfr_small.bin"],
					{ timeout: 60000 },
				);
				assert.equal(cfrSmall.exitCode, 0, `cfrSmall stderr=${cfrSmall.stderr}`);
				assert.equal(
					sha256Hex(mem.readFile("/cfr_small.bin")),
					expectedHashes.get("/mnt/mem9p/alpha/f_05.bin"),
				);

				const cfrLarge = await vm.exec(
					"/mnt/probes/w17_probe",
					["copy-file-range", "/mnt/mem9p/large.bin", "/mnt/mem9p/cfr_large.bin"],
					{ timeout: 60000 },
				);
				assert.equal(cfrLarge.exitCode, 0, `cfrLarge stderr=${cfrLarge.stderr}`);
				assert.equal(
					sha256Hex(mem.readFile("/cfr_large.bin")),
					expectedHashes.get("/mnt/mem9p/large.bin"),
				);

				// 5. Concurrent readers across subshells hitting shared 9P mount simultaneously
				const concRes = await vm.exec("sh", ["-c", `
					set -e
					for w in 1 2 3 4; do
						(sha256sum /mnt/mem9p/alpha/f_03.bin /mnt/mem9p/large.bin > /tmp/p9_r_$w) &
					done
					wait
					for w in 1 2 3 4; do
						diff -u /tmp/p9_r_1 /tmp/p9_r_$w
					done
					cat /tmp/p9_r_1
				`], { timeout: 60000 });
				assert.equal(concRes.exitCode, 0, `conc stderr=${concRes.stderr}`);
				assert.ok(concRes.stdout.includes(expectedHashes.get("/mnt/mem9p/alpha/f_03.bin")!));
				assert.ok(concRes.stdout.includes(expectedHashes.get("/mnt/mem9p/large.bin")!));
			});

			test("clock_gettime(CLOCK_MONOTONIC) strict monotonicity (per-thread + cross-thread lock-ordered)", async () => {
				const r = await vm.exec("/mnt/probes/w17_probe", ["clock-mono"], { timeout: 60000 });
				assert.equal(r.exitCode, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`);
				assert.match(r.stdout, /CLOCK_MONO_OK/);
			});

			test("clone / pthread multi-thread atomic counters & release-acquire memory ordering", async () => {
				const r = await vm.exec("/mnt/probes/w17_probe", ["clone-atomics"], { timeout: 60000 });
				assert.equal(r.exitCode, 0, `stdout=${r.stdout}\nstderr=${r.stderr}`);
				assert.match(r.stdout, /CLONE_ATOMICS_OK add=100000 cas=60000 mu=16000/);
			});

			test("dmesg reports zero kernel warnings, RCU stalls, BUGs, or Oops", async () => {
				const r = await vm.exec("dmesg", [], { timeout: 30000 });
				assert.equal(r.exitCode, 0);
				assert.doesNotMatch(r.stdout, KERNEL_TROUBLE, `kernel trouble in dmesg:\n${r.stdout}`);
			});
		});
	}
});
