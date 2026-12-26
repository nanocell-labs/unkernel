/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Zero-new-import extensible host control ABI multiplexed over the existing
 * unkernel.wasm_driver_accel_op(struct kwaccel_desc *) import.
 *
 * Copyright (C) 2026 Nanocell Labs
 *
 * Backward-compatibility guarantee:
 *   - KW_ABI_VERSION stays 9 (include/kw_emu.h untouched).
 *   - 0 new mandatory Wasm imports: older hosts (js/core/kernel.ts) return
 *     -EOPNOTSUPP (-95) from wasm_driver_accel_op(); current nanocell-os hosts
 *     return 0 from KWACCEL_OP_QUERY with out_caps = 0x7f (crypto/zstd only)
 *     and -EOPNOTSUPP for opcodes >= 0x40.
 *   - Every kernel subsystem probes its capability bit once at boot (and after
 *     snapshot restore) and falls back with 0 runtime overhead when absent.
 */

#ifndef KW_HOST_EXT_ABI_H
#define KW_HOST_EXT_ABI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/stddef.h>
#include <linux/build_bug.h>
#define KW_HOST_EXT_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#else
#include <stddef.h>
#include <stdint.h>
#define KW_HOST_EXT_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Existing kwaccel ABI v1 descriptor version (drivers/misc/kwaccel.c & accel.rs). */
#define KW_HOST_EXT_ABI_VERSION		1U

/* Existing query opcode & extended capability bits in kwaccel_desc.out_caps. */
#define KW_HOST_EXT_OP_QUERY		0x00U
#define KWACCEL_CAP_IO_RING		(1ULL << 16)	/* shared-mem SQ/CQ I/O rings */
#define KWACCEL_CAP_ELF_BUILDID		(1ULL << 17)	/* execve/mmap ELF Build-ID notify */
#define KWACCEL_CAP_DAX_RO		(1ULL << 18)	/* zero-double-cache DAX RO window */
#define KWACCEL_CAP_MM_ORACLE		(1ULL << 19)	/* VMA/MM oracle state updates */

/* Shared-memory io_ring control opcodes (multiplexed over wasm_driver_accel_op). */
#define KWACCEL_OP_IORING_REGISTER	0x40U	/* handle=ring_id, in_sg_addr=phys, in_len=bytes, param=features */
#define KWACCEL_OP_IORING_KICK		0x41U	/* handle=ring_id, param=flags -> ret >= 0 drained */
#define KWACCEL_OP_IORING_UNREGISTER	0x42U	/* handle=ring_id -> 0 */

/* ELF Build-ID execve / mmap(PROT_EXEC) notification opcodes. */
#define KWACCEL_OP_ELF_MAP_NOTIFY	0x50U	/* in_sg_addr=&kw_elf_notify_event, in_len=128 */
#define KWACCEL_OP_ELF_UNMAP_NOTIFY	0x51U	/* in_sg_addr=&kw_elf_notify_event, in_len=128 */

/* Kernel-informed VMA/MM oracle update opcode (64-byte payload). */
#define KWACCEL_OP_MM_ORACLE_UPDATE	0x52U	/* in_sg_addr=&kw_mm_oracle_state, in_len=64 */

/* Zero-double-cache DAX RO control opcodes. */
#define KWACCEL_OP_DAX_INFO		0x60U	/* out_sg_addr=&kwdax_info, out_cap=32 */
#define KWACCEL_OP_DAX_BIND_BLK		0x61U	/* handle=blk_dev -> out_len=fd_id, out_caps=direct_base_or_0 */
#define KWACCEL_OP_DAX_MAP		0x62U	/* handle=fd_id, param=slot(or AUTO), in_sg_addr=file_off, in_len=len -> ret=slot, out_caps=linear_addr */
#define KWACCEL_OP_DAX_UNMAP		0x63U	/* handle=slot -> 0 */

/* Optional per-driver feature bits (backward compatible with legacy hosts). */
#define KWBLK_F_DAX_RO			(1U << 6)	/* disk supports read-only DAX window */
#define KWBLK_F_IO_RING			(1U << 7)	/* disk supports shared-mem io_ring */
#define KWVSOCK_F_IO_RING		(1U << 1)	/* vsock supports shared-mem io_ring */

/* Standard io_ring ring_id conventions. */
#define KW_IO_RING_ID_BLOCK		0U
#define KW_IO_RING_ID_NET		1U
#define KW_IO_RING_ID_VSOCK		2U
#define KW_IO_RING_ID_SMP_BASE		16U

/*
 * Exact 112-byte wire mirror of struct kwaccel_desc (drivers/misc/kwaccel.c &
 * nanocell-os/src/wasm_os/accel.rs). Zero implicit padding, little-endian.
 */
struct kw_host_ext_desc {
	uint32_t abi_version;	/*   0: must be KW_HOST_EXT_ABI_VERSION (1) */
	uint32_t opcode;	/*   4: KWACCEL_OP_* */
	uint32_t flags;		/*   8: must be 0 */
	uint32_t handle;	/*  12: ring_id / fd_id / blk_dev / slot */
	uint64_t in_sg_addr;	/*  16: guest linear address / file_off */
	uint32_t in_sg_count;	/*  24: 0 for direct-struct ext ops */
	uint32_t in_len;	/*  28: byte length */
	uint64_t out_sg_addr;	/*  32: guest linear output struct address */
	uint32_t out_sg_count;	/*  40: 0 for direct-struct ext ops */
	uint32_t out_cap;	/*  44: output capacity bytes */
	uint64_t key_addr;	/*  48 */
	uint32_t key_len;	/*  56 */
	uint32_t nonce_len;	/*  60 */
	uint64_t nonce_addr;	/*  64 */
	uint64_t aad_addr;	/*  72 */
	uint32_t aad_len;	/*  80 */
	uint32_t tag_len;	/*  84 */
	uint64_t tag_addr;	/*  88 */
	uint32_t out_len;	/*  96: host->guest output len / fd_id / drained */
	int32_t  param;		/* 100: features / kick_flags / slot_or_auto */
	uint64_t out_caps;	/* 104: host->guest caps / linear_addr / direct_base */
};

/*
 * ELF Build-ID execve / mmap(PROT_EXEC) notification payload (128 bytes).
 * Bridges Linux 7.4 executable RO ELF mappings directly into nanocell-os
 * BuildIdAotRegistry (aot_pack.rs) + SuperJitBuilder with exact PIE $g_elf_base.
 */
#define KW_ELF_NOTIFY_MAGIC		0x4B57454CU	/* "KWEL" */
#define KW_ELF_NOTIFY_VERSION		1U
#define KW_ELF_BUILD_ID_MAX		64U

enum kw_elf_notify_kind {
	KW_ELF_EV_EXEC_MAP		= 1U,	/* execve() main ELF / ld.so RO+EXEC mapping */
	KW_ELF_EV_MMAP_EXEC		= 2U,	/* mmap(PROT_EXEC & !PROT_WRITE) .so mapping */
	KW_ELF_EV_UNMAP_OR_SMC		= 3U,	/* flush_icache_user_page / mprotect(W) / munmap */
	KW_ELF_EV_MM_EXIT		= 4U,	/* kw_mm_release(): address space torn down */
};

#define KW_ELF_NOTIFY_F_PIE		(1U << 0)	/* e_type == ET_DYN */
#define KW_ELF_NOTIFY_F_HAS_BUILD_ID	(1U << 1)	/* NT_GNU_BUILD_ID extracted */
#define KW_ELF_NOTIFY_F_MAIN_EXE	(1U << 2)	/* matches mm->exe_file */

struct kw_elf_notify_event {
	uint32_t magic;				/*   0: KW_ELF_NOTIFY_MAGIC */
	uint32_t version;			/*   4: KW_ELF_NOTIFY_VERSION (1) */
	uint32_t event_kind;			/*   8: enum kw_elf_notify_kind */
	uint16_t elf_type;			/*  12: ET_EXEC (2) or ET_DYN (3) */
	uint8_t  build_id_len;			/*  14: 0..64 (20 for SHA-1 GNU Build-ID) */
	uint8_t  flags;				/*  15: KW_ELF_NOTIFY_F_* */
	uint64_t mm_pgd;			/*  16: __pa(mm->pgd) == cpu->pgd */
	uint64_t load_bias;			/*  24: PIE relocation bias ($g_elf_base) */
	uint64_t text_start;			/*  32: runtime VA start of RO+EXEC segment */
	uint64_t text_len;			/*  40: byte length of RO+EXEC segment */
	uint64_t file_offset;			/*  48: ELF file offset at text_start */
	uint32_t pid;				/*  56: current->tgid */
	uint32_t _reserved;			/*  60: 0 */
	uint8_t  build_id[KW_ELF_BUILD_ID_MAX];	/*  64..128: raw NT_GNU_BUILD_ID bytes */
};

/*
 * Zero-double-cache DAX RO aperture descriptor (32 bytes).
 * Exact byte-for-byte mirror of struct kwdax_info in DAX_RO_SPEC.md & dax_ro.rs.
 */
#define KWDAX_SLOT_AUTO			0xFFFFFFFFU
#define KWDAX_F_ZERO_COPY		(1U << 0)	/* host mmap PROT_READ zero-copy */
#define KWDAX_F_DIRECT_FLAT		(1U << 1)	/* full RO image flat-mapped in memory 0 */

struct kwdax_info {
	uint64_t base_addr;	/*  0: linear address of DAX aperture in memory 0 */
	uint64_t aperture_bytes;/*  8: total virtual aperture size (16..64 MiB) */
	uint32_t slot_bytes;	/* 16: fixed slot size (64 KiB / 256 KiB, pow2) */
	uint32_t page_size;	/* 20: host OS page size (4096 or 16384) */
	uint32_t flags;		/* 24: KWDAX_F_* */
	uint32_t reserved;	/* 28: must be 0 */
};

/*
 * Compact 64-byte Kernel-Informed VMA/MM Oracle state snapshot.
 * Multiplexed over wasm_driver_accel_op(KWACCEL_OP_MM_ORACLE_UPDATE) with
 * zero new Wasm imports. Zero implicit padding, naturally aligned, LE.
 */
#define KW_MM_ORACLE_MAGIC		0x4B574D4FU	/* "KWMO" */
#define KW_MM_ORACLE_VERSION		1U

#define KW_MM_F_SINGLE_THREAD		(1U << 0)	/* mm_users == 1 && nr_threads == 1 */
#define KW_MM_F_HOMOGENEOUS_16K		(1U << 1)	/* zero mixed-perm 16 KiB superpages */
#define KW_MM_F_HAS_RWX			(1U << 2)	/* anonymous VM_WRITE|VM_EXEC VMA */
#define KW_MM_F_MM_EXIT			(1U << 3)	/* mm tearing down (kw_mm_release) */

struct kw_mm_oracle_state {
	uint32_t magic;		/*  0: KW_MM_ORACLE_MAGIC ("KWMO") */
	uint16_t version;	/*  4: KW_MM_ORACLE_VERSION (1) */
	uint16_t flags;		/*  6: KW_MM_F_* */
	uint64_t mm_pgd;	/*  8: __pa(mm->pgd) == cpu->pgd */
	uint64_t ro_start;	/* 16: primary immutable RO range start (VA) */
	uint64_t stack_start;	/* 24: primary stack VMA start (VA) */
	uint64_t brk_start;	/* 32: heap brk start (VA) */
	uint32_t ro_pages;	/* 40: (ro_end - ro_start) >> 12 */
	uint32_t stack_pages;	/* 44: (stack_end - stack_start) >> 12 */
	uint32_t brk_pages;	/* 48: (brk_end - brk_start) >> 12 */
	uint32_t total_vm_pages;/* 52: mm->total_vm (clamped to UINT32_MAX) */
	uint32_t pid;		/* 56: task_tgid_nr(current) */
	uint32_t seq;		/* 60: per-mm monotonic update sequence */
};

static inline uint64_t kw_mm_oracle_ro_end(const struct kw_mm_oracle_state *s)
{
	return s->ro_start + ((uint64_t)s->ro_pages << 12);
}

static inline uint64_t kw_mm_oracle_stack_end(const struct kw_mm_oracle_state *s)
{
	return s->stack_start + ((uint64_t)s->stack_pages << 12);
}

static inline uint64_t kw_mm_oracle_brk_end(const struct kw_mm_oracle_state *s)
{
	return s->brk_start + ((uint64_t)s->brk_pages << 12);
}

/* Compile-time ABI size and field-offset assertions (zero implicit padding). */
KW_HOST_EXT_STATIC_ASSERT(sizeof(struct kw_host_ext_desc) == 112,
			  "kw_host_ext_desc must be 112 bytes");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, abi_version) == 0, "desc.abi_version");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, opcode) == 4, "desc.opcode");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, flags) == 8, "desc.flags");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, handle) == 12, "desc.handle");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, in_sg_addr) == 16, "desc.in_sg_addr");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, in_len) == 28, "desc.in_len");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, out_sg_addr) == 32, "desc.out_sg_addr");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, out_cap) == 44, "desc.out_cap");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, out_len) == 96, "desc.out_len");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, param) == 100, "desc.param");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_host_ext_desc, out_caps) == 104, "desc.out_caps");

KW_HOST_EXT_STATIC_ASSERT(sizeof(struct kw_elf_notify_event) == 128,
			  "kw_elf_notify_event must be 128 bytes");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, magic) == 0, "elf.magic");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, version) == 4, "elf.version");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, event_kind) == 8, "elf.event_kind");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, elf_type) == 12, "elf.elf_type");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, build_id_len) == 14, "elf.build_id_len");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, flags) == 15, "elf.flags");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, mm_pgd) == 16, "elf.mm_pgd");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, load_bias) == 24, "elf.load_bias");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, text_start) == 32, "elf.text_start");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, text_len) == 40, "elf.text_len");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, file_offset) == 48, "elf.file_offset");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, pid) == 56, "elf.pid");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_elf_notify_event, build_id) == 64, "elf.build_id");

KW_HOST_EXT_STATIC_ASSERT(sizeof(struct kwdax_info) == 32,
			  "kwdax_info must be 32 bytes");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kwdax_info, base_addr) == 0, "dax.base_addr");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kwdax_info, aperture_bytes) == 8, "dax.aperture_bytes");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kwdax_info, slot_bytes) == 16, "dax.slot_bytes");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kwdax_info, page_size) == 20, "dax.page_size");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kwdax_info, flags) == 24, "dax.flags");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kwdax_info, reserved) == 28, "dax.reserved");

KW_HOST_EXT_STATIC_ASSERT(KWACCEL_CAP_MM_ORACLE == (1ULL << 19),
			  "KWACCEL_CAP_MM_ORACLE must be bit 19");
KW_HOST_EXT_STATIC_ASSERT(KWACCEL_OP_MM_ORACLE_UPDATE == 0x52U,
			  "KWACCEL_OP_MM_ORACLE_UPDATE must be 0x52");
KW_HOST_EXT_STATIC_ASSERT(sizeof(struct kw_mm_oracle_state) == 64,
			  "kw_mm_oracle_state must be 64 bytes");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, magic) == 0, "mm_oracle.magic");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, version) == 4, "mm_oracle.version");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, flags) == 6, "mm_oracle.flags");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, mm_pgd) == 8, "mm_oracle.mm_pgd");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, ro_start) == 16, "mm_oracle.ro_start");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, stack_start) == 24, "mm_oracle.stack_start");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, brk_start) == 32, "mm_oracle.brk_start");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, ro_pages) == 40, "mm_oracle.ro_pages");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, stack_pages) == 44, "mm_oracle.stack_pages");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, brk_pages) == 48, "mm_oracle.brk_pages");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, total_vm_pages) == 52, "mm_oracle.total_vm_pages");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, pid) == 56, "mm_oracle.pid");
KW_HOST_EXT_STATIC_ASSERT(offsetof(struct kw_mm_oracle_state, seq) == 60, "mm_oracle.seq");

#ifdef __cplusplus
}
#endif

#endif /* KW_HOST_EXT_ABI_H */
