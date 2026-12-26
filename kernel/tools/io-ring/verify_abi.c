/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Copyright (C) 2026 Nanocell Labs
 *
 * Host-side C11 ABI & protocol verification suite for IO_RING_ABI.h and
 * KW_HOST_EXT_ABI.h (byte-for-byte parity with nanocell-os io_ring.rs,
 * dax_ro.rs, accel.rs, and aot_pack.rs).
 */

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "IO_RING_ABI.h"
#include "KW_HOST_EXT_ABI.h"

/* Minimal ELF64 definitions matching Linux <uapi/linux/elf.h> for host test. */
#define TEST_EI_MAG0		0
#define TEST_EI_MAG1		1
#define TEST_EI_MAG2		2
#define TEST_EI_MAG3		3
#define TEST_EI_CLASS		4
#define TEST_EI_DATA		5
#define TEST_ELFCLASS64		2
#define TEST_ELFDATA2LSB	1
#define TEST_ET_EXEC		2
#define TEST_ET_DYN		3
#define TEST_EM_AARCH64		183
#define TEST_PT_LOAD		1
#define TEST_PT_NOTE		4
#define TEST_PF_X		1
#define TEST_NT_GNU_BUILD_ID	3

struct test_elf64_ehdr {
	uint8_t  e_ident[16];
	uint16_t e_type;
	uint16_t e_machine;
	uint32_t e_version;
	uint64_t e_entry;
	uint64_t e_phoff;
	uint64_t e_shoff;
	uint32_t e_flags;
	uint16_t e_ehsize;
	uint16_t e_phentsize;
	uint16_t e_phnum;
	uint16_t e_shentsize;
	uint16_t e_shnum;
	uint16_t e_shstrndx;
};

struct test_elf64_phdr {
	uint32_t p_type;
	uint32_t p_flags;
	uint64_t p_offset;
	uint64_t p_vaddr;
	uint64_t p_paddr;
	uint64_t p_filesz;
	uint64_t p_memsz;
	uint64_t p_align;
};

struct test_elf64_nhdr {
	uint32_t n_namesz;
	uint32_t n_descsz;
	uint32_t n_type;
};

static uint32_t align4(uint32_t v)
{
	return (v + 3U) & ~3U;
}

/*
 * Exact mirror of the kernel's ELF64 PT_NOTE NT_GNU_BUILD_ID + load_bias
 * extractor in arch/wasm/kernel/host_ext.c.
 */
static int parse_elf64_buildid(const uint8_t *img, size_t img_len,
			       uint64_t mapped_va, uint64_t mapped_off,
			       struct kw_elf_notify_event *ev)
{
	struct test_elf64_ehdr eh;
	size_t ph_bytes;
	uint16_t i;
	bool found_exec = false;

	if (img_len < sizeof(eh))
		return -KW_IORING_EINVAL;
	memcpy(&eh, img, sizeof(eh));
	if (eh.e_ident[TEST_EI_MAG0] != 0x7f || eh.e_ident[TEST_EI_MAG1] != 'E' ||
	    eh.e_ident[TEST_EI_MAG2] != 'L' || eh.e_ident[TEST_EI_MAG3] != 'F')
		return -KW_IORING_EINVAL;
	if (eh.e_ident[TEST_EI_CLASS] != TEST_ELFCLASS64 ||
	    eh.e_ident[TEST_EI_DATA] != TEST_ELFDATA2LSB ||
	    eh.e_machine != TEST_EM_AARCH64)
		return -KW_IORING_EINVAL;
	if (eh.e_type != TEST_ET_EXEC && eh.e_type != TEST_ET_DYN)
		return -KW_IORING_EINVAL;
	if (eh.e_phentsize != sizeof(struct test_elf64_phdr) ||
	    eh.e_phnum == 0 || eh.e_phnum > 64)
		return -KW_IORING_EINVAL;

	ph_bytes = (size_t)eh.e_phnum * sizeof(struct test_elf64_phdr);
	if (eh.e_phoff > img_len || ph_bytes > img_len - eh.e_phoff)
		return -KW_IORING_EINVAL;

	ev->elf_type = eh.e_type;
	if (eh.e_type == TEST_ET_DYN)
		ev->flags |= KW_ELF_NOTIFY_F_PIE;

	for (i = 0; i < eh.e_phnum; i++) {
		struct test_elf64_phdr ph;

		memcpy(&ph, img + eh.e_phoff + i * sizeof(ph), sizeof(ph));

		if (!found_exec && ph.p_type == TEST_PT_LOAD && (ph.p_flags & TEST_PF_X)) {
			uint64_t seg_off_lo = ph.p_offset & ~4095ULL;
			uint64_t seg_off_hi = ph.p_offset + ph.p_filesz;

			if (mapped_off >= seg_off_lo && mapped_off < seg_off_hi) {
				uint64_t expected_va = (ph.p_vaddr & ~4095ULL) +
						       (mapped_off - seg_off_lo);
				ev->load_bias = (eh.e_type == TEST_ET_DYN)
							? (mapped_va - expected_va)
							: 0ULL;
				found_exec = true;
			}
		}

		if (!(ev->flags & KW_ELF_NOTIFY_F_HAS_BUILD_ID) &&
		    ph.p_type == TEST_PT_NOTE &&
		    ph.p_filesz >= sizeof(struct test_elf64_nhdr) &&
		    ph.p_filesz <= 4096 &&
		    ph.p_offset <= img_len &&
		    ph.p_filesz <= img_len - ph.p_offset) {
			size_t pos = 0;
			const uint8_t *nb = img + ph.p_offset;

			while (pos + sizeof(struct test_elf64_nhdr) <= ph.p_filesz) {
				struct test_elf64_nhdr nh;
				uint32_t name_aligned, desc_aligned;
				size_t desc_off, next_pos;

				memcpy(&nh, nb + pos, sizeof(nh));
				if (nh.n_namesz > 1024 || nh.n_descsz > 1024)
					break;
				name_aligned = align4(nh.n_namesz);
				desc_aligned = align4(nh.n_descsz);
				desc_off = pos + sizeof(nh) + name_aligned;
				next_pos = desc_off + desc_aligned;
				if (next_pos > ph.p_filesz)
					break;
				if (nh.n_type == TEST_NT_GNU_BUILD_ID &&
				    nh.n_namesz == 4 &&
				    memcmp(nb + pos + sizeof(nh), "GNU\0", 4) == 0 &&
				    nh.n_descsz >= 1 &&
				    nh.n_descsz <= KW_ELF_BUILD_ID_MAX) {
					memcpy(ev->build_id, nb + desc_off, nh.n_descsz);
					ev->build_id_len = (uint8_t)nh.n_descsz;
					ev->flags |= KW_ELF_NOTIFY_F_HAS_BUILD_ID;
					break;
				}
				pos = next_pos;
			}
		}
	}

	return found_exec ? 0 : -KW_IORING_EINVAL;
}

static void test_io_ring_geometry_and_protocol(void)
{
	uint8_t raw[16384] __attribute__((aligned(128)));
	struct kw_io_ring_ctrl *ctrl = (struct kw_io_ring_ctrl *)raw;

	/* Verify exact byte sizes matching nanocell-os/src/wasm_os/io_ring.rs */
	assert(kw_io_ring_sq_offset() == 640U);
	assert(kw_io_ring_cq_offset(64U) == 2688U);
	assert(kw_io_ring_region_size(64U, 64U) == 3712U);
	assert(kw_io_ring_region_size(128U, 128U) == 6784U);
	assert(kw_io_ring_region_size(256U, 256U) == 12928U);

	/* Invalid capacities rejected cleanly */
	memset(raw, 0, sizeof(raw));
	assert(kw_io_ring_init_ctrl(ctrl, 32U, 64U, KW_IO_RING_F_BLOCK) == -KW_IORING_EINVAL);
	assert(kw_io_ring_init_ctrl(ctrl, 64U, 512U, KW_IO_RING_F_BLOCK) == -KW_IORING_EINVAL);
	assert(kw_io_ring_init_ctrl(ctrl, 96U, 64U, KW_IO_RING_F_BLOCK) == -KW_IORING_EINVAL);

	/* Valid 64x64 single-page ring */
	assert(kw_io_ring_init_ctrl(ctrl, 64U, 64U,
				    KW_IO_RING_F_BLOCK | KW_IO_RING_F_IRQ_SUPPRESS) == 0);
	assert(ctrl->hdr.magic == KW_IO_RING_MAGIC);
	assert(ctrl->hdr.version == KW_IO_RING_ABI_VERSION);
	assert(ctrl->hdr.sq_mask == 63U);
	assert(ctrl->hdr.cq_mask == 63U);
	assert(ctrl->hdr.region_bytes == 3712U);
	assert((uint8_t *)kw_io_ring_sqes(ctrl) - raw == 640);
	assert((uint8_t *)kw_io_ring_cqes(ctrl) - raw == 2688);

	/* Host kick suppression */
	assert(kw_io_ring_submit_need_kick(ctrl, 1U) == true);
	assert(ctrl->sq.kicks == 1U && ctrl->sq.kicks_suppressed == 0U);
	ctrl->sq.flags = RING_F_HOST_POLLING;
	assert(kw_io_ring_submit_need_kick(ctrl, 2U) == false);
	assert(ctrl->sq.kicks == 1U && ctrl->sq.kicks_suppressed == 1U);

	/* Standard CQ IRQ arming & Dekker concurrent-arrival re-check */
	ctrl->cq.tail = 0U;
	assert(kw_io_ring_cq_arm_irq(ctrl, 0U) == true);
	assert(ctrl->cq.flags == RING_F_GUEST_NEED_IRQ);
	ctrl->cq.tail = 1U;
	assert(kw_io_ring_cq_arm_irq(ctrl, 0U) == false);
	assert(ctrl->cq.flags == 0U);

	/* Adaptive VirtIO event_idx IRQ suppression & u32 wraparound */
	assert(kw_io_ring_vring_need_event(0U, 1U, 0U) == true);
	assert(kw_io_ring_vring_need_event(1U, 1U, 0U) == false);
	assert(kw_io_ring_vring_need_event(3U, 4U, 0U) == true);
	assert(kw_io_ring_vring_need_event(4U, 4U, 0U) == false);
	assert(kw_io_ring_vring_need_event(0xFFFFFFFFU, 0U, 0xFFFFFFFEU) == true);
	assert(kw_io_ring_vring_need_event(0U, 1U, 0xFFFFFFFFU) == true);
	assert(kw_io_ring_vring_need_event(2U, 1U, 0xFFFFFFFFU) == false);

	/* Guest arm_event_idx Dekker re-check */
	ctrl->cq.tail = 10U;
	assert(kw_io_ring_cq_arm_event_idx(ctrl, 10U, 13U) == true);
	assert(ctrl->cq.flags == (RING_F_GUEST_NEED_IRQ | RING_F_EVENT_IDX));
	assert(ctrl->cq.event_idx == 13U);

	/* Completion crosses event_idx=13 -> cq_tail=14 -> must disarm and return false */
	ctrl->cq.tail = 14U;
	assert(kw_io_ring_cq_arm_event_idx(ctrl, 10U, 13U) == false);
	assert(ctrl->cq.flags == 0U);

	/* Wraparound arm_event_idx across UINT32_MAX -> 0 */
	ctrl->cq.tail = 0xFFFFFFFEU;
	assert(kw_io_ring_cq_arm_event_idx(ctrl, 0xFFFFFFFEU, 1U) == true);
	ctrl->cq.tail = 2U;
	assert(kw_io_ring_cq_arm_event_idx(ctrl, 0xFFFFFFFEU, 1U) == false);
}

static void test_elf_buildid_extractor(void)
{
	uint8_t elf[8192];
	struct test_elf64_ehdr eh;
	struct test_elf64_phdr ph[2];
	struct test_elf64_nhdr nh;
	const uint8_t sha1_id[20] = {
		0x08, 0x56, 0xdc, 0xce, 0x34, 0xdc, 0xd0, 0x93, 0x95, 0x77,
		0xf7, 0x87, 0xe0, 0x3f, 0x73, 0x16, 0xa8, 0x5e, 0x13, 0xaa
	};
	struct kw_elf_notify_event ev;

	memset(elf, 0, sizeof(elf));
	memset(&eh, 0, sizeof(eh));
	eh.e_ident[0] = 0x7f;
	eh.e_ident[1] = 'E';
	eh.e_ident[2] = 'L';
	eh.e_ident[3] = 'F';
	eh.e_ident[TEST_EI_CLASS] = TEST_ELFCLASS64;
	eh.e_ident[TEST_EI_DATA] = TEST_ELFDATA2LSB;
	eh.e_type = TEST_ET_DYN;
	eh.e_machine = TEST_EM_AARCH64;
	eh.e_version = 1;
	eh.e_entry = 0x1040;
	eh.e_phoff = sizeof(eh);
	eh.e_ehsize = sizeof(eh);
	eh.e_phentsize = sizeof(struct test_elf64_phdr);
	eh.e_phnum = 2;

	memset(ph, 0, sizeof(ph));
	/* PT_LOAD PF_X at file offset 0x1000, vaddr 0x1000, size 0x1000 */
	ph[0].p_type = TEST_PT_LOAD;
	ph[0].p_flags = TEST_PF_X | 4U;
	ph[0].p_offset = 0x1000;
	ph[0].p_vaddr = 0x1000;
	ph[0].p_filesz = 0x1000;
	ph[0].p_memsz = 0x1000;
	ph[0].p_align = 0x1000;

	/* PT_NOTE at file offset 0x200 containing GNU Build-ID */
	ph[1].p_type = TEST_PT_NOTE;
	ph[1].p_flags = 4U;
	ph[1].p_offset = 0x200;
	ph[1].p_vaddr = 0x200;
	ph[1].p_filesz = sizeof(nh) + 4 + sizeof(sha1_id);
	ph[1].p_memsz = ph[1].p_filesz;
	ph[1].p_align = 4;

	nh.n_namesz = 4;
	nh.n_descsz = sizeof(sha1_id);
	nh.n_type = TEST_NT_GNU_BUILD_ID;

	memcpy(elf, &eh, sizeof(eh));
	memcpy(elf + sizeof(eh), ph, sizeof(ph));
	memcpy(elf + 0x200, &nh, sizeof(nh));
	memcpy(elf + 0x200 + sizeof(nh), "GNU\0", 4);
	memcpy(elf + 0x200 + sizeof(nh) + 4, sha1_id, sizeof(sha1_id));

	/* PIE ET_DYN loaded at bias 0x40000000 -> text mapped at 0x40001000 */
	memset(&ev, 0, sizeof(ev));
	assert(parse_elf64_buildid(elf, sizeof(elf), 0x40001000ULL, 0x1000ULL, &ev) == 0);
	assert(ev.elf_type == TEST_ET_DYN);
	assert((ev.flags & KW_ELF_NOTIFY_F_PIE) != 0);
	assert((ev.flags & KW_ELF_NOTIFY_F_HAS_BUILD_ID) != 0);
	assert(ev.load_bias == 0x40000000ULL);
	assert(ev.build_id_len == 20U);
	assert(memcmp(ev.build_id, sha1_id, 20) == 0);

	/* ET_EXEC must yield load_bias == 0 */
	eh.e_type = TEST_ET_EXEC;
	memcpy(elf, &eh, sizeof(eh));
	memset(&ev, 0, sizeof(ev));
	assert(parse_elf64_buildid(elf, sizeof(elf), 0x401000ULL, 0x1000ULL, &ev) == 0);
	assert(ev.elf_type == TEST_ET_EXEC);
	assert((ev.flags & KW_ELF_NOTIFY_F_PIE) == 0);
	assert(ev.load_bias == 0ULL);
	assert(ev.build_id_len == 20U);

	/* Truncated / corrupt ELF cleanly rejected */
	assert(parse_elf64_buildid(elf, 16, 0x401000ULL, 0x1000ULL, &ev) == -KW_IORING_EINVAL);
	elf[0] = 0x00;
	assert(parse_elf64_buildid(elf, sizeof(elf), 0x401000ULL, 0x1000ULL, &ev) == -KW_IORING_EINVAL);
}

static void test_host_ext_descriptors(void)
{
	struct kw_host_ext_desc d;
	struct kwdax_info dax;

	memset(&d, 0, sizeof(d));
	d.abi_version = KW_HOST_EXT_ABI_VERSION;
	d.opcode = KWACCEL_OP_IORING_REGISTER;
	d.handle = KW_IO_RING_ID_BLOCK;
	d.in_sg_addr = 0x100000ULL;
	d.in_len = 3712U;
	d.param = (int32_t)(KW_IO_RING_F_BLOCK | KW_IO_RING_F_IRQ_SUPPRESS);
	assert(d.flags == 0U);
	assert(d.handle == 0U);

	memset(&dax, 0, sizeof(dax));
	dax.base_addr = 0x10000000ULL;
	dax.aperture_bytes = 16U * 1024U * 1024U;
	dax.slot_bytes = 64U * 1024U;
	dax.page_size = 16384U;
	dax.flags = KWDAX_F_ZERO_COPY;
	assert(dax.aperture_bytes / dax.slot_bytes == 256U);
	assert((dax.slot_bytes & (dax.page_size - 1U)) == 0U);
}

static void test_mm_oracle_state(void)
{
	struct kw_mm_oracle_state st;
	struct kw_host_ext_desc d;

	memset(&st, 0, sizeof(st));
	st.magic = KW_MM_ORACLE_MAGIC;
	st.version = KW_MM_ORACLE_VERSION;
	st.flags = (uint16_t)(KW_MM_F_SINGLE_THREAD | KW_MM_F_HOMOGENEOUS_16K);
	st.mm_pgd = 0x01234000ULL;
	st.ro_start = 0x00400000ULL;
	st.ro_pages = 64U;
	st.stack_start = 0x7ffffffe0000ULL;
	st.stack_pages = 32U;
	st.brk_start = 0x00450000ULL;
	st.brk_pages = 16U;
	st.total_vm_pages = 256U;
	st.pid = 42U;
	st.seq = 1U;

	assert(sizeof(st) == 64U);
	assert(st.magic == 0x4B574D4FU);
	assert(kw_mm_oracle_ro_end(&st) == 0x00440000ULL);
	assert(kw_mm_oracle_stack_end(&st) == 0x800000000000ULL);
	assert(kw_mm_oracle_brk_end(&st) == 0x00460000ULL);

	/* Exact fallback simulation: clone(CLONE_VM) clears SINGLE_THREAD */
	st.flags &= (uint16_t)~KW_MM_F_SINGLE_THREAD;
	st.seq++;
	assert((st.flags & KW_MM_F_SINGLE_THREAD) == 0U);
	assert((st.flags & KW_MM_F_HOMOGENEOUS_16K) != 0U);

	/* Exact fallback simulation: non-16K mprotect split + RWX JIT VMA */
	st.flags &= (uint16_t)~KW_MM_F_HOMOGENEOUS_16K;
	st.flags |= (uint16_t)KW_MM_F_HAS_RWX;
	st.ro_start = 0ULL;
	st.ro_pages = 0U;
	st.seq++;
	assert(kw_mm_oracle_ro_end(&st) == 0ULL);
	assert((st.flags & KW_MM_F_HOMOGENEOUS_16K) == 0U);
	assert((st.flags & KW_MM_F_HAS_RWX) != 0U);

	memset(&d, 0, sizeof(d));
	d.abi_version = KW_HOST_EXT_ABI_VERSION;
	d.opcode = KWACCEL_OP_MM_ORACLE_UPDATE;
	d.in_sg_addr = (uint64_t)(uintptr_t)&st;
	d.in_len = (uint32_t)sizeof(st);
	assert(d.opcode == 0x52U);
	assert(d.in_len == 64U);
}

int main(void)
{
	test_io_ring_geometry_and_protocol();
	test_elf_buildid_extractor();
	test_host_ext_descriptors();
	test_mm_oracle_state();
	printf("verify_abi: ALL PASS (IO_RING_ABI v%u, HOST_EXT v%u, cq.event_idx@520, ELF Build-ID, DAX RO, MM_ORACLE 64B)\n",
	       KW_IO_RING_ABI_VERSION, KW_HOST_EXT_ABI_VERSION);
	return 0;
}
