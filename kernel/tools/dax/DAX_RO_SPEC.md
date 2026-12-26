<!-- SPDX-License-Identifier: GPL-2.0-only -->
<!-- Copyright (C) 2026 Nanocell Labs -->

# DAX Zero-Double-Cache Read-Only Backing Specification (`arch/wasm`, Linux 7.4)

This specification defines the Linux 7.4 `arch/wasm` kernel and `nanocell-os` host design
for **zero-double-cache read-only (`RO`) file and block reads** targeting `256 MiB` and
`512 MiB` low-RAM containers.

Host implementation: `nanocell/crates/nanocell-os/src/wasm_os/dax_ro.rs` (`DaxWindowManager`).

---

## 1. Problem: Double Page Cache on `256/512 MiB` Containers

Today, reading a read-only EROFS image (`/dev/wda` via `kwblk`) or a host-mounted dataset
file (via 9P2000.L over `kwvsock` port `564`) duplicates every byte across two page caches:

1. **Host OS page cache**: `ReadOnlyFileDisk` (`pread`) or `SharedVfs` reads pages into the
   host kernel's page cache.
2. **Guest Linux `memory 0` page cache**: `kwblk` / `fs/9p` copies those bytes into guest
   `struct folio` allocations inside Wasm linear `memory 0`.

### RAM Impact (100 MiB Read-Only Dataset / EROFS Working Set)

| Scenario | Host Page Cache | Guest `memory 0` Page Cache | Total Physical Host RAM |
| --- | ---: | ---: | ---: |
| **1 VM (current)** | 100 MiB | 100 MiB | **200 MiB** (`2.0x`) |
| **10 VMs (current)** | 100 MiB (shared) | 1,000 MiB (`10 x 100`) | **1,100 MiB** (`11.0x`) |
| **100 VMs (current)** | 100 MiB (shared) | 10,000 MiB (`100 x 100`) | **10,100 MiB** (`101.0x`) |
| **1 VM (DAX RO)** | 100 MiB | **0 MiB** | **100 MiB** (`1.0x`) |
| **100 VMs (DAX RO)** | 100 MiB (shared) | **0 MiB** | **100 MiB** (`1.0x`, **-10.0 GiB saved**) |

On a `256 MiB` container (where the kernel image, `struct kw_cpu` 9 MiB + CMA reserve,
slab/ext4/tmpfs, and user anonymous heap already consume ~70-110 MiB), a 100 MiB duplicate
guest page cache drives `MemAvailable` below watermark, triggering constant direct reclaim,
`kwemu` cache-growth denial, `WASM_IRQ_DROP_CACHES` storms, and guest OOM kills.

---

## 2. Path A: Zero-Kernel-Change Immediate Mitigations

Path A requires **zero kernel patches** and ships immediately on the current Linux 7.4
`unkernel` (`KW_ABI_VERSION 9`, existing `kw_defconfig`):

### 2.1 9P Mount `cache=none` for Read-Only Datasets

Mount large read-only host dataset directories with `cache=none` instead of `cache=loose`:

```sh
mount -t 9p -o trans=fd,rfdno=$FD,wfdno=$FD,version=9p2000.L,msize=524288,ro,cache=none \
  datasets /mnt/datasets
```

- **Kernel path (`fs/9p/vfs_file.c`)**: under `V9FS_CACHE_NONE`, `read(2)` invokes
  `v9fs_file_read_iter()` -> `p9_client_read()` directly into the user buffer without
  allocating guest `filemap` folios in `memory 0`.
- **Throughput preservation**: `msize=524288` (`512 KiB`) combined with `fs9p.rs`'s inline
  vsock read path keeps sequential streaming throughput high while holding guest page cache
  at **0 bytes**.
- **Limitation**: `cache=none` does not support shared `mmap(PROT_READ)` directly out of the
  host page cache (that is solved by Path B).

### 2.2 `O_DIRECT` + `posix_fadvise(POSIX_FADV_DONTNEED)`

For streaming readers on `kwblk` (uncompressed EROFS / raw dataset partitions) or 9P:

- **`O_DIRECT`**: Linux 7.4 `CONFIG_EROFS_FS` supports `O_DIRECT` on uncompressed flat/chunk
  inodes (`erofs_file_read_iter` -> `iomap_dio_rw()`), bypassing guest page cache completely
  and issuing direct `kwblk` `KWBLK_OP_READ` transfers into user pages.
- **`posix_fadvise(fd, off, len, POSIX_FADV_DONTNEED)`**: when `O_DIRECT` is impractical
  (unaligned reads or compressed EROFS extents), periodic `POSIX_FADV_DONTNEED` invokes
  `invalidate_mapping_pages()`, freeing clean folios immediately. Linux 7.4's
  `CONFIG_PAGE_REPORTING=y` (`arch/wasm/mm/balloon.c`, `CONFIG_PAGE_BLOCK_MAX_ORDER=6` =
  `256 KiB` pageblocks) then reclaims those freed pageblocks back to the host via
  `wasm_mem_discard` (`MADV_FREE_REUSABLE` on macOS / `FALLOC_FL_PUNCH_HOLE` on Linux).

### 2.3 `kwblk` `BLK_FEAT_DAX` Analysis

Why `kwblk.c` cannot simply flip `lim.features |= BLK_FEAT_DAX` without Path B:

1. In Linux 7.4 (`block/blk-settings.c`, `drivers/dax/super.c`, `fs/dax.c`), `BLK_FEAT_DAX`
   is only honored by filesystems (`fs_dax_get_by_bdev()` in `fs/erofs/super.c` /
   `fs/ext4/super.c`) when the `gendisk` has an attached `struct dax_device` created via
   `alloc_dax()` and registered via `dax_add_host(dax_dev, disk)`.
2. `dax_direct_access()` must return a kernel-addressable linear pointer (`void *kaddr`) and
   a valid `pfn_t` for the requested sector range (`pgoff`, `nr_pages`).
3. Because `kwblk` currently moves data by copying sectors into `bvec_virt(&bv)` inside
   `memory 0` (`KWBLK_OP_READ`), there is no direct-mapped backing window until `kw_dax`
   (Path B) establishes the reserved DAX aperture and host `wasm_dax_map` import.

---

## 3. Path B: Kernel `kw_dax` Driver (~180 LOC)

Path B enables true **zero-copy, zero-guest-page-cache `mmap(PROT_READ)`** for read-only
EROFS images (`CONFIG_EROFS_FS` + `CONFIG_FS_DAX` / direct DAX fault path) and read-only 9P
mounts by pairing a tiny `drivers/dax/kw_dax.c` driver with host [`DaxWindowManager`].

### 3.1 Memory Layout & Aperture Placement

`arch/wasm` runs exclusively in the direct map (`__va(x) == __pa(x) == x`, `phys_base == 0`,
guest RAM below 4 GiB, `ARCH_HAS_PTE_SPECIAL=y`, `VMALLOC_FLAT=y`).

Placing the DAX aperture as a **`memblock_reserve()`d virtual window at the top of
`memory 0`** (`[dax_base, dax_base + dax_size)`, `16-64 MiB`, `64 KiB` or `256 KiB` slot
granularity) is dramatically simpler and faster than introducing a separate Wasm memory
index:

```text
memory 0 (env.memory, e.g. 256 MiB RAM + 16 MiB virtual DAX window = 272 MiB virtual)
+---------------------------------------------------+-------------------------------+
|  [0x00010000 .. ram_end)  Normal Guest RAM        | [dax_base .. dax_end)         |
|  kernel, kw_cpu, buddy allocator, anon, tmpfs     | Reserved DAX RO Window        |
|  (256 MiB max physical)                           | (16-64 MiB virtual, 0 RAM!)   |
+---------------------------------------------------+-------------------------------+
                                                      ^
                                                      | host: DaxWindowManager::attach_borrowed()
                                                      | overlays PROT_NONE before _start;
                                                      | maps RO host file slots via
                                                      | mmap(PROT_READ, MAP_SHARED|MAP_FIXED)
```

Why this placement is optimal for `arch/wasm`:

- **0 physical RAM overhead**: the host immediately overlays `[dax_base, dax_end)` with
  `PROT_NONE` (`MAP_PRIVATE | MAP_ANON | MAP_FIXED`) before `_start`, and `setup_arch()`
  calls `memblock_reserve(dax_base, dax_size)` before `paging_init()` so Linux's buddy
  allocator never touches those PFNs.
- **0 new Wasm instructions or ABI changes**: `KW_ABI_VERSION` remains **9** (`kwemu`'s
  Sv48 page-table walk, `kw_user_addr()`, and `dax_direct_access()` all address
  `dax_base + slot_offset` directly as a normal linear address in `memory 0`!).
- **Hardware `PROT_READ` enforcement**: any buggy kernel or guest write into a mapped DAX
  slot traps in host hardware (`SIGSEGV`/`SIGBUS`), and any access to an unmapped slot traps
  on `PROT_NONE`.
- **`CAP_HW_MMU` (`memory 1`) interaction**:
  - **macOS**: `mach_vm_remap(..., copy=FALSE)` of a `PROT_READ` file-backed page in
    `memory 0` into `memory 1` preserves `VM_PROT_READ` and shares the exact same host
    physical page frame (`0` copies).
  - **Linux**: `HwMmuAperture::alias_map()` checks whether `mem0_off` falls in
    `[dax_base, dax_end)`. For DAX PFNs (which are file-backed rather than `memfd`-backed),
    it maps the same `(host_fd, file_off)` with `PROT_READ | MAP_SHARED | MAP_FIXED` into
    `memory 1` (never allowing `MMU_PROT_RW` on DAX PFNs!).

### 3.2 Host Import ABI (`module "unkernel"`)

All imports are **non-suspending**, synchronous, and safe on both UP and SMP kernels (host
imports are not part of `KW_ABI_VERSION`; older hosts answer `-ENODEV` via the SDK stub and
`kw_dax` cleanly disables itself):

```c
/* Shared packed ABI between drivers/dax/kw_dax.c and nanocell-os/src/wasm_os/dax_ro.rs */
#define KWDAX_SLOT_AUTO		0xffffffffU
#define KWDAX_F_ZERO_COPY	(1U << 0)	/* host mmap PROT_READ zero-copy active */

struct kwdax_info {
	u64 base_addr;		/* linear address of DAX aperture start in memory 0 */
	u64 aperture_bytes;	/* total aperture size (e.g. 16..64 MiB) */
	u32 slot_bytes;		/* fixed slot size (64 KiB / 256 KiB, power of two) */
	u32 page_size;		/* host OS page size (4096 Linux, 16384 Apple Silicon) */
	u32 flags;		/* KWDAX_F_* */
	u32 reserved;
} __packed;

/* Lazy probe: returns 0 if host offers DAX aperture, < 0 (-ENODEV) otherwise. */
int wasm_dax_info(struct kwdax_info *info)
	__unkernel_import(wasm_dax_info);

/* Bind read-only kwblk index (e.g. 0 = wda) to a host DaxFileId. Returns >= 0 fd_id or -errno. */
int wasm_dax_bind_blk(u32 blk_dev)
	__unkernel_import(wasm_dax_bind_blk);

/* Map [file_off, file_off + len) of fd_id into slot (or KWDAX_SLOT_AUTO). Returns slot >= 0 or -errno. */
int wasm_dax_map(u32 slot, u32 fd_id, u64 file_off, u32 len)
	__unkernel_import(wasm_dax_map);

/* Evict slot back to PROT_NONE. Returns 0 or -errno. */
int wasm_dax_unmap(u32 slot)
	__unkernel_import(wasm_dax_unmap);
```

### 3.3 Slot Lifecycle, PTE Shootdown & Snapshot Safety

Because the virtual aperture (`16-64 MiB`) can be smaller than the total backing EROFS or
dataset size (`100 MiB-2 GiB`), slots are recycled by LRU. Two strict kernel invariants
guarantee zero cross-file aliasing and zero snapshot bloat:

1. **PTE Zap + TLB Shootdown BEFORE Slot Recycling**:
   - Each kernel `struct kwdax_slot` records `{ fd_id, file_off, struct address_space *mapping,
     loff_t mapping_off, u64 lru_tick }`.
   - Before reusing an occupied slot `S` for a new `(fd_id, file_off)`:
     1. Take `kwdax_lock` (mutex; page faults run in sleepable process context).
     2. If `slot->mapping != NULL`, call
        `unmap_mapping_range(slot->mapping, slot->mapping_off, slot_bytes, 1)` to zap every
        guest Sv48 PTE pointing into slot `S` and execute `flush_tlb_range()` ->
        `kw_flush_tlb_range()` (plus cross-CPU `KW_IPI_TLB` shootdown on SMP and
        `CAP_HW_MMU` `MMU_OP_UNMAP` on `memory 1`).
     3. Only **after** the zap/shootdown completes, call `wasm_dax_map(S, new_fd, new_off, len)`.
   - Result: no user process can ever observe stale bytes from a previous file or fault on a
     concurrently remapped slot.
2. **Park / Snapshot Restore (`kw_park_register_restore_notifier`)**:
   - Before serializing `memory 0` during `kw_park` snapshot, the host calls
     `DaxWindowManager::evict_all_unpinned()` and skips `[dax_base, dax_end)` when saving
     RAM — keeping warm snapshots at **0 extra bytes**.
   - On restore, the kernel's `kwdax_restored()` notifier zaps all DAX user mappings and
     clears its slot table so subsequent user accesses transparently re-fault via
     `wasm_dax_map()`.

### 3.4 Reference Kernel Driver (`drivers/dax/kw_dax.c`, ~180 LOC)

```c
// SPDX-License-Identifier: GPL-2.0-only
/*
 * kw_dax: zero-double-cache read-only DAX window driver for unkernel.
 */
#include <linux/blkdev.h>
#include <linux/dax.h>
#include <linux/init.h>
#include <linux/kw_park.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/pfn_t.h>
#include <linux/slab.h>
#include <asm/wasm.h>

#define KWDAX_SLOT_AUTO		0xffffffffU
#define KWDAX_F_ZERO_COPY	(1U << 0)

struct kwdax_info {
	u64 base_addr;
	u64 aperture_bytes;
	u32 slot_bytes;
	u32 page_size;
	u32 flags;
	u32 reserved;
} __packed;

int wasm_dax_info(struct kwdax_info *info) __unkernel_import(wasm_dax_info);
int wasm_dax_bind_blk(u32 blk_dev) __unkernel_import(wasm_dax_bind_blk);
int wasm_dax_map(u32 slot, u32 fd_id, u64 file_off, u32 len) __unkernel_import(wasm_dax_map);
int wasm_dax_unmap(u32 slot) __unkernel_import(wasm_dax_unmap);

struct kwdax_slot {
	bool occupied;
	u32 fd_id;
	u64 file_off;
	u32 mapped_len;
	u64 lru_tick;
	struct address_space *mapping;
	loff_t mapping_off;
};

struct kwdax_state {
	struct mutex lock;
	struct kwdax_info info;
	u32 num_slots;
	u64 lru_clock;
	struct kwdax_slot *slots;
};

static struct kwdax_state kwdax;

struct kwdax_dev_priv {
	u32 fd_id;
	u64 byte_size;
};

static int kwdax_pick_slot_locked(u32 fd_id, u64 aligned_off, u32 len,
				  struct address_space *mapping, loff_t map_off)
{
	u32 i, victim = 0;
	u64 oldest = U64_MAX;
	int rc;

	/* Fast path: slot already holds this exact aligned range. */
	for (i = 0; i < kwdax.num_slots; i++) {
		struct kwdax_slot *s = &kwdax.slots[i];

		if (s->occupied && s->fd_id == fd_id &&
		    s->file_off == aligned_off && s->mapped_len >= len) {
			s->lru_tick = ++kwdax.lru_clock;
			return (int)i;
		}
		if (!s->occupied) {
			victim = i;
			oldest = 0;
			break;
		}
		if (s->lru_tick < oldest) {
			oldest = s->lru_tick;
			victim = i;
		}
	}

	/* Shoot down any user PTEs pointing into the victim slot before remapping. */
	if (kwdax.slots[victim].occupied) {
		struct kwdax_slot *v = &kwdax.slots[victim];

		if (v->mapping)
			unmap_mapping_range(v->mapping, v->mapping_off,
					    kwdax.info.slot_bytes, 1);
		wasm_dax_unmap(victim);
		v->occupied = false;
	}

	rc = wasm_dax_map(victim, fd_id, aligned_off, len);
	if (rc < 0)
		return rc;

	kwdax.slots[victim] = (struct kwdax_slot){
		.occupied	= true,
		.fd_id		= fd_id,
		.file_off	= aligned_off,
		.mapped_len	= len,
		.lru_tick	= ++kwdax.lru_clock,
		.mapping	= mapping,
		.mapping_off	= map_off,
	};
	return (int)victim;
}

static long kw_dax_direct_access(struct dax_device *dax_dev, pgoff_t pgoff,
				 long nr_pages, enum dax_access_mode mode,
				 void **kaddr, pfn_t *pfn)
{
	struct kwdax_dev_priv *priv = dax_get_private(dax_dev);
	u64 byte_off = (u64)pgoff << PAGE_SHIFT;
	u64 slot_mask = ~((u64)kwdax.info.slot_bytes - 1);
	u64 aligned_off = byte_off & slot_mask;
	u32 in_slot_off = (u32)(byte_off - aligned_off);
	u32 map_len;
	int slot;
	unsigned long linear_addr;
	long avail_pages;

	if (mode == DAX_RECOVERY_WRITE)
		return -EROFS;
	if (byte_off >= priv->byte_size)
		return -ERANGE;

	map_len = (u32)min_t(u64, kwdax.info.slot_bytes,
			     priv->byte_size - aligned_off);

	mutex_lock(&kwdax.lock);
	slot = kwdax_pick_slot_locked(priv->fd_id, aligned_off, map_len, NULL, 0);
	mutex_unlock(&kwdax.lock);
	if (slot < 0)
		return slot;

	linear_addr = (unsigned long)(kwdax.info.base_addr +
				      (u64)slot * kwdax.info.slot_bytes +
				      in_slot_off);
	if (kaddr)
		*kaddr = (void *)linear_addr;
	if (pfn)
		*pfn = pfn_to_pfn_t(linear_addr >> PAGE_SHIFT);

	avail_pages = (map_len - in_slot_off) >> PAGE_SHIFT;
	return min(nr_pages, max(avail_pages, 1L));
}

static int kw_dax_zero_page_range(struct dax_device *dax_dev, pgoff_t pgoff,
				  size_t nr_pages)
{
	return -EROFS;
}

static const struct dax_operations kw_dax_ops = {
	.direct_access		= kw_dax_direct_access,
	.zero_page_range	= kw_dax_zero_page_range,
};

struct dax_device *kw_dax_attach_blk(u32 blk_index, struct gendisk *disk,
				     u64 byte_size)
{
	struct kwdax_dev_priv *priv;
	struct dax_device *dax_dev;
	int fd_id;

	if (!kwdax.num_slots)
		return NULL;
	fd_id = wasm_dax_bind_blk(blk_index);
	if (fd_id < 0)
		return NULL;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return NULL;
	priv->fd_id = (u32)fd_id;
	priv->byte_size = byte_size;

	dax_dev = alloc_dax(priv, &kw_dax_ops);
	if (IS_ERR(dax_dev)) {
		kfree(priv);
		return NULL;
	}
	if (dax_add_host(dax_dev, disk)) {
		kill_dax(dax_dev);
		put_dax(dax_dev);
		kfree(priv);
		return NULL;
	}
	return dax_dev;
}

static int kwdax_restored(struct notifier_block *nb, unsigned long action,
			  void *data)
{
	u32 i;

	mutex_lock(&kwdax.lock);
	for (i = 0; i < kwdax.num_slots; i++) {
		if (kwdax.slots[i].occupied && kwdax.slots[i].mapping)
			unmap_mapping_range(kwdax.slots[i].mapping,
					    kwdax.slots[i].mapping_off,
					    kwdax.info.slot_bytes, 1);
		kwdax.slots[i].occupied = false;
	}
	mutex_unlock(&kwdax.lock);
	return NOTIFY_OK;
}

static struct notifier_block kwdax_restore_nb = {
	.notifier_call = kwdax_restored,
};

static int __init kwdax_init(void)
{
	if (wasm_dax_info(&kwdax.info) < 0 || !kwdax.info.aperture_bytes ||
	    !kwdax.info.slot_bytes)
		return 0;

	mutex_init(&kwdax.lock);
	kwdax.num_slots = (u32)(kwdax.info.aperture_bytes / kwdax.info.slot_bytes);
	kwdax.slots = kcalloc(kwdax.num_slots, sizeof(*kwdax.slots), GFP_KERNEL);
	if (!kwdax.slots) {
		kwdax.num_slots = 0;
		return -ENOMEM;
	}
	kw_park_register_restore_notifier(&kwdax_restore_nb);
	pr_info("kw_dax: %llu MiB RO aperture at 0x%llx (%u x %u KiB slots)\n",
		kwdax.info.aperture_bytes >> 20, kwdax.info.base_addr,
		kwdax.num_slots, kwdax.info.slot_bytes >> 10);
	return 0;
}
subsys_initcall(kwdax_init);
```

### 3.5 `setup_arch()` & `kwblk.c` Wiring (~15 LOC total)

1. **`arch/wasm/kernel/setup.c`** (`setup_arch`):
   Before `paging_init()`, query `wasm_dax_info(&info)`. If present and
   `[info.base_addr, info.base_addr + info.aperture_bytes)` lies within
   `[memory_start, memory_end)`, call `memblock_reserve(info.base_addr, info.aperture_bytes)`
   so the buddy allocator never allocates DAX PFNs as normal RAM.
2. **`drivers/block/kwblk.c`** (`kwblk_add`):
   When `(info->flags & KWBLK_F_RO)` and `kw_dax_attach_blk(index, kd->disk, info->size)`
   returns a valid `dax_dev`, set `lim.features |= BLK_FEAT_DAX` before `blk_mq_alloc_disk`
   (or call `set_dax_synchronous(dax_dev)` and attach via `dax_add_host`).

### 3.6 EROFS (`CONFIG_EROFS_FS` + `CONFIG_FS_DAX`) & RO 9P Integration

#### EROFS (`-o dax`)

- **Kconfig (`arch/wasm/configs/kw_defconfig`)**:
  - `CONFIG_DAX=y`
  - `CONFIG_FS_DAX=y` (requires `CONFIG_TRANSPARENT_HUGEPAGE=n` or PTE-level DAX; note that
    Linux 7.4 `FS_DAX` depends on `ZONE_DEVICE` unless using a lightweight direct-fault
    `vm_operations_struct` wrapper — see below for both options!).
  - `CONFIG_EROFS_FS=y` (already enabled in `kw_defconfig`).
- **Lightweight Direct-Fault Alternative (Zero `ZONE_DEVICE` Bloat)**:
  - If enabling `CONFIG_ZONE_DEVICE` + `CONFIG_MEMORY_HOTPLUG` pulls in unwanted kernel size
    (`> +60 KiB` gzip), `arch/wasm` can keep `CONFIG_FS_DAX=n` and serve `mmap(PROT_READ)`
    via a 25-line `vm_operations_struct::fault` hook calling `kw_dax_direct_access()` +
    `vmf_insert_pfn(vma, vmf->address, pfn)` (`VM_PFNMAP | VM_MIXEDMAP`, using `arch/wasm`'s
    existing `ARCH_HAS_PTE_SPECIAL=y`!). This adds **< 8 KiB uncompressed (~3 KiB gzip)** to
    `vmlinux32.wasm`.
- **Compressed vs. Uncompressed EROFS Extents**:
  - `EROFS_INODE_FLAT_PLAIN` and `EROFS_INODE_CHUNK_BASED` (uncompressed extents: `.so`,
    `.wasm`, `.safetensors`, `.sqlite`, `.parquet`, built with `mkfs.erofs --chunksize=65536`
    or `-E force-inode-compact` uncompressed policy) map **directly into DAX slots with 0
    guest page-cache pages**.
  - Compressed zstd/lz4/microLZMA extents transparently fall back to the existing `kwblk`
    decompression path.

#### Read-Only 9P (`-o ro,dax`)

- When a 9P export is mounted read-only and the host advertises `KWDAX_F_ZERO_COPY`,
  `v9fs_file_mmap()` rejects `VM_WRITE | VM_SHARED` (`-EROFS`) and binds a custom
  `vm_operations_struct::fault` handler:
  1. On first `mmap(PROT_READ)` of a 9P fid, call `wasm_dax_bind_9p(fid)` -> returns
     `DaxFileId` (or `-EOPNOTSUPP` for synthetic/in-memory VFS nodes, falling back cleanly
     to normal 9P page-cache reads).
  2. On page fault at `vmf->pgoff`, call `kwdax_pick_slot_locked(fd_id, aligned_off, len,
     vma->vm_file->f_mapping, aligned_off)` and insert the read-only PFN with
     `vmf_insert_pfn_prot(vma, vmf->address, pfn, pgprot_ro)`.
  3. **Result**: `mmap(PROT_READ)` over 100 MiB host datasets incurs **0 vsock data copy**,
     **0 guest `memory 0` page-cache allocation**, and **100% host OS page sharing across all
     concurrent VMs**.

---

## 4. Size, ABI & Compatibility Budget

| Metric | Value |
| --- | --- |
| `KW_ABI_VERSION` | Unchanged (`9`) — host imports do not bump `KW_ABI_VERSION` |
| `struct kw_cpu` / `KW_CPU_SIZE` | Unchanged (`9 MiB`) |
| `kw_dax.o` size (`vmlinux32.wasm`, direct-fault path) | `~8-14 KiB` uncompressed (`~3-5 KiB` gzip) |
| Backward compatibility with older hosts / browsers / Windows | `wasm_dax_info()` returns `-ENODEV` -> `kw_dax` allocates `0` bytes and falls back cleanly to standard `kwblk`/`9p` |
| Host RAM overhead of `16-64 MiB` DAX aperture | **0 bytes** (`PROT_NONE` virtual reservation) |
| Snapshot size overhead | **0 bytes** (DAX window skipped during snapshot save) |

---

## 5. Verification Plan

1. **Host Unit Tests (`nanocell-os/src/wasm_os/dax_ro.rs`)**:
   - Real Unix temp file mapped into **2 independent simulated VMs**: prove distinct virtual
     addresses share the exact same physical host OS page cache frame (live write visibility
     with 0 `pread`/`memcpy`).
   - Hardware `PROT_READ` enforcement via forked child volatile write -> `SIGSEGV`/`SIGBUS`
     trap + host file bytes untouched.
   - LRU eviction & `Drop` on borrowed `SharedMemory`-style aperture -> forked child read
     traps on restored `PROT_NONE`.
   - Partial tail mapping hygiene -> unused pages beyond `mapped_len` remain `PROT_NONE`
     after replacing a full-slot file with a tiny file.
   - Pinning protection (`AllSlotsPinned`, `SlotPinned` on eviction and unregister), alignment
     rejection (`os_page_size()`), and OOB rejection (`file_off + len > file_len`,
     `slot_idx >= num_slots`).
   - Clean zero-warning cross-compilation of the portable non-Unix fallback (`wasm32-wasip2`
     / Windows path).
2. **Kernel Integration Checks (once `@unkernel-v8-bundle` lands `kw_dax.c`)**:
   - `kwtest` DAX suite: RO `mmap` SHA-256 parity vs `pread`, guest `PROT_WRITE` -> `SIGSEGV`,
     working set `2x` larger than aperture triggering clean LRU slot recycling + PTE
     shootdown with 0 stale reads, and warm snapshot/restore with active DAX mappings.
   - RSS check on a `256 MiB` container scanning a `100 MiB` uncompressed EROFS dataset:
     verify guest `Cached` (`/proc/meminfo`) stays `< 8 MiB` and host RSS stays `~1.0x`.
