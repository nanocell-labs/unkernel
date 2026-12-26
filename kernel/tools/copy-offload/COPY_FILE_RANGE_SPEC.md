<!-- SPDX-License-Identifier: GPL-2.0-only -->
<!-- Copyright (C) 2026 Nanocell Labs -->

# Linux 7.4 `fs/9p` Zero-Copy Server-Side `copy_file_range` Offload Spec

This specification defines the 9P2000.L vendor extension (`P9_TCOPY_FILE_RANGE` /
`P9_RCOPY_FILE_RANGE`) and the Linux 7.4 `fs/9p` client implementation
(`v9fs_file_copy_file_range`) that offloads guest `copy_file_range(2)` calls
(`cp`, `install`, `tar`, `git`, `cargo`, Rust `std::fs::copy`, Python
`shutil.copyfile`, Go `io.Copy`) directly to Nanocell's host 9P server
(`crates/nanocell-os/src/wasm_os/fs9p.rs`) and O(1) CAS / CoW VFS backends
(`SqliteVfs`, `MemoryVfs`, `MountVfs`, `PolicyVfs`, `OverlayVfs`).

Without this extension, Linux `fs/9p` has `file_operations.copy_file_range == NULL`,
causing `vfs_copy_file_range()` to fall back to `splice_copy_file_range()` and
bounce every byte across virtio-vsock (`TREAD` -> guest kernel page cache ->
`TWRITE` -> host VFS chunk re-hashing + SQLite blob writes). With
`P9_TCOPY_FILE_RANGE`, copying a 16–100 MiB file over `/work` becomes **1 RPC
(43-byte request, 28-byte reply), 0 payload bytes over vsock, 0 extra CAS blobs**.

---

## 1. Wire Protocol Extension (9P2000.L)

### 1.1 Message Types

Allocated in the unused 9P2000.L range (`78..99`, between `P9_RUNLINKAT = 77`
and `P9_TVERSION = 100`):

| Constant | Value | Direction | Purpose |
| --- | --- | --- | --- |
| `P9_TCOPY_FILE_RANGE` | `80` | Guest -> Host | Server-side byte-range / CAS reflink copy between two open fids |
| `P9_RCOPY_FILE_RANGE` | `81` | Host -> Guest | Bytes copied + refreshed destination `qid` |

Legacy 9P2000.L servers (which do not implement opcode `80`) reply with
`P9_RLERROR` carrying `EOPNOTSUPP` (`95`). No `TVERSION` negotiation change is
required.

### 1.2 Request Frame (`P9_TCOPY_FILE_RANGE = 80`)

All integers are little-endian (standard 9P2000.L encoding).

```text
size[4] P9_TCOPY_FILE_RANGE[1] tag[2]
src_fid[4] src_off[8] dst_fid[4] dst_off[8] len[8] flags[4]
```

- Total frame length: `7 + 36 = 43` bytes.
- Linux `p9_client_rpc()` format string: `"dqdqdd"`.
- Field semantics:
  - `src_fid`: open readable regular-file fid on the same 9P connection/export.
  - `src_off`: byte offset in source file (`<= S64_MAX`).
  - `dst_fid`: open writable regular-file fid (not `O_APPEND`) on the same 9P connection/export.
  - `dst_off`: byte offset in destination file (`<= S64_MAX`).
  - `len`: maximum number of bytes to copy (server clamps to `src_size - src_off`).
  - `flags`: reserved, MUST be `0` (non-zero returns `RLERROR(EINVAL)`).

### 1.3 Reply Frame (`P9_RCOPY_FILE_RANGE = 81`)

```text
size[4] P9_RCOPY_FILE_RANGE[1] tag[2]
copied[8] dst_qid[13]
```

- Total frame length: `7 + 8 + 13 = 28` bytes.
- Linux `p9_client_rpc()` format string: `"qQ"` (`u64 copied`, `struct p9_qid dst_qid`).
- Field semantics:
  - `copied`: exact number of bytes copied (`0` when `len == 0` or `src_off >= src_size`).
  - `dst_qid`: refreshed 13-byte `qid` (`type[1] version[4] path[8]`) of `dst_fid`
    after the copy completes, allowing the guest to update `v9inode->qid.version`
    without an extra `TGETATTR` round trip.

### 1.4 Error Semantics (`P9_RLERROR`)

| Condition | Errno |
| --- | --- |
| Server does not implement opcode `80` | `EOPNOTSUPP` (95) |
| `flags != 0`, negative/invalid offset, or overlapping range on same inode | `EINVAL` (22) |
| Unknown fid, `src_fid` not readable, `dst_fid` not writable, or `dst_fid` opened `O_APPEND` | `EBADF` (9) |
| Either fid is a directory | `EISDIR` (21) |
| Invalidated/revoked fid or revoked export | `ESTALE` (116) |
| `dst_off + copied > S64_MAX` | `EFBIG` (27) |
| `PolicyVfs` denies read on `src` or write on `dst` | `EACCES` (13) / `EROFS` (30) |
| `VfsQuota` (`max_file_size` / `max_total_size`) exceeded | `ENOSPC` (28) |

---

## 2. Host Server Contract (`crates/nanocell-os/src/wasm_os/fs9p.rs`)

`P9ConnSession::try_copy_file_range()` handles `TCOPY_FILE_RANGE (80)`:

1. Calls `sync_vfs_epoch()` at the start of `handle()` so any hot-swapped
   `PolicyVfs` (`VfsP9Server::set_active_vfs`) is active.
2. Validates `flags == 0`, offsets `<= i64::MAX`, both fids valid, non-directory,
   `src.can_read`, `dst.can_write`, `!dst.append`.
3. Enforces live `PolicyVfs` access checks across `set_active_vfs` epochs via
   `check_vfs_policy()` (read check on `src`, write check on `dst`).
4. Dispatches to the VFS zero-copy offload path:
   - **Open-inode fast path (same `SharedVfs`)**: `Vfs::copy_inode_range(src_ino, src_off, dst_ino, dst_off, len)` followed by `stat_inode(dst_ino)`.
     - **`SqliteVfs`**: inside 1 SQLite transaction, clones `vfs_chunks` metadata rows (`INSERT INTO vfs_chunks ... SELECT ...`) for whole-file copies and 64 KiB chunk-aligned ranges (plus EOF tails) with **0 blob reads, 0 hashes, 0 extra `vfs_blobs` storage**, enforcing `VfsQuota` and preserving CAS refcount/GC/snapshot/CoW invariants.
     - **`MemoryVfs`**: clones 64 KiB `Arc<Vec<u8>>` chunk pointers with CoW isolation on subsequent writes.
     - **`MountVfs`**: forwards directly when `src` and `dst` are on the same mount; streams 64 KiB chunks across different mounts.
     - **`PolicyVfs`**: enforces `Read` on `src` and `Write` on `dst` (including symlink targets and live policy generations) before forwarding.
     - **`OverlayVfs`**: forwards upper-to-upper copies directly to SQLite upper CAS reflink; promotes `dst` and streams for lower-to-upper copies.
   - **Path-based fast path**: `Vfs::copy_file_range(&src_mapped, src_off, &dst_mapped, dst_off, len)` followed by `lstat(&dst_mapped)`.
   - **Cross-epoch fallback**: streams 64 KiB chunks without ever holding two VFS locks simultaneously.
5. When `copied > 0`: invalidates `dst`'s parent `session_dir_cache`, increments
   `vfs_epoch` (`fetch_add(1, AcqRel)`), syncs `seen_vfs_epoch`, and replies with
   `(copied, dst_qid)` reflecting the updated `dst` `rev` / `size` / `mtime_ms`.

---

## 3. Linux 7.4 Kernel Changes (`net/9p` + `fs/9p`)

Target kernel tree: Linux 7.4 (`vendor/src/linux-wasm-kernel`, branch `kw-arm64-user`).
Zero `KW_ABI_VERSION` changes; purely guest-side `net/9p` + `fs/9p`.

### 3.1 `include/net/9p/9p.h`

Add the message types to `enum p9_msg_t`:

```c
	P9_TUNLINKAT = 76,
	P9_RUNLINKAT,
	P9_TCOPY_FILE_RANGE = 80,
	P9_RCOPY_FILE_RANGE,
```

### 3.2 `include/net/9p/client.h` & `net/9p/client.c`

Declare and implement `p9_client_copy_file_range`:

```c
/* include/net/9p/client.h */
ssize_t p9_client_copy_file_range(struct p9_fid *src, u64 src_off,
				  struct p9_fid *dst, u64 dst_off,
				  u64 len, u32 flags,
				  struct p9_qid *dst_qid);
```

```c
/* net/9p/client.c */
ssize_t p9_client_copy_file_range(struct p9_fid *src, u64 src_off,
				  struct p9_fid *dst, u64 dst_off,
				  u64 len, u32 flags,
				  struct p9_qid *dst_qid)
{
	struct p9_client *clnt = src->clnt;
	struct p9_req_t *req;
	u64 copied = 0;
	int err;

	if (clnt != dst->clnt)
		return -EXDEV;

	req = p9_client_rpc(clnt, P9_TCOPY_FILE_RANGE, "dqdqdd",
			    src->fid, src_off, dst->fid, dst_off, len, flags);
	if (IS_ERR(req))
		return PTR_ERR(req);

	err = p9pdu_readf(&req->rc, clnt->proto_version, "qQ", &copied, dst_qid);
	p9_req_put(clnt, req);
	if (err)
		return err;

	if (copied > (u64)SSIZE_MAX)
		return -EOVERFLOW;

	return (ssize_t)copied;
}
EXPORT_SYMBOL(p9_client_copy_file_range);
```

### 3.3 `fs/9p/v9fs.h`

Add a per-session disable bit so legacy 9P servers that return `-EOPNOTSUPP`
are probed at most once per mount:

```c
struct v9fs_session_info {
	...
	bool copy_offload_disabled;
};
```

### 3.4 `fs/9p/vfs_file.c`

Implement `v9fs_file_copy_file_range()` and wire it into both
`v9fs_file_operations_dotl` and `v9fs_cached_file_operations_dotl` (only active
for 9P2000.L mounts):

```c
static ssize_t v9fs_file_copy_file_range(struct file *file_in, loff_t pos_in,
					 struct file *file_out, loff_t pos_out,
					 size_t len, unsigned int flags)
{
	struct inode *inode_in = file_inode(file_in);
	struct inode *inode_out = file_inode(file_out);
	struct v9fs_session_info *v9ses = v9fs_inode2v9ses(inode_in);
	struct p9_fid *src_fid = file_in->private_data;
	struct p9_fid *dst_fid = file_out->private_data;
	struct p9_qid dst_qid = { 0 };
	ssize_t ret;
	loff_t end_out;

	if (flags != 0)
		return -EINVAL;

	/* Cross-mount or non-dotl or previously rejected by server -> fallback */
	if (inode_in->i_sb != inode_out->i_sb ||
	    !v9fs_proto_dotl(v9ses) ||
	    READ_ONCE(v9ses->copy_offload_disabled) ||
	    !src_fid || !dst_fid)
		return splice_copy_file_range(file_in, pos_in,
					      file_out, pos_out, len);

	ret = generic_copy_file_checks(file_in, pos_in, file_out, pos_out,
				       &len, flags);
	if (ret <= 0)
		return ret;

	/* Flush any dirty cached source/destination pages before host-side copy */
	ret = filemap_write_and_wait_range(inode_in->i_mapping, pos_in,
					   pos_in + len - 1);
	if (ret)
		return ret;

	inode_lock(inode_out);

	ret = file_modified(file_out);
	if (ret)
		goto out_unlock;

	end_out = pos_out + len - 1;
	ret = filemap_write_and_wait_range(inode_out->i_mapping,
					   pos_out, end_out);
	if (ret)
		goto out_unlock;

	ret = p9_client_copy_file_range(src_fid, (u64)pos_in,
					dst_fid, (u64)pos_out,
					(u64)len, flags, &dst_qid);
	if (ret == -EOPNOTSUPP) {
		WRITE_ONCE(v9ses->copy_offload_disabled, true);
		inode_unlock(inode_out);
		return splice_copy_file_range(file_in, pos_in,
					      file_out, pos_out, len);
	}
	if (ret > 0) {
		struct v9fs_inode *v9inode = V9FS_I(inode_out);
		loff_t new_end = pos_out + ret;

		/* Drop stale cached destination pages covering [pos_out, new_end) */
		invalidate_inode_pages2_range(inode_out->i_mapping,
					      pos_out >> PAGE_SHIFT,
					      (new_end - 1) >> PAGE_SHIFT);

		if (new_end > i_size_read(inode_out))
			i_size_write(inode_out, new_end);

		if (dst_qid.version)
			v9inode->qid.version = dst_qid.version;
		v9fs_invalidate_inode_attr(inode_out);
		fsnotify_modify(file_out);
	}

out_unlock:
	inode_unlock(inode_out);
	return ret;
}
```

And in `v9fs_file_operations_dotl` and `v9fs_cached_file_operations_dotl`:

```c
	.copy_file_range = v9fs_file_copy_file_range,
```

### 3.5 Ordering & Page-Cache Invariants

1. **Dirty source flush**: `filemap_write_and_wait_range(inode_in->i_mapping, ...)`
   guarantees any buffered writes in `cache=loose` / `cache=fscache` mode reach
   the host VFS before the server clones the source CAS chunks.
2. **Destination lock & cache coherency**: Holding `inode_lock(inode_out)`
   serializes concurrent writes/truncates on `dst`; flushing before the RPC and
   calling `invalidate_inode_pages2_range()` after a positive copy ensures
   subsequent guest reads never observe stale pre-copy pages from `dst`.
3. **Zero-copy fallback safety**: Returning `-EOPNOTSUPP` sets
   `v9ses->copy_offload_disabled = true` and delegates immediately to
   `splice_copy_file_range()`, preserving 100% compatibility with upstream
   QEMU/virtiofsd/diod/9p servers that do not implement opcode `80`.
4. **Cross-mount copies**: `inode_in->i_sb != inode_out->i_sb` falls back cleanly
   to `splice_copy_file_range()` (no `-EXDEV` leak to callers that expect
   `copy_file_range(2)` to work across mounts on Linux >= 5.3).
5. **Same-inode locking**: Note that when `inode_in == inode_out`, we only hold
   `inode_lock(inode_out)` once (no self-deadlock), and `generic_copy_file_checks`
   already rejects overlapping ranges with `-EINVAL`.

---

## 4. Verification & Performance Expectations

Host-side benchmarks (2026-12-26, 16 MiB unique-chunk payload = 256 x 64 KiB
distinct CAS blobs):

- **Baseline (`read_file` + `write_file`)**: reads 16 MiB out of `vfs_blobs`,
  copies through memory, re-hashes 256 chunks, writes back into SQLite.
- **Zero-copy CAS reflink (`Vfs::copy_file_reflink` / `Vfs::copy_inode_range` /
  9P `TCOPY_FILE_RANGE`)**:
  - **Storage delta**: `0` new rows in `vfs_blobs`, `0` extra blob bytes.
  - **Latency**: `< 0.5 ms` release (`~1.3–1.5 ms` unoptimized debug, >350x
    faster than read+write).
  - **GC & CoW safety**: unlinking `src` + `gc()` removes `0` blobs while `dst`
    remains 100% intact; mutating 1 byte of `dst` allocates only 1 new 64 KiB
    blob; snapshots pin shared blobs until snapshot deletion + `gc()`.
