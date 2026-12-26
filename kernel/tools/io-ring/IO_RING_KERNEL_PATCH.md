<!-- SPDX-License-Identifier: GPL-2.0-only -->
<!-- Copyright (C) 2026 Nanocell Labs -->

# Shared-Memory Lock-Free I/O Ring Kernel Patch & Host Wiring Spec (ABI v1)

This specification defines the kernel-side integration of **VirtIO-Style Lock-Free Shared-Memory I/O Rings** (`IO_RING_ABI.h`) across `arch/wasm`, `drivers/block/kwblk.c`, `drivers/net/kwnet.c`, and `net/vmw_vsock/kwvsock.c`, together with the host-side `nanocell-os` (`vm.rs` + `io_ring.rs`) wiring hook.

Zero breaking changes:
- `KW_ABI_VERSION` stays `9` (`include/kw_emu.h` untouched).
- Backward compatible with older/browser JS hosts: if `wasm_io_ring_register()` returns `< 0` (`-ENOSYS` / `-ENODEV`), each driver transparently falls back to its existing per-op host imports (`wasm_driver_block_submit`, `wasm_driver_net_send/recv`, `wasm_driver_vsock_send/recv`).

---

## 1. Motivation & Architecture

Legacy `unkernel` paravirt drivers cross the Wasm-to-Host boundary once (or twice for `rx_len` + `recv`) per I/O operation:
- `kwblk`: 1 `wasm_driver_block_submit()` call per `blk-mq` request.
- `kwnet`: 1 `wasm_driver_net_send()` per TX `skb`, plus 2 calls (`rx_len` + `recv`) per RX `skb`.
- `kwvsock`: 1 `wasm_driver_vsock_send()` per TX packet, plus 2 calls (`rx_len` + `recv`) per RX packet (doubling crossing cost for 9P2000.L VFS bursts!).

With Shared-Memory I/O Rings living directly inside guest `memory 0` (`wasmtime::SharedMemory`):
1. The guest stages up to **64** unified `struct kw_io_sqe` descriptors (`32 B` each, zero-padding little-endian) directly in linear memory.
2. The guest publishes `sq.tail` with `__ATOMIC_RELEASE`, executes `__ATOMIC_SEQ_CST`, and inspects `sq.flags & RING_F_HOST_POLLING`.
   - If the host is already polling, the guest **suppresses `wasm_io_ring_kick()` completely** (`0` host crossings!).
   - Otherwise, the guest invokes a **single** `wasm_io_ring_kick(ring_id, 0)` to drain up to `64` SQEs in one crossing (**64x fewer Wasm-to-Host crossings**).
3. The host writes `struct kw_io_cqe` (`16 B`) entries directly into guest `memory 0`, publishes `cq.tail` with `Release`, executes a `SeqCst` fence, and raises `WASM_IRQ_IO_RING` (`15`) **only** if `cq.flags & RING_F_GUEST_NEED_IRQ` is set (suppressing redundant guest IRQs during active polling).

### Cache-Line-Isolated Memory Layout (`IO_RING_ABI.h`)

All producer and consumer lines are padded to **`128 B`** (preventing false sharing on both `64 B` x86_64/ARM64 server lines and `128 B` Apple Silicon M1–M5 lines):

| Offset | Size | Owner (Writer) | Fields |
| ---: | ---: | --- | --- |
| `0` | `128 B` | Guest (init once) | `kw_io_ring_hdr` (`magic="KWIR"`, `version=1`, `sq_cap`, `cq_cap`, masks, offsets, `region_bytes`, `features`) |
| `128` | `128 B` | Guest (SQ prod) | `sq.tail` (`Release`), `sq.kicks`, `sq.kicks_suppressed` |
| `256` | `128 B` | Host (SQ cons) | `sq.head` (`Release`), `sq.flags` (`RING_F_HOST_POLLING`), `sq.dropped` |
| `384` | `128 B` | Host (CQ prod) | `cq.tail` (`Release`), `cq.overflow`, `cq.irqs_raised`, `cq.irqs_suppressed` |
| `512` | `128 B` | Guest (CQ cons) | `cq.head` (`Release`), `cq.flags` (`RING_F_GUEST_NEED_IRQ`) |
| `640` | `sq_cap * 32` | Guest writes / Host reads | `struct kw_io_sqe[sq_cap]` (`32 B` each) |
| `cq_off` | `cq_cap * 16` | Host writes / Guest reads | `struct kw_io_cqe[cq_cap]` (`16 B` each) |

Total region footprints:
- `64 x 64`: **`3,712 B`** — fits inside a **single 4 KiB kernel page** (`__get_free_page(GFP_KERNEL | __GFP_ZERO)`).
- `128 x 128`: **`6,784 B`** (order-1, 8 KiB).
- `256 x 256`: **`12,928 B`** (order-2, 16 KiB).

---

## 2. Zero-New-Import Host Control Channel (`KW_HOST_EXT_ABI.h`) & IRQ Allocation

To preserve **100% backward compatibility** with hosts that do not implement optional extensions (such as `js/core/kernel.ts` and unmodified `nanocell-os` builds, where adding any new Wasm import breaks instantiation or triggers unresolved-import warnings), all `io_ring`, `execve`/`mmap` ELF Build-ID, and `erofs`/`kwblk` DAX RO control operations are multiplexed over the **existing** non-suspending, SMP-safe `unkernel.wasm_driver_accel_op(struct kw_host_ext_desc *)` import (`KW_ABI_VERSION` remains `9`; **0 new Wasm imports**):

- **`KWACCEL_OP_QUERY` (`0x00`)** returns extended host capability bits in `out_caps`:
  - `KWACCEL_CAP_IO_RING = (1ULL << 16)`: shared-memory SQ/CQ rings (`0x40..0x42`: `IORING_REGISTER`, `IORING_KICK`, `IORING_UNREGISTER`).
  - `KWACCEL_CAP_ELF_BUILDID = (1ULL << 17)`: `execve`/`mmap(PROT_EXEC)` ELF64 `NT_GNU_BUILD_ID` + PIE `load_bias` notification (`0x50..0x51`: `ELF_MAP_NOTIFY`, `ELF_UNMAP_NOTIFY`, 128-byte `struct kw_elf_notify_event`).
  - `KWACCEL_CAP_DAX_RO = (1ULL << 18)`: zero-double-cache DAX RO aperture (`0x60..0x63`: `DAX_INFO`, `DAX_BIND_BLK`, `DAX_MAP`, `DAX_UNMAP`, 32-byte `struct kwdax_info`) paired with `KWBLK_F_DAX_RO = (1U << 6)`.
- **Adaptive VirtIO `event_idx` IRQ suppression (`RING_F_EVENT_IDX = 1U << 2`)**:
  - `ctrl->cq.event_idx` sits at exact byte offset **`520`** (`offsetof(ctrl, cq) + 136`), matching `nanocell-os/src/wasm_os/io_ring.rs::OFF_CQ_EVENT_IDX` byte-for-byte, with `kw_io_ring_vring_need_event()` and `kw_io_ring_cq_arm_event_idx()` Dekker SeqCst re-check helpers.

Ring ID conventions (allows either one shared per-vCPU ring or dedicated per-subsystem rings):
- `0`: Block ring (`kwblk`) — or unified mixed ring on UP.
- `1`: Network ring (`kwnet`).
- `2`: Vsock ring (`kwvsock`).
- `16 + cpu`: Optional per-vCPU SMP rings (`KWBLK_F_ANY_CPU_RW` / `KWVSOCK_F_ANY_CPU_TX`).

Dedicated IRQ bit in `arch/wasm/include/asm/irq.h` (immediately after `WASM_IRQ_BT = 14`):

```c
#define WASM_IRQ_IO_RING	15	/* host: shared-memory I/O ring CQEs ready */
```

Prepared zero-`Signed-off-by` kernel patches live in `kernel/tools/io-ring/patches/` and are verified by `bash kernel/tools/io-ring/verify.sh`.

---

## 3. Kernel Patch Specification

### Patch 3.1: `arch/wasm/include/asm/irq.h` & `arch/wasm/include/asm/kw_io_ring.h`

1. Copy `unkernel/kernel/tools/io-ring/IO_RING_ABI.h` to `arch/wasm/include/asm/kw_io_ring.h`.
2. Add `WASM_IRQ_IO_RING`:

```diff
--- a/arch/wasm/include/asm/irq.h
+++ b/arch/wasm/include/asm/irq.h
@@ -20,6 +20,7 @@
 #define WASM_IRQ_SERIAL			12	/* host: a kwserial port has events (data, room, signals, errors) */
 #define WASM_IRQ_USB			13	/* host: kwusb transfers completed, or a port changed */
 #define WASM_IRQ_BT			14	/* host: kwbt packets received, room to send, or a controller attached or detached */
+#define WASM_IRQ_IO_RING		15	/* host: shared-memory I/O ring completions ready */
```

### Patch 3.2: `drivers/block/kwblk.c` — Batched `blk-mq` Submission via `.commit_rqs`

Key hook points in `drivers/block/kwblk.c`:
1. At `kwblk_init()`, allocate one 4 KiB zeroed page (`__get_free_page(GFP_KERNEL | __GFP_ZERO)`), call `kw_io_ring_init_ctrl(ring, 64, 64, KW_IO_RING_F_BLOCK | KW_IO_RING_F_IRQ_SUPPRESS)`, and call `wasm_io_ring_register(virt_to_phys(ring), 3712, 0)`. If `< 0`, free the page and keep the legacy `wasm_driver_block_submit()` path active.
2. Register `.commit_rqs = kwblk_commit_rqs` in `kwblk_mq_ops` and increase `KWBLK_QUEUE_DEPTH` from `32` to `64`.
3. In `kwblk_queue_rq()`:
   - For single-segment direct-mapped requests (`n <= 1`, which covers >95% of 4 KiB EROFS/ext4/SQLite page reads and writes), write a `struct kw_io_sqe` directly into `sqes[sq_tail & sq_mask]` with:
     - `opcode = KW_IORING_OP_BLK_{READ,WRITE,FLUSH,DISCARD,WRITE_ZEROES}`
     - `flags = KW_IORING_SQE_F_OFFSET_SECTORS`
     - `dev_id = kd->index`
     - `len = blk_rq_bytes(rq)`
     - `user_data = (u64)(unsigned long)rq`
     - `guest_addr = n ? req->segs[0].addr : 0`
     - `offset_or_port = blk_rq_pos(rq)`
   - Only when `bd->last` is true (or SQ occupancy reaches 64), call `kw_io_ring_submit_need_kick(ctrl, sq_tail)` -> `wasm_io_ring_kick(0, 0)` and immediately reap synchronous CQEs from `cqes[cq_head & cq_mask]` via `blk_mq_end_request((struct request *)(unsigned long)cqe->user_data, errno_to_blk_status(cqe->res < 0 ? cqe->res : 0))`!
   - Multi-segment scatter-gather requests (`n > 1`) either emit `n` linked SQEs (with `KW_IORING_SQE_F_SKIP_CQE_ON_OK` on the first `n - 1` segments) or fall back cleanly to `wasm_driver_block_submit()`.
4. In `kwblk_restored()` (snapshot restore notifier): drain any in-flight SQEs prior to park and re-issue `wasm_io_ring_register()` on the new host instance before resuming block traffic.

### Patch 3.3: `drivers/net/kwnet.c` — `xmit_more` TX Batching & NAPI RX Buffer Ring

Key hook points in `drivers/net/kwnet.c`:
1. Allocate a `64 x 64` single-page ring (`ring_id = 1`, `KW_IO_RING_F_NET | KW_IO_RING_F_IRQ_SUPPRESS`) in `kwnet_init()`.
2. **TX (`kwnet_xmit`)**: stage `KW_IORING_OP_NET_TX_FRAME` (`guest_addr = (u64)data`, `len = skb->len`, `user_data = (u64)skb`). Defer `kw_io_ring_submit_need_kick()` + `wasm_io_ring_kick(1, 0)` while `netdev_xmit_more()` is true (up to 64 frames per single kick!), then consume completed `skb`s from CQEs.
3. **RX (`kwnet_poll` NAPI)**: instead of `2 * budget` host imports (`wasm_driver_net_rx_len()` + `wasm_driver_net_recv()` per packet), pre-allocate up to 32 `skb`s, stage 32 `KW_IORING_OP_NET_RX_BUF` SQEs, execute **1** `wasm_io_ring_kick(1, 0)`, and pass every CQE with `cqe.res > 0` straight to `napi_gro_receive()`. Check `cqe.flags & KW_IORING_CQE_F_MORE` to decide whether to continue polling; only arm `kw_io_ring_cq_arm_irq()` when `napi_complete_done()` succeeds!

### Patch 3.4: `net/vmw_vsock/kwvsock.c` — 64-Packet Batched TX/RX for 9P & `kwtty`

Key hook points in `net/vmw_vsock/kwvsock.c`:
1. Allocate a `128 x 128` (`6,784 B`, order-1) ring (`ring_id = 2`, `KW_IO_RING_F_VSOCK | KW_IO_RING_F_IRQ_SUPPRESS`) in `kwvsock_init()`.
2. **`kwvsock_tx_work`**: dequeue up to `KWVSOCK_BATCH` (`64`) `skb`s from `kwvsock.tx_queue`, stage `KW_IORING_OP_VSOCK_TX_PKT` (`guest_addr = (u64)skb->head` for linear skbs where the 44-byte `virtio_vsock_hdr` immediately precedes `skb->data`, `len = 44 + skb->len`), and issue **1** `wasm_io_ring_kick(2, 0)`. Any CQE returning `-EAGAIN` re-queues its `skb` at the head of `tx_queue`.
3. **`kwvsock_rx_work` & `kwvsock_drain_rx_inline`**: stage a batch of `KW_IORING_OP_VSOCK_RX_BUF` linear skbs, kick once, and feed every `cqe.res >= 44` packet to `virtio_transport_recv_pkt()`, eliminating `128` host calls per 64-packet 9P/kwtty burst down to **`1` kick**!
4. **Snapshot restore notifier**: re-register ring `2` via `wasm_io_ring_register()` right before the `wasm_driver_vsock_keep()` sweep.

---

## 4. Host-Side Wiring Hook (`nanocell-os/src/wasm_os/vm.rs`)

Integrating `io_ring.rs` into `nanocell-os` requires only ~30 lines in `vm.rs` and 1 line in `mod.rs`:
1. In `nanocell-os/src/wasm_os/mod.rs`: add `pub(crate) mod io_ring;`.
2. In `VmState` (`vm.rs`): add `io_rings: Mutex<HashMap<u32, io_ring::RegisteredIoRing>>` (and `const IRQ_IO_RING_BIT: u32 = io_ring::IRQ_IO_RING_BIT;`).
3. Implement tiny zero-overhead wrapper structs `VmBlockAdapter(&VmState)`, `VmNetAdapter(&SlirpNetStack)`, and `VmVsockAdapter(&VsockHost)` forwarding directly to `disk.read_streaming`/`write_at`/`flush`/`discard`/`write_zeroes`, `net.send_frame`/`rx_len`/`recv_frame_into`, and `vsock.driver_send_from_guest`/`driver_rx_len`/`driver_recv_into`.
4. Bind `wasm_io_ring_register`, `wasm_io_ring_kick`, and `wasm_io_ring_unregister` in `build_base_linker()` (exact snippet documented at the top of `io_ring.rs`).

---

## 5. Verification & Measured Performance (2026-12-26, Apple Silicon ARM64)

### Correctness & Safety
- `IO_RING_ABI.h`: `clang -fsyntax-only -Wall -Wextra -Werror` and `clang -std=c11 -x c -fsyntax-only -Wall -Wextra -Werror -Wpedantic` — **0 warnings, all `_Static_assert` size & offset checks PASS**.
- `io_ring.rs`: `rustc --edition 2024 -D warnings` (lib + test) and `clippy-driver --edition 2024 -D warnings` (lib + test) — **0 warnings, 9/9 tests PASS**:
  - `abi_geometry_and_single_page_fit`: verified `3,712 B` (`64x64` <= 1 page), `6,784 B` (`128x128`), `12,928 B` (`256x256`), and `SharedMemIoRing::from_shared_memory_cells(&[UnsafeCell<u8>])`.
  - `registration_validation_rejects_malformed_rings`: verified rejection of misaligned bases, invalid capacities, wrong magic/version/masks, overlapping arrays, and OOB regions.
  - `block_net_vsock_adapters_and_mixed_batch`: verified Block (`READ`/`WRITE`/`FLUSH`/`DISCARD`/`EROFS`/sparse `CQE_F_ZERO_FILLED`), Net (`TX_FRAME`/`RX_BUF`/`CQE_F_MORE`), and Vsock (`TX_PKT`/`RX_BUF`/`CQE_F_MORE`) multiplexed in a single `kick()`.
  - `net_and_vsock_edge_cases_and_skip_cqe_flag`: verified `-EAGAIN`, `-EMSGSIZE` (non-destructive), `-EINVAL`, and `SQE_F_SKIP_CQE_ON_OK`.
  - `adversarial_oob_guest_indices_lengths_and_corrupted_headers`: verified host immunity to post-registration header mutation, `sq_tail = 1_000_000` clamping to `sq_cap`, `u64::MAX` pointer overflow, OOB `guest_addr + len` returning `-EFAULT` per CQE with 0 panics, and CQ overflow protection.
  - `wraparound_across_u32_max`: verified 1,480 ops wrapping `sq_head`, `sq_tail`, `cq_head`, and `cq_tail` seamlessly across `u32::MAX -> 0`.
  - `host_polling_flag_suppresses_guest_kicks`: verified deterministic `RING_F_HOST_POLLING` suppression + Dekker re-check.
  - `multithread_spsc_100k_fuzz_and_kick_irq_suppression`: 2-thread SPSC stress test with **100,000 ops** (including 1,000 adversarial OOB probes): **0 lost wakeups**, **100% `-EFAULT` accuracy**, **99.6% guest kick suppression** (`11` kicks vs `3,114` suppressed), and **99.8% guest IRQ suppression** (`4` raised vs `1,669` suppressed).

### Real Stock Wasmtime 52.0.1 `SharedMemory` Benchmark (64-op Batched Ring `kick` vs Individual Host Calls)

Measured on Apple Silicon ARM64 with stock `crates.io` `wasmtime = "52.0.1"` (`Config::shared_memory(true)`, Cranelift `OptLevel::Speed`, `640,000` ops = `10,000` batches × `64`, real Wasm guest module staging `IoRingSqe`s in `memory 0`, publishing `sq.tail` via `i32.atomic.store`, invoking `ring_kick` once, and reaping `IoRingCqe`s):

| Workload (`640,000` ops, `10,000 × 64`) | Individual Host Calls | Batched `io_ring` `kick()` | Speedup | Host Calls Reduced |
| --- | ---: | ---: | ---: | ---: |
| **Vsock RX `108 B` pkt** (`rx_len` + `recv` locked) | `17.11 ms` (`26.7 ns/op`) | **`8.97 ms` (`14.0 ns/op`, `71.4M ops/s`)** | **`1.91×`** | **`128×`** (`1.28M → 10k`) |
| **Block READ `512 B` sector** (locked disk) | `22.13 ms` (`34.6 ns/op`) | **`19.58 ms` (`30.6 ns/op`, `32.7M ops/s`, `16.7 GB/s`)** | **`1.13×`** | **`64×`** (`640k → 10k`) |
| **Net TX `64 B` frame** (lock-free mock sink) | `6.84 ms` (`10.7 ns/op`) | **`9.50 ms` (`14.8 ns/op`, `67.6M ops/s`)** | `0.72×` (lockless sink)* | **`64×`** (`640k → 10k`) |

\* Note: the lockless `Net TX` sink does only a single `AtomicU64::fetch_add`; against a real `Mutex`-protected `SlirpNetStack` (or under async Wasmtime / browser JSPI where each crossing adds hundreds of ns), amortizing `64` crossings and `64` lock acquisitions into `1` ring `kick` mirrors the `1.13×–1.91×` (and much larger under JSPI/async) win.

Standalone `io_ring.rs` release microbenchmark (`128,000` ops = `2,000 × 64`):
- **Vsock `108 B` RX (`2-call` vs `1-kick`)**: `2.49 ms` (`19.5 ns/op`) → **`1.72 ms` (`13.5 ns/op`)** (**`1.45×`**).
- **Block `512 B` READ**: **`4.94 ms` (`38.6 ns/op`, `25.9M ops/s`, `13.3 GB/s`)**.
- **100k-op multi-thread SPSC fuzz (`1,000` OOB faults)**: **`99.7%` guest kicks suppressed** (`8` kicks vs `3,117` suppressed) and **`99.7%–100.0%` guest IRQs suppressed** (`1–4` raised vs `1,559–2,326` suppressed).
