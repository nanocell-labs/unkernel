<!-- SPDX-License-Identifier: GPL-2.0-only -->
<!-- Copyright (C) 2026 Nanocell Labs -->

# `kwnet` 64 KiB TX TSO/GSO + `NETIF_F_HW_CSUM` Kernel Patch

This document audits `unkernel/kernel/patches/linux/wasm-kwnet-an-Ethernet-device-backed-by-the-JavaScri.patch` (`drivers/net/kwnet.c`) and provides an exact, minimal, `git am`-ready Linux 7.4 kernel patch enabling `NETIF_F_TSO | NETIF_F_GSO | NETIF_F_SG | NETIF_F_HW_CSUM` with `tso_max_size` / `gso_max_size` clamped to `65535` bytes to match `KWNET_MAX_FRAME` (`ETH_HLEN + 65535 = 65549 B`) and Nanocell's `MAX_PACKET_BYTES` (`65560 B`).

---

## 1. Audit of `drivers/net/kwnet.c`

Audited file: `unkernel/kernel/patches/linux/wasm-kwnet-an-Ethernet-device-backed-by-the-JavaScri.patch` (read-only).

### What `kwnet.c` already does right
- **Bounce buffer (`drivers/net/kwnet.c`, lines 44 & 207):**
  - `#define KWNET_MAX_FRAME (ETH_HLEN + 65535)` (`65,549` bytes).
  - `priv->bounce = kvmalloc(KWNET_MAX_FRAME, GFP_KERNEL);` allocates a 64 KiB linearisation buffer for `NETIF_F_SG` scatter-gather TSO `sk_buff`s.
- **Single-call TX linearisation (`kwnet_send()`, lines 101–120):**
  - Drops frames with `skb->len > KWNET_MAX_FRAME`.
  - Linearises nonlinear (`NETIF_F_SG`) `sk_buff`s into `priv->bounce` via `skb_copy_bits(skb, 0, priv->bounce, skb->len)` and delivers the entire super-frame to the host in a single `wasm_driver_net_send(data, skb->len)` import call.
- **RX checksum offload + GRO (`kwnet_poll()`, lines 79–83):**
  - Marks all RX `sk_buff`s `CHECKSUM_UNNECESSARY` and delivers full 64 KiB LRO frames straight into `napi_gro_receive()`.

### Gaps found in `kwnet_init()` (lines 213–217)
1. **Unclamped `tso_max_size` / `gso_max_size` (`65536` default vs `KWNET_MAX_FRAME = ETH_HLEN + 65535`):**
   - `alloc_etherdev()` initializes `dev->tso_max_size`, `dev->gso_max_size`, and `dev->gso_ipv4_max_size` to `GSO_LEGACY_MAX_SIZE` (`65536`).
   - When Linux TCP produces a full-size `65536`-byte IPv4 TSO `sk_buff` (`skb->len = ETH_HLEN + 65536 = 65550`), `kwnet_send()` hits `skb->len > KWNET_MAX_FRAME (65549)` and silently drops the super-frame (`dev->stats.tx_dropped++`), triggering TCP retransmission stalls.
   - Calling `netif_set_tso_max_size(dev, 65535)` in `kwnet_init()` updates `dev->tso_max_size`, `dev->gso_max_size`, and `dev->gso_ipv4_max_size` to `65535` in one call (`net/core/dev.c`), guaranteeing every IPv4 TSO/GSO super-frame fits inside `KWNET_MAX_FRAME` (`65549 B`) and Nanocell's `MAX_PACKET_BYTES` (`65560 B`) with zero drops.
2. **Explicit `NETIF_F_GSO` feature flag:**
   - `kwnet_init()` currently sets `dev->hw_features = NETIF_F_SG | NETIF_F_HW_CSUM | NETIF_F_TSO;` without `NETIF_F_GSO`.
   - Adding `NETIF_F_GSO` alongside `NETIF_F_TSO | NETIF_F_SG | NETIF_F_HW_CSUM` advertises the complete TX segmentation & checksum offload feature set in both `dev->hw_features` and `dev->features` (and makes it cleanly inspectable/toggleable via `ethtool -k eth0`).

---

## 2. Host/Guest Wire Contract (`kwnet.c` <-> `nanocell-os/src/wasm_os/net.rs`)

| Property | Guest `kwnet.c` | Host `SlirpNetStack` (`net.rs`) |
| --- | --- | --- |
| Max TX frame | `KWNET_MAX_FRAME = 14 + 65535 = 65549 B` | `TX_TSO_MAX_FRAME_LEN = 14 + 65535 = 65549 B` (`<= MAX_PACKET_BYTES = 65560 B`) |
| Max TSO/GSO size | `netif_set_tso_max_size(dev, 65535)` (`tso_max_size = gso_max_size = gso_ipv4_max_size = 65535`) | Accepts IPv4 `total_len <= 65535` OR `total_len == 0` GSO marker (`payload = frame.len() - 14 - ihl - tcp_hl`) |
| TX checksum offload | `NETIF_F_HW_CSUM` (`CHECKSUM_PARTIAL` pseudo-header sum in `th->check`) | O(1) `CHECKSUM_PARTIAL` / zero fast-path on normal frames; skips full-payload TCP checksum on TSO/GSO super-frames; rejects corrupted normal frames |
| TX scatter-gather | `NETIF_F_SG` linearised into `priv->bounce`, 1 `wasm_driver_net_send` per 64 KiB | Advances `rcv_nxt` by full 64 KiB payload in 1 shot and streams 64 KiB straight into async Tokio `TcpStream` in 1 write |
| Security / policy | Standard IPv4/TCP headers preserved | Strict bounds/IHL/TCP-offset checks + TLS SNI / HTTP `Host:` sniffing before first upstream byte |

---

## 3. Minimal `git am`-Ready Kernel Patch

Apply on branch `kw-arm64-user` in `vendor/src/linux-wasm-kernel`, then export via `kernel/build.sh patches` (or fold as a fixup into `wasm-kwnet-an-Ethernet-device-backed-by-the-JavaScri.patch`):

```diff
From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001
From: Nanocell Networking <dev@nanocell.ai>
Date: Sat, 26 Dec 2026 07:15:00 +0000
Subject: [PATCH] wasm: kwnet: enable explicit GSO and clamp TSO/GSO max size to 65535

alloc_etherdev() initializes dev->tso_max_size, dev->gso_max_size, and
dev->gso_ipv4_max_size to GSO_LEGACY_MAX_SIZE (65536), which allows a
full-size IPv4 TSO skb to reach ETH_HLEN + 65536 (65550 bytes) and be
dropped by KWNET_MAX_FRAME (ETH_HLEN + 65535 = 65549 bytes) in
kwnet_send().

Advertise NETIF_F_TSO | NETIF_F_GSO | NETIF_F_SG | NETIF_F_HW_CSUM in
hw_features/features and call netif_set_tso_max_size(dev, 65535) so
tso_max_size, gso_max_size, and gso_ipv4_max_size all fit cleanly inside
KWNET_MAX_FRAME and the host's 65560-byte wasm_driver_net_send limit.
---
 drivers/net/kwnet.c | 4 +++-
 1 file changed, 3 insertions(+), 1 deletion(-)

diff --git a/drivers/net/kwnet.c b/drivers/net/kwnet.c
--- a/drivers/net/kwnet.c
+++ b/drivers/net/kwnet.c
@@ -211,8 +211,10 @@ static int __init kwnet_init(void)
 	}
 
 	dev->netdev_ops = &kwnet_ops;
-	dev->hw_features = NETIF_F_SG | NETIF_F_HW_CSUM | NETIF_F_TSO;
+	dev->hw_features = NETIF_F_TSO | NETIF_F_GSO | NETIF_F_SG |
+			   NETIF_F_HW_CSUM;
 	dev->features = dev->hw_features | NETIF_F_RXCSUM;
+	netif_set_tso_max_size(dev, 65535);
 	dev->max_mtu = 65535 - ETH_HLEN - 4;
 	dev->mtu = clamp_t(unsigned int, mtu, ETH_MIN_MTU, dev->max_mtu);
 	if (is_valid_ether_addr(mac))
-- 
2.47.0
```

---

## 4. Verification Checklist (for Kernel Integration)

1. Apply the patch on `kw-arm64-user` in `vendor/src/linux-wasm-kernel` with `git am` (or squash as a fixup into the `wasm: kwnet` commit) and run `kernel/build.sh patches` + `kernel/build.sh kernel`.
2. Inside the guest, confirm offloads and TSO/GSO caps:
   ```sh
   ethtool -k eth0 | grep -E 'tx-checksumming|scatter-gather|tcp-segmentation-offload|generic-segmentation-offload'
   cat /sys/class/net/eth0/gso_max_size /sys/class/net/eth0/tso_max_size
   # Expected: 65535 and 65535; tx_dropped stays 0 under sustained bulk upload.
   ```
3. Verify `ip -s link show eth0` reports `0` `TX dropped` during a 64 MiB+ TCP upload (`curl -T` / `iperf3`) while `tx_packets` is ~44–45x lower than with `ethtool -K eth0 tso off gso off`.
