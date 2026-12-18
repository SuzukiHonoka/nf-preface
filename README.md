# nf-preface

Lightweight Linux Netfilter kernel module (`nf_preface.ko`) that injects a single low-TTL (or optional bad-checksum) decoy TCP `PSH+ACK` packet carrying a whitelisted protocol preface (`SSH-2.0` banner or HTTP/2 `h2c` preface) on external internet TCP connections — covering **both outbound and accepted inbound flows**:

- **Outbound flows** (`IP_CT_ESTABLISHED`): injects the decoy immediately *before* the first outgoing payload packet (same `seq`/`ack`).
- **Inbound flows** (`IP_CT_ESTABLISHED_REPLY`, `inbound_synack=1`): injects the decoy (`seq = synack.seq + 1`) immediately *after* the outgoing `SYN+ACK`, so the decoy reaches the ISP DPI box before the remote client's first payload packet (`TLS ClientHello`) arrives.

Unlike dual-ended relays (`preface-relay`), `nf-preface` is **single-sided** — it works transparently against any unmodified remote TCP/TLS client or server with **zero peer changes**.

---

## How It Works

```
[Outbound TCP Flow: Local -> Remote]
   1. SYN / SYN-ACK / ACK      ──► untouched
   2. First outgoing data pkt  ──► nf_preface (POST_ROUTING, priority LAST-1)
        ├─ Decoy PSH+ACK (same seq/ack, TTL=3, "SSH-2.0-OpenSSH_9.6\r\n")
        │     └─► classified by ISP DPI at Hop 2–3, then dropped by TTL expiry
        └─ Real PSH+ACK (original skb, untouched, full TSO/GSO/TX-csum offload)
              └─► reaches remote server cleanly with zero corruption
   3. All subsequent packets   ──► 1-branch fast-path exit via ct->mark bit

[Inbound TCP Flow: Remote -> Local Server / Relay]
   1. Incoming SYN             ──► untouched
   2. Outgoing SYN+ACK         ──► nf_preface (POST_ROUTING, priority LAST-1)
        ├─ Real SYN+ACK (original skb, untouched)
        │     └─► travels to remote client
        └─ Decoy PSH+ACK (seq = synack.seq + 1, TTL=3, "SSH-2.0-OpenSSH_9.6\r\n")
              └─► reaches ISP DPI at Hop 2–3 BEFORE remote client sends ClientHello,
                  then dropped cleanly by TTL expiry before reaching remote client
   3. All subsequent packets   ──► 1-branch fast-path exit via ct->mark bit
```

---

## Performance, Offloads, Internal Traffic & Checksums

### 1. Performance Impact
- **Negligible (~1–2 ns per steady-state packet, zero allocations on the hot path).**
- Every handled flow (both external flows after their 1st payload packet *and* skipped internal/private/non-WAN flows) is marked with a single atomic bit in `ct->mark` (default bit 30 = `0x40000000`).
- Every subsequent packet on that connection hits a single predicted branch (`ct->mark & ct_done_mask`) and immediately returns `NF_ACCEPT` without reading L3/L4 headers, taking any locks, or allocating memory.
- Payload reads use lockless **RCU**; counters use lockless **per-CPU variables**.

### 2. Hardware & Netfilter Offloads
- **NIC Hardware Offloads (TSO / GSO / GRO / TX Checksum Offload): 100% preserved.**
  - `nf_preface` **never modifies, linearizes, or segments the real `sk_buff` (`oskb`)**. Real packets return `NF_ACCEPT` untouched with `CHECKSUM_PARTIAL` and GSO/TSO intact.
  - Only the single tiny (~61-byte) decoy packet per connection is software-checksummed (`CHECKSUM_NONE`) so the NIC does not overwrite an intentional bad checksum when `bad_csum=1`.
- **Netfilter Flowtable Offload (`nft flow offload` / Software & Hardware Flow Offloading): 100% compatible.**
  - Because `nf_preface` injects on the very first outgoing payload packet *before* `flowtable` offload takes over bulk packets, you can keep `nft flow offload` enabled — once offloaded, subsequent packets bypass Netfilter hooks completely at wire speed.

### 3. Internal / LAN Traffic Passthrough
- Enabled by default (`skip_private=1`): all internal destinations are automatically skipped and fast-marked so they never incur decoy injection:
  - **IPv4 bypassed:** `0.0.0.0/8`, `10.0.0.0/8` (RFC 1918 / WireGuard), `100.64.0.0/10` (CGNAT / Tailscale), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local), `172.16.0.0/12` (Docker / RFC 1918), `192.168.0.0/16` (LAN), `192.0.0.0/24`, `192.0.2.0/24`, `198.18.0.0/15`, `224.0.0.0/3` (multicast/reserved).
  - **IPv6 bypassed:** `::/128`, `::1/128`, `::ffff:0:0/96`, `fc00::/7` (ULA: `fc00::/8`, `fd00::/8`), `fe80::/10` (link-local), `fec0::/10`, `ff00::/8` (multicast), `2001:db8::/32`.
- **Optional strict WAN interface filter (`oif=eth0`):** restricts injection strictly to packets egressing a specific WAN-facing interface, bypassing `lo`, `docker0`, `br-*`, `wg0`, `tailscale0`, `tun0`, etc.

### 4. Does It Cause Checksum Errors?
- **Default mode (`ttl=3`, `bad_csum=0`): NO checksum errors anywhere.**
  - Both the decoy packet and all real packets have 100% valid IP and TCP checksums. The decoy expires cleanly via IP TTL / IPv6 Hop Limit inside the ISP network right after passing the DPI box.
- **Optional bad-checksum mode (`bad_csum=1`, `ttl=0` or `ttl=3`):**
  - Real packets still have **zero** checksum errors.
  - The single decoy packet intentionally flips bits in its TCP checksum (`^ 0x1234`). If `ttl=0` (full TTL=64), the decoy reaches the remote host and is silently discarded by its TCP stack (incrementing `TcpInCsumErrors` by 1 per connection — harmless to the real stream).
  - Combining `ttl=3 bad_csum=1` drops the decoy at Hop 3 for normal internet destinations (so remote servers never see a bad checksum) while also protecting destinations ≤ 3 hops away from ever accepting the decoy payload.

---

## Build & Install

Requires Linux kernel headers (`linux-headers-$(uname -r)`), `make`, and `gcc`. Tested on Linux 7.0 (`7.0.0-43-generic`).

```bash
make
```

### Load (Recommended for a host 1 hop behind a home router)

```bash
# Default: auto_mode=1, skip_private=1, preset=ssh, ttl=3, bad_csum=0
sudo insmod ./nf_preface.ko oif=eth0 ttl=3
```

### Load on the Router Itself (1 hop closer to ISP)

```bash
sudo insmod ./nf_preface.ko oif=pppoe-wan ttl=2
```

### DKMS Install (Survives Kernel Upgrades)

```bash
sudo cp -r . /usr/src/nf-preface-0.2.0
sudo dkms add -m nf-preface -v 0.2.0
sudo dkms build -m nf-preface -v 0.2.0
sudo dkms install -m nf-preface -v 0.2.0

# Optional: load automatically at boot
echo "nf_preface" | sudo tee /etc/modules-load.d/nf_preface.conf
echo "options nf_preface oif=eth0 ttl=3" | sudo tee /etc/modprobe.d/nf_preface.conf
```

---

## Parameters & Runtime Control

| Parameter | Default | Runtime Writable | Description |
|---|---|:---:|---|
| `enabled` | `1` | Yes | Master on/off switch |
| `auto_mode` | `1` | Yes | `1` = auto-inject on external TCP flows; `0` = only inject when `skb->mark == fwmark` |
| `inbound_synack` | `1` | Yes | `1` = inject post-`SYN+ACK` decoy (`seq+1`) on accepted inbound external TCP flows |
| `skip_private` | `1` | Yes | Automatically bypass all private/LAN/loopback/CGNAT/ULA/multicast traffic |
| `oif` | `""` | Load-time | Optional egress interface allowlist (e.g. `oif=eth0`) |
| `ttl` | `3` | Yes | Decoy IPv4 TTL / IPv6 Hop Limit (`0` = keep original TTL) |
| `bad_csum` | `0` | Yes | `1` = corrupt decoy TCP checksum (`^ 0x1234`) |
| `repeat` | `1` | Yes | Decoy copies per flow (`1..4`) |
| `preset` | `"ssh"` | Load-time | Initial payload: `"ssh"` (`SSH-2.0-OpenSSH_9.6\r\n`) or `"h2c"` |
| `ct_mark_bit` | `30` | Load-time | Bit in `ct->mark` used for once-per-flow tracking (`0x40000000`) |
| `fwmark` | `0x50520001` | Yes | Packet mark required when `auto_mode=0` |
| `enable_ipv4` | `1` | Yes | Enable IPv4 POST_ROUTING hook |
| `enable_ipv6` | `1` | Yes | Enable IPv6 POST_ROUTING hook |

### Inspect Live Stats & Switch Payload at Runtime

```bash
# View live per-CPU counters and active config
cat /proc/nf_preface/stats

# Toggle bad-checksum mode or TTL live without reloading
echo 1 | sudo tee /sys/module/nf_preface/parameters/bad_csum
echo 4 | sudo tee /sys/module/nf_preface/parameters/ttl

# Replace decoy payload at runtime (RCU-safe, zero downtime)
printf 'SSH-2.0-OpenSSH_9.6\r\n' | sudo tee /proc/nf_preface/payload >/dev/null

# Temporarily disable without unloading
echo 0 | sudo tee /sys/module/nf_preface/parameters/enabled
```

### Explicit `nftables` Mark Mode (`auto_mode=0`)

If you prefer explicit per-IP/per-port selection via `nftables`:

```bash
sudo insmod ./nf_preface.ko auto_mode=0 ttl=3
```

```nft
table inet nf_preface_ctl {
    chain post {
        type filter hook postrouting priority mangle; policy accept;
        oifname "eth0" tcp flags & (syn | ack | fin | rst) == ack ct original packets 2 meta mark set 0x50520001
    }
}
```
