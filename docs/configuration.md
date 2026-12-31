# Configuration, Conntrack Marks, and Observability

## Module Parameters

All runtime-writable parameters validate inputs via `module_param_cb` callbacks
synchronized with `config_mutex` and `WRITE_ONCE()`/`READ_ONCE()`. Invalid
values are rejected with `-EINVAL` or `-EOPNOTSUPP` without altering active
state.

| Parameter | Default | Runtime Writable | Validation / Semantics |
|---|---|:---:|---|
| `enabled` | `0` (`false`) | Yes (`0644`) | Master enable switch. `0` = no Netfilter hooks or conntrack references are registered. |
| `observe_only` | `1` (`true`) | Yes (`0644`) | `1` = read-only passive observation (no packets sent, no `ct->mark` writes). Setting `0` is rejected with `-EOPNOTSUPP` in default builds unless compiled with `-DNF_PREFACE_EXPERIMENTAL_ACTIVE_TX` (`make ACTIVE_TX=1`). |
| `auto_mode` | `1` (`true`) | Yes (`0644`) | `1` = match established conntrack TCP flows (and, with `udp_stun=1`, UDP flows from their first packet) automatically; `0` = match only packets with `skb->mark == fwmark`. |
| `inbound_synack` | `0` (`false`) | Yes (`0644`) | `1` = passively count inbound TCP `SYN+ACK` packets when `observe_only=1`, or schedule a deferred post-`SYN+ACK` synthetic packet (`seq = synack.seq + 1`) when `observe_only=0`. |
| `synack_delay_us` | `1000` | Yes (`0644`) | Delay in microseconds (`0..10000`) before sending an active inbound `SYN+ACK` decoy via per-CPU softirq `hrtimer` (`0` = transmit immediately via `dst_output()`). |
| `skip_private` | `1` (`true`) | Yes (`0644`) | `1` = skip RFC 1918, CGNAT (`100.64.0.0/10`), link-local, ULA, documentation (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `3fff::/20`), benchmarking, discard, and local NAT64 destinations. Note: loopback, unspecified, multicast, and broadcast are **always** skipped even when `skip_private=0`. |
| `enable_ipv4` | `1` (`true`) | Yes (`0644`) | Enable IPv4 `POST_ROUTING` hook processing. |
| `enable_ipv6` | `1` if `CONFIG_IPV6` else `0` | Yes (`0644`) | Enable IPv6 `POST_ROUTING` hook processing. Setting `1` on an IPv4-only kernel is rejected with `-EOPNOTSUPP`. |
| `ttl` | `3` | Yes (`0644`) | Synthetic TCP packet IPv4 TTL / IPv6 Hop Limit (`0..255`; `0` = inherit original packet TTL/Hop Limit). Values `> 255` rejected with `-EINVAL`. |
| `bad_csum` | `0` (`false`) | Yes (`0644`) | `1` = XOR `0x1234` into synthetic packet TCP checksum (`CHECKSUM_NONE`). |
| `bad_seq` | `0` (`false`) | Yes (`0644`) | `1` = subtract `10000` from synthetic TCP `seq` (`seq + len < RCV.NXT`), safely discarded by RFC 793 endpoints even with normal TTL (`ttl=0`) and valid TCP checksum. |
| `ts_paws` | `0` (`false`) | Yes (`0644`) | `1` = when the triggering TCP packet carries RFC 7323 Timestamps, append a 12-byte Timestamp option to the synthetic TCP packet with `TSval = orig_tsval - 600000` for PAWS discard at endpoints. |
| `udp_stun` | `0` (`false`) | Yes (`0644`) | `1` = observe eligible external UDP packets (`observe_only=1`) or inject a once-per-flow 20-byte RFC 5389 STUN Binding Request decoy (`observe_only=0`, `ACTIVE_TX=1`) ahead of the real UDP packet. |
| `udp_ttl` | `3` | Yes (`0644`) | Synthetic UDP STUN packet IPv4 TTL / IPv6 Hop Limit (`0..255`; `0` = inherit). Separate from TCP `ttl` so TCP can run `bad_seq=1 ttl=0` while UDP keeps low TTL. |
| `udp_port` | `0` | Yes (`0644`) | Optional UDP port filter for `udp_stun` (`0..65535`; `0` = all UDP ports, `1..65535` = match `sport == udp_port \|\| dport == udp_port`). |
| `repeat` | `1` | Yes (`0644`) | Synthetic packet copies per flow in active mode (`1..4`). Values `< 1` or `> 4` rejected with `-EINVAL`. |
| `fwmark` | `0x50520001` | Yes (`0644`) | Required `skb->mark` when `auto_mode=0`. Accepts decimal or `0x` hex. |
| `oif` | `""` | Load-time (`0444`) | Optional egress interface name allowlist. Validated with `dev_valid_name()`; `"lo"` is rejected with `-EINVAL`. Empty matches all non-loopback devices. |
| `preset` | `"ssh"` | Load-time (`0444`) | Initial payload preset: `"ssh"`, `"h2c"`, or `"ftls"` (TLS 1.3 ClientHello with SNI `speedtest.net`). Unknown values rejected with `-EINVAL`. |
| `ct_mark_bit` | `30` | Load-time (`0444`) | Bit index (`0..31`) reserved in `ct->mark` (`1 << ct_mark_bit`) in active mode. Values `> 31` rejected with `-EINVAL`. |

## Conntrack Mark Ownership (`ct->mark`)

- **Passive mode (`observe_only=1`)**: `nf_preface` **never writes** `ct->mark`.
- **Active mode (`observe_only=0`)**: `nf_preface` claims a single bit
  `ct_done_mask = BIT(ct_mark_bit)` (default bit 30 = `0x40000000`) atomically
  via `try_cmpxchg()` on eligible external flows only: confirmed TCP flows, and
  UDP flows from their first packet when `udp_stun=1`.
- **Unrelated flows**: Non-TCP (unless `udp_stun=1` for UDP), private/non-unicast, loopback, and non-matching
  `oif` flows never have `ct->mark` modified.
- **Coexistence with `nftables` / `iptables`**:
  - Reserve `ct_mark_bit` exclusively for `nf_preface`.
  - Any `nftables` or `iptables` rule that modifies `ct mark` MUST preserve
    this bit using a mask, e.g.:
    - `nftables`: `ct mark set ct mark | 0x00000001` (not `ct mark set 1`)
    - `iptables`: `-j CONNMARK --set-xmark 0x1/0x3fffffff`
  - Unmasked writes from firewall rules can race with or clear `ct_done_mask`.
- **Module reload persistence**: `ct->mark` bits live in `nf_conntrack` entries,
  not in `nf_preface`. Reloading `nf_preface` with the same `ct_mark_bit`
  preserves already-marked flows; reloading with a different `ct_mark_bit`
  leaves old bits untouched and treats existing flows as unmarked on the new bit.
- **Runtime config changes on existing flows**:
  - Changing `ttl`, `bad_csum`, `repeat`, or `/proc/nf_preface/payload` affects
    only future unmarked flows (not flows already marked with `ct_done_mask`).
  - Switching `enabled=0` immediately stops all processing for both new and
    existing flows.

## `/proc/nf_preface/payload`

- Mode `0600` (root-only), enforces `CAP_NET_ADMIN` on both read and write.
- Accepts **arbitrary opaque bytes** (`1..1400` bytes); no protocol parser or
  grammar validation is performed in the kernel.
- Updates use RCU (`kfree_rcu`) without stopping packet processing.

## `/proc/nf_preface/stats`

Mode `0444` (read-only). Displays effective configuration followed by monotonic
per-CPU counters (accumulated since module load; reset only when the module is
unloaded and reloaded):

| Field | Unit | Meaning |
|---|---|---|
| `observed_v4_out_packets` | packets | Eligible outbound IPv4 TCP data packets observed (`observe_only=1`). |
| `observed_v4_in_synack_packets` | packets | Eligible inbound IPv4 `SYN+ACK` packets observed (`observe_only=1`, `inbound_synack=1`). |
| `observed_v4_udp_packets` | packets | Eligible external IPv4 UDP packets observed (`observe_only=1`, `udp_stun=1`). |
| `observed_v6_out_packets` | packets | Eligible outbound IPv6 TCP data packets observed (`observe_only=1`). |
| `observed_v6_in_synack_packets` | packets | Eligible inbound IPv6 `SYN+ACK` packets observed (`observe_only=1`, `inbound_synack=1`). |
| `observed_v6_udp_packets` | packets | Eligible external IPv6 UDP packets observed (`observe_only=1`, `udp_stun=1`). |
| `inject_v4_out_attempts` | flow attempts | Outbound IPv4 flows where active injection was attempted after claiming the flow. |
| `inject_v4_out_success` | flows | Outbound IPv4 flows where synthetic packet transmission returned `NET_XMIT_SUCCESS` or `NET_XMIT_CN`. |
| `inject_v4_in_synack_attempts` | flow attempts | Inbound IPv4 `SYN+ACK` flows where active injection was attempted (`inbound_synack=1`). |
| `inject_v4_in_synack_success` | flows | Inbound IPv4 `SYN+ACK` flows where synthetic packet transmission succeeded. |
| `inject_v4_udp_attempts` | flow attempts | External IPv4 UDP flows where STUN decoy injection was attempted (`udp_stun=1`). |
| `inject_v4_udp_success` | flows | External IPv4 UDP flows where STUN decoy transmission succeeded. |
| `inject_v6_out_attempts` | flow attempts | Outbound IPv6 flows where active injection was attempted after claiming the flow. |
| `inject_v6_out_success` | flows | Outbound IPv6 flows where synthetic packet transmission returned `NET_XMIT_SUCCESS` or `NET_XMIT_CN`. |
| `inject_v6_in_synack_attempts` | flow attempts | Inbound IPv6 `SYN+ACK` flows where active injection was attempted (`inbound_synack=1`). |
| `inject_v6_in_synack_success` | flows | Inbound IPv6 `SYN+ACK` flows where synthetic packet transmission succeeded. |
| `inject_v6_udp_attempts` | flow attempts | External IPv6 UDP flows where STUN decoy injection was attempted (`udp_stun=1`). |
| `inject_v6_udp_success` | flows | External IPv6 UDP flows where STUN decoy transmission succeeded. |
| `decoy_packets_sent` | packets | Total synthetic packets successfully transmitted (scales with `repeat`). |
| `deferred_queue_drops` | packets | Deferred inbound `SYN+ACK` decoys dropped because the per-CPU queue reached its 64-skb cap. |
| `skipped_done_packets` | packets | Packets exited early in active mode because `ct->mark` already had `ct_done_mask` set. |
| `skipped_private_packets` | packets | Packets skipped due to non-unicast or private destination address. |
| `skipped_oif_packets` | packets | Packets skipped due to loopback or non-matching `oif`. |
| `skipped_unsupported_packets` | packets | Packets skipped due to fragments, IPv6 extension headers, XFRM/IPsec, MTU limit, unconfirmed conntrack, or malformed headers. |
| `alloc_errors` | errors | `alloc_skb()` / `skb_copy()` / `skb_dst_force()` failures. |
| `tx_errors` | errors | `dst_output()` failures (e.g., firewall drop `-EPERM` or qdisc `NET_XMIT_DROP`). |

### Exporting to Prometheus Textfile Collector / `vmagent`

Because `/proc/nf_preface/stats` uses consistent `snake_case: value` lines, a
cron/systemd timer can export metrics with zero kernel dependencies:

```bash
awk -F': *' '
  /^(observed_|inject_|decoy_|skipped_|alloc_|tx_)/ {
    printf "# TYPE nf_preface_%s_total counter\nnf_preface_%s_total %s\n", $1, $1, $2
  }
  /^(enabled|observe_only|auto_mode|inbound_synack|skip_private|enable_ipv4|enable_ipv6|ttl|bad_csum|repeat|payload_bytes):/ {
    printf "# TYPE nf_preface_config_%s gauge\nnf_preface_config_%s %s\n", $1, $1, $2
  }
' /proc/nf_preface/stats > /var/lib/node_exporter/textfile_collector/nf_preface.prom.$$ \
  && mv /var/lib/node_exporter/textfile_collector/nf_preface.prom.$$ \
        /var/lib/node_exporter/textfile_collector/nf_preface.prom
```
