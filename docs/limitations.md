# Known Limitations and Non-Goals

## 1. Active Post-`SYN+ACK` Injection Timing (Deferred Softirq Queue)

In v0.2.0, `inbound_synack=1` transmitted the real `SYN+ACK` directly via
`state->okfn(state->net, state->sk, skb)` and returned `NF_STOLEN` so a
synthetic packet could follow immediately behind it, which bypassed downstream
`POST_ROUTING` hooks.

Since v0.2.1, `state->okfn()` on ordinary packets and `NF_STOLEN` have been
removed. In v0.2.2+, opt-in active `inbound_synack=1` (when compiled with
`ACTIVE_TX=1` / `-DNF_PREFACE_EXPERIMENTAL_ACTIVE_TX`) instead defers the
synthetic `PSH+ACK` via a bounded per-CPU softirq `hrtimer` queue (`64` skbs/CPU
cap, default `synack_delay_us=1000` µs), allowing the real `SYN+ACK` to return
`NF_ACCEPT` untouched through all downstream Netfilter hooks. Under extreme
inbound `SYN+ACK` floods exceeding the per-CPU cap, excess decoys are dropped
(`deferred_queue_drops`) without affecting real `SYN+ACK` delivery.

## 2. Active Mode TCP Stream Corruption Risk

In disabled (`enabled=0`) and passive observation (`observe_only=1`) modes,
`nf_preface` never injects packets and cannot corrupt TCP streams.

In opt-in active mode (`observe_only=0`):
- If `bad_csum=0` and the remote peer is reachable within `ttl` hops (or if
  `ttl=0`), the remote TCP stack will receive a valid-checksum `PSH+ACK`
  segment at the stream's initial sequence number and deliver the synthetic
  payload to the remote application, **corrupting the TCP stream**.
- If `bad_csum=1`, remote hosts or stateful middleboxes may drop the packet,
  increment `TcpInCsumErrors`, log alerts, or reset the connection.
- Active mode is intended strictly for isolated, authorized test environments.

## 3. Unsupported Packet and Routing Configurations

The module conservatively skips (returns `NF_ACCEPT` without injection):
- IPv4 fragmented packets (`ip_is_fragment(iph)`)
- IPv6 packets with extension headers before TCP (`ip6h->nexthdr != IPPROTO_TCP`)
- IPsec / XFRM destinations (`dst_xfrm(dst) != NULL`)
- Synthetic packets whose length (`L3 + 20 + payload_len`) exceeds `dst_mtu(dst)`
- Unconfirmed conntrack entries for TCP (`!nf_ct_is_confirmed(ct)`)
- Non-unicast destinations (unspecified, loopback, multicast, broadcast)
- Malformed IPv4 (`ihl < 5`) or TCP (`doff < 5` or truncated) headers

## 4. Network Namespace Scope

Hooks are registered only in `init_net`. Traffic confined to non-init network
namespaces (without routing through `init_net`) is not visible to `nf_preface`.

## 5. Conntrack Mark Caveats

Active-mode once-per-flow tracking relies on `ct->mark & BIT(ct_mark_bit)`.
External firewall rules that overwrite `ct->mark` without masking out this bit
can cause duplicate tracking or clear the bit. In `auto_mode=0` with untracked
traffic (`ct == NULL`), once-per-flow deduplication cannot use conntrack.

With `udp_stun=1`, a UDP flow is claimed on its first packet, before conntrack
confirms the entry. If that packet is then dropped by a later hook, or two CPUs
send the first packets of the same flow at once, the unconfirmed entry is
discarded with its mark and the flow can receive another decoy. With `udp_port=0`
every external UDP flow qualifies, including single-packet DNS queries; set
`udp_port` to limit this.

## 6. Non-Goals

- Bypassing firewall policies or security hooks.
- Optimizing or validating behavior against third-party ISP traffic classifiers.
- Adding userspace daemons, CMake/Meson build dependencies, or prebuilt
  multi-kernel `.ko` binaries.
