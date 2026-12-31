# Architecture

## Hook Placement and Scope

`nf_preface` registers `NF_INET_POST_ROUTING` hooks in the initial network
namespace (`init_net`) at priority `NF_IP_PRI_LAST - 1` (and
`NF_IP6_PRI_LAST - 1` when `CONFIG_IPV6` is enabled).

- **Ordinary packet verdict**: Every ordinary packet returns `NF_ACCEPT`.
  Downstream hooks (including `NF_IP_PRI_CONNTRACK_CONFIRM`,
  `NF_IP_PRI_SELINUX_LAST`, and `nftables`/`iptables` chains at `INT_MAX`)
  always execute normally, and `ip_output()`/`ip6_output()` receive unaltered
  transmission status codes.
- **Read-only inspection**: Network and transport headers are read through
  `skb_header_pointer()` using explicit L3/L4 offsets (`nh_off + iph->ihl * 4`
  for IPv4 and `nh_off + sizeof(struct ipv6hdr)` for IPv6). This avoids
  mutating or linearizing non-linear SKBs and works accurately on forwarded
  packets where `skb_transport_offset(skb)` may not point past the IP header.
- **Active synthetic packet path (opt-in, `observe_only=0`)**:
  - Applies only to established outbound TCP data segments (`ACK` set, no
    `SYN`/`FIN`/`RST`, non-zero TCP payload).
  - Allocates a new `sk_buff` (`GFP_ATOMIC`) with device-aware headroom
    (`max(LL_RESERVED_SPACE(dev), LL_MAX_HEADER)`) and tailroom
    (`dev->needed_tailroom`).
  - Obtains a refcounted `dst_entry` via `skb_dst_copy()` + `skb_dst_force()`
    so `SKB_DST_NOREF` routes are safely promoted under RCU.
  - Skips IPsec/XFRM (`dst_xfrm() != NULL`) and packets exceeding `dst_mtu()`.
  - Marks the synthetic SKB `IP_CT_UNTRACKED` and transmits via
    `dst_output(state->net, NULL, skb)` so `POST_ROUTING` policies apply while
    preventing hook recursion and NAT double-translation.

## Synchronization and Memory Model

| Shared Resource | Writer Synchronization | Reader Synchronization | Reclamation / Notes |
|---|---|---|---|
| Runtime parameters (`enabled`, `observe_only`, `ttl`, etc.) | Serialized by `config_mutex`; stored with `WRITE_ONCE()` in `__read_mostly` globals and mirrored to `static_key` jump labels for hot-path booleans | Lockless `static_branch_*()` / `READ_ONCE()` in hooks and `/proc` | Prevents KCSAN data races, avoids false sharing with control-plane locks, and eliminates data-cache loads for hot-path feature toggles. |
| Load-time parameters (`oif`, `preset`, `ct_mark_bit`, `ct_done_mask`) | Validated once in `nf_preface_init()`; `oif_ifindex` cached via `register_netdevice_notifier()` when `oif` is set | Plain read / `READ_ONCE(oif_ifindex)` (integer compare instead of `strncmp()`) | `0444` sysfs attributes. |
| `active_payload` (`__rcu`) | Serialized by `payload_write_mutex`; published via `rcu_assign_pointer()` | Packet hooks: `rcu_read_lock()` + `rcu_dereference()`. `/proc` read: `payload_write_mutex` + `GFP_KERNEL` copy | Previous payloads freed via `kfree_rcu()`. Exit path clears pointer under mutex and runs `synchronize_rcu()` + `rcu_barrier()`. |
| `pcpu_stats` | `get_cpu_ptr()` + `u64_stats_update_begin_irqsave()` | `/proc/nf_preface/stats`: `u64_stats_fetch_begin()` / `u64_stats_fetch_retry()` | Tear-free 64-bit counters on 32-bit architectures; zero-overhead no-op sync on 64-bit; `CONFIG_DEBUG_PREEMPT`-safe. |
| `ct->mark` bit | Atomic `try_cmpxchg()` + `nf_conntrack_event_cache(IPCT_MARK, ct)` | `READ_ONCE(ct->mark)` | Touched **only** in active mode on eligible external flows: confirmed TCP, or UDP from its first packet when `udp_stun=1`. Never modified in passive mode. |

## Module Lifecycle

1. **Init (`nf_preface_init`)**:
   - Validates all load-time parameters before allocating resources.
   - Initializes per-CPU `u64_stats_sync` structures across all possible CPUs.
   - Allocates initial RCU payload using `struct_size()`.
   - Registers a `netdevice` notifier to cache `oif_ifindex` if `oif` is set.
   - Creates `/proc/nf_preface/{stats,payload}` (if `CONFIG_PROC_FS`).
   - Synchronizes `static_key` jump labels and lazily registers IPv4/IPv6
     Netfilter hooks and `nf_ct_netns_get()` conntrack references **only** when
     `enabled=1` and the corresponding address family is enabled (zero hook or
     conntrack overhead when loaded with the default `enabled=0`).
   - Rolls back all prior steps cleanly if any step fails.
2. **Runtime enable/disable (`param_set_enabled`, `param_set_enable_ipv4/6`)**:
   - Under `config_mutex`, registers `nf_ct_netns_get()` + Netfilter hooks on
     enable, and unregisters hooks -> `synchronize_net()` -> drains deferred
     queues -> releases `nf_ct_netns_put()` on disable.
3. **Exit (`nf_preface_exit`)**:
   - Removes `/proc/nf_preface` first (waits for active `/proc` I/O).
   - Under `config_mutex`, clears `module_ready` and `enabled`, unregisters any
     active Netfilter hooks, waits for in-flight hooks via `synchronize_net()`,
     drains deferred queues, and releases any held conntrack netns references.
   - Unregisters the `oif` `netdevice` notifier (if registered).
   - Clears `active_payload`, runs `synchronize_rcu()` + `rcu_barrier()`, and frees the final payload.
