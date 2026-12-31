# Changelog

All notable changes to `nf-preface` are documented in this file.

## [0.4.0] - 2026-12-31

### Performance
- Netfilter hooks and `nf_conntrack` references are now registered only while
  `enabled=1` and the address family is enabled. Loading the module with the
  default `enabled=0` no longer activates connection tracking in `init_net`.
- Hot-path booleans (`observe_only`, `auto_mode`, `skip_private`,
  `inbound_synack`, `udp_stun`) use static keys, and runtime parameters are
  `__read_mostly`.
- `oif` is matched by an ifindex cached through a netdevice notifier, which
  follows interface renames, instead of a per-packet string compare.

### Changed
- Writing `enabled`, `enable_ipv4` or `enable_ipv6` can now return an error if
  hook or conntrack registration fails; the previous value is then kept.

### Fixed
- `udp_stun` in auto mode now handles a UDP flow from its first packet. It used to
  wait until conntrack had seen a reply, so a client's opening packets went out
  with no decoy ahead of them. With `udp_port=0` this now includes short flows
  such as DNS queries, which previously never qualified.

### Fixed (`ACTIVE_TX=1`)
- The deferred queue no longer takes its lock with preemption disabled, which is
  invalid on `PREEMPT_RT` kernels, where that lock can sleep.
- Module unload (and init rollback) now calls `synchronize_net()` between
  unregistering hooks and draining the deferred queues. Previously a hook still
  running on another CPU could arm a timer after the drain, which then fired
  into freed module memory.
- Deferred `SYN+ACK` decoys can no longer be stranded when enqueued while the
  timer callback is finishing: timer state is tracked under the queue lock, and
  the timer is pinned to its queue's CPU.
- The deferred timer rearms for the next packet's exact deadline instead of
  waking early and rearming repeatedly.

### Tests
- Added an unload-under-traffic integration test for `ACTIVE_TX=1`.
- Added integration tests for lazy hook registration, `oif` across interface
  renames, and concurrent parameter toggles under traffic.
- The KCSAN log filter ignores frames below an interrupt boundary, so races in
  unrelated interrupt handlers (device or timer) no longer fail the suite.
- Added integration tests for the first packet of UDP flows (IPv4 and IPv6).

### CI
- Added a `PREEMPT_RT` debug kernel (lockdep, UBSAN, atomic-sleep checks).
- Added Linux 7.3 to the kernel matrix.

## [0.3.0] - 2026-12-21

### TCP Fooling, Fake TLS Preset & STUN UDP Decoy (`ACTIVE_TX=1`)
- **Non-TTL TCP fooling (`bad_seq`, `ts_paws`)**:
  - Added runtime-writable `bad_seq` (`0644`, default `false`) to offset
    synthetic TCP `seq` behind `RCV.NXT` (`-10000`) so RFC 793 endpoints
    silently discard decoys even at normal TTL (`ttl=0`) with valid TCP
    checksums.
  - Added runtime-writable `ts_paws` (`0644`, default `false`) to inspect
    original TCP options read-only via `skb_header_pointer()` and attach a
    stale RFC 7323 Timestamp (`TSval - 600000`) for PAWS discard when peers
    negotiate TCP timestamps.
- **Fake TLS preset (`preset=ftls`)**:
  - Added `"ftls"` load-time preset containing a valid TLS 1.3 `ClientHello`
    with SNI `speedtest.net` (117 bytes).
- **Opt-in STUN UDP decoy (`udp_stun`, `udp_ttl`, `udp_port`)**:
  - Added opt-in `udp_stun` (`0644`, default `false`) for read-only UDP
    observation (`observe_only=1`) and once-per-flow 20-byte RFC 5389 STUN
    Binding Request decoy injection (`observe_only=0`, `ACTIVE_TX=1`) on
    confirmed external IPv4/IPv6 UDP flows, with dedicated `udp_ttl` (`0..255`,
    default `3`) and optional `udp_port` filter (`0..65535`, default `0`).
  - Added `observed_v4/v6_udp_packets` and `inject_v4/v6_udp_attempts/success`
    per-CPU counters in `/proc/nf_preface/stats`.

## [0.2.2] - 2026-12-21

### Hardening & Verification Fixes
- **Strict compile-time isolation**: compiled out all experimental active TX
  functions, per-CPU deferred queues, spinlocks, and `hrtimer` setup/teardown
  from standard builds (included only when built with `ACTIVE_TX=1`).
- **Safe disable & unload semantics**: rechecked `enabled`, `observe_only`,
  `inbound_synack`, `enable_ipv4/6`, and `dst->obsolete` inside
  `nf_preface_deferred_cb()` and `enqueue_deferred_decoy()`; immediately cancel
  and purge pending deferred queues on runtime disable (`enabled=0`,
  `observe_only=1`, `inbound_synack=0`, `enable_ipv4/6=0`) guarded by
  `deferred_ready`; armed timers on `!hrtimer_active(&q->timer)`; ordered
  `nf_preface_init()` `err_cleanup` so hooks unregister and deferred queues
  drain before `nf_ct_netns_put()`.
- **CI & release engineering**:
  - Replaced `KBUILD_MODPOST_WARN=1` in header-only matrix jobs with object
    builds + strict `scripts/check_exports.py` symbol-export verification.
  - Expanded kernel matrix to Linux `6.6.166`, `6.12.123` (x86_64 GCC/Clang,
    IPv4-only, and `arm64` cross-compile), `6.18.70`, and `7.0` for both
    standard and `ACTIVE_TX=1` builds.
  - Fixed firewall test false-positive in `tests/integration/run_integration.sh`
    (live TCP listener + `TimeoutError` + `nft` counter assertion + restored
    connectivity check) and added `ACTIVE_TX=1` runtime + disable-stops-TX tests
    across standard VM, KASAN/kmemleak, and KCSAN debug kernels.
  - Pinned all CI actions/tools (`actions/checkout` v7.0.1, `upload-artifact`
    v7.0.2, `actionlint` 1.7.7 SHA-256, `checkpatch.pl` v6.12 SHA,
    `virtme-ng==1.42`) and gated `release.yml` on full `ci.yml` via
    `workflow_call`.

### Active Inbound `SYN+ACK` Support (Non-Stealing Deferred TX, `ACTIVE_TX=1`)
- **Deferred post-`SYN+ACK` injection**: enabled opt-in `inbound_synack=1` in
  active mode (`observe_only=0`, requires `-DNF_PREFACE_EXPERIMENTAL_ACTIVE_TX` /
  `ACTIVE_TX=1`) using a bounded per-CPU softirq `hrtimer` queue (`64` skbs/CPU
  cap, `HRTIMER_MODE_REL_SOFT`, default `synack_delay_us=1000`). The real
  `SYN+ACK` always returns `NF_ACCEPT` untouched with zero `NF_STOLEN` packet
  stealing.
- **New parameter & counters**: added runtime-tunable `synack_delay_us`
  (`0..10000` µs, default `1000`), `inject_v4_in_synack_attempts/success`,
  `inject_v6_in_synack_attempts/success`, and `deferred_queue_drops` in
  `/proc/nf_preface/stats`.
- **Linux 6.13+ / 7.0 portability**: added Kbuild feature detection for
  `hrtimer_setup()` (`NF_PREFACE_HAVE_HRTIMER_SETUP`) and `ACTIVE_TX=1` build
  switch in `Kbuild`.
- **Clean unload**: added `drain_deferred_queues()` to cancel all per-CPU
  hrtimers and purge queued skbs after hook unregistration on exit and init
  rollback.

## [0.2.1] - 2026-12-18

### Safety & Correctness (P0)
- **Conservative defaults**: changed `enabled` default from `true` to `false`,
  added `observe_only` defaulting to `true`, and changed `inbound_synack`
  default from `true` to `false`.
- **Netfilter policy integrity**: removed direct `state->okfn()` invocation and
  `NF_STOLEN` verdict on ordinary `SYN+ACK` packets so downstream `POST_ROUTING`
  hooks (conntrack confirmation, firewall policy, SELinux) are never bypassed.
  `inbound_synack=1` is now restricted to passive observation (`observe_only=1`)
  and rejected with `-EOPNOTSUPP` in active mode.
- **Policy-respecting synthetic egress**: switched active outbound synthetic
  transmission from `state->okfn()` to `dst_output(state->net, NULL, skb)` with
  `IP_CT_UNTRACKED` so `POST_ROUTING` policies apply without hook recursion.
- **Read-only SKB parsing**: replaced `pskb_may_pull()` and `skb_transport_offset()`
  with read-only `skb_header_pointer()` and explicit `nh_off + iph->ihl * 4`
  (IPv4) / `nh_off + sizeof(struct ipv6hdr)` (IPv6) offset computation, fixing
  forwarded packets and validating IPv4 `ihl >= 5` and TCP `doff` bounds.
- **Safe `dst_entry` handling**: replaced raw `dst_clone()` with
  `skb_dst_copy()` + `skb_dst_force()`, avoiding `SKB_DST_NOREF` refcount bugs;
  conservatively skip XFRM/IPsec and oversized-MTU destinations.
- **Conntrack isolation**: stopped mutating `ct->mark` in passive mode or on
  unrelated flows (non-TCP, private/non-unicast, wrong `oif`, unconfirmed
  conntrack entries). Switched `cmpxchg` to `try_cmpxchg` with
  `nf_conntrack_event_cache(IPCT_MARK, ct)`.
- **Strict parameter validation**: added KCSAN-safe `READ_ONCE`/`WRITE_ONCE`
  `module_param_cb` callbacks; reject unknown `preset` values, out-of-range
  `ttl` (`> 255`), `repeat` (`< 1 || > 4`), `ct_mark_bit` (`> 31`), invalid
  `oif` (including `"lo"`), `enable_ipv6=1` without `CONFIG_IPV6`, and
  `observe_only=0` with `inbound_synack=1`.
- **Management hardening**: restricted `/proc/nf_preface/payload` to mode `0600`
  and `CAP_NET_ADMIN`, eliminated double allocation on write and `GFP_ATOMIC`
  on read, and fixed init rollback ordering on `/proc` or hook failures.

### Kernel Engineering & Portability (P1)
- Converted per-CPU counters to `u64_stats_sync` / `u64_stats_t` with
  `get_cpu_ptr()` for tear-free 32-bit safety and `CONFIG_DEBUG_PREEMPT`
  cleanliness.
- Added compile-time guards for `CONFIG_NETFILTER`, `CONFIG_NF_CONNTRACK`,
  `CONFIG_NF_CONNTRACK_MARK`, and `CONFIG_IPV6` (IPv4-only builds supported).
- Fixed Sparse `__be16` (`iph->id`) and `__sum16` (`th->check`) type warnings,
  switched flexible-array allocation to `struct_size()`, removed unused
  `<linux/version.h>`, and rate-limited runtime log messages.

### Observability, Testing, Build & Docs (P1/P2)
- Expanded `/proc/nf_preface/stats` to expose all effective configuration fields
  and separate observation, attempt, success, skip, allocation-error, and
  TX-error counters.
- Separated pure classification and validation helpers into `nf_preface_logic.h`
  with KUnit (`tests/kunit/`) and standalone host unit tests (`tests/unit/`).
- Added standalone `Kbuild`, target-kernel `KVER` support in `Makefile`, synced
  `dkms.conf`, integration test scripts, benchmark harness, GitHub Actions CI
  and release workflows, `SECURITY.md`, and technical documentation under
  `docs/`.

## [0.2.0] - 2026-12-17
- Added inbound post-SYN+ACK decoy injection for IPv4 and IPv6.

## [0.1.0] - 2026-12-17
- Initial Netfilter single-packet TCP preface injector module.
