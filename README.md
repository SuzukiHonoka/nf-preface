# nf-preface

Linux Netfilter kernel module (`nf_preface.ko`) for conservative `NF_INET_POST_ROUTING`
TCP flow observation and optional, opt-in outbound synthetic-packet testing in
isolated environments.

> **Conservative defaults (v0.2.1+):** `nf_preface` loads **disabled**
> (`enabled=0`) and defaults to **read-only passive observation**
> (`observe_only=1`). In standard builds, all active packet-generation and
> deferred `hrtimer` code/state is **excluded at compile time** (`observe_only=0`
> returns `-EOPNOTSUPP`). Experimental active mode requires explicitly compiling
> with `make ACTIVE_TX=1` for isolated, authorized lab/VM testing only.

---

## Design Guarantees vs. Verified Properties vs. Limitations

> **Verification scope:** Passive mode (standard build) and experimental
> `ACTIVE_TX=1` builds are verified separately in `.github/workflows/ci.yml`.
> Do not assume properties verified for passive mode apply to experimental
> active packet generation unless explicitly verified on the same commit.

| Property | Status | Details |
|---|---|---|
| Standard build excludes active TX/timers | **Guaranteed by code** | Without `ACTIVE_TX=1`, per-CPU deferred queues, `hrtimer`s, spinlocks, and synthetic SKB TX code are compiled out completely. |
| Ordinary SKBs untouched | **Verified (code + Linux 6.12 VM + Linux 7.0 host)** | Headers are read via read-only `skb_header_pointer()`; ordinary SKBs are never modified, linearized, or stolen. IPv4/IPv6 SHA-256 TCP integrity verified in CI VM. |
| Normal Netfilter policy enforcement | **Verified (code + Linux 6.12 VM)** | Every ordinary packet returns `NF_ACCEPT`. Verified with a live TCP listener against an `nftables` `postrouting` `INT_MAX` `counter drop` rule (asserting `TimeoutError`, `packets > 0`, and restored reachability after rule removal) plus `masquerade` NAT coexistence. |
| Unrelated flow & conntrack isolation | **Guaranteed by code** | `ct->mark` is never modified in passive mode or on private/non-unicast, wrong-`oif`, unconfirmed TCP, or non-TCP flows (except UDP with `udp_stun=1`). |
| Parameter validation & range safety | **Verified (146 host + 4 KUnit + VM)** | Load-time and runtime `module_param_cb` validators reject invalid `preset`, `ttl`, `repeat`, `synack_delay_us`, `ct_mark_bit`, `oif`, and `observe_only=0` in standard builds. |
| Memory safety, locking & concurrency | **CI-verified per build profile** | Standard passive build and `ACTIVE_TX=1` deferred-timer build are each tested in Linux 6.12 KVM VMs under `KASAN+UBSAN+lockdep+kmemleak` and `KCSAN+UBSAN+lockdep`. |
| Hardware offloads (TSO/GSO/GRO/TX-csum) | **Observed intact on Linux 7.0 (`bond0`)** | Verified `tx-checksumming`, `TSO`, `GSO`, `GRO` remain `on` under passive observation on bare-metal Ubuntu Linux `7.0.0-43-generic`; high-rate bare-metal NIC throughput profiling (`perf`/`mpstat`) still pending. |
| Netfilter flowtable coexistence | **Assumption (unverified)** | Hook runs on `POST_ROUTING`; explicit `nft flow offload` regression testing is still pending. |
| Performance overhead | **Measured in Linux 6.12 VM & Linux 7.0 WAN link** | See [docs/benchmarks.md](docs/benchmarks.md) for exact isolated VM (`veth`) and bare-metal WAN `iperf3` measurements. |
| Experimental `ACTIVE_TX=1` (`observe_only=0`) | **Opt-in experimental only** | Compiled out of standard builds. When built with `ACTIVE_TX=1`, disabling `enabled`, `inbound_synack`, `enable_ipv4/6`, or returning to `observe_only=1` cancels/purges pending deferred queues and rechecks flags before TX. Valid-checksum decoys reaching peers within `ttl` hops will corrupt TCP streams. |
| Payload validation | **Arbitrary opaque bytes** | `/proc/nf_preface/payload` (`0600`, `CAP_NET_ADMIN`) stores arbitrary bytes (`1..1400`); no kernel-side protocol grammar validation is performed. |

---

## Quick Start

### Build

Requires Linux kernel headers (`linux-headers-$(uname -r)`), `make`, and GCC or
Clang. See [docs/compatibility.md](docs/compatibility.md) for kernel version
and Kconfig requirements.

```bash
# Build module (default GCC)
make

# Build with extra kernel warnings (W=1)
make check

# Build with Clang/LLVM
make check KBUILD_EXTRA_ARGS="CC=clang"

# Static analysis with Sparse
make sparse

# Run host userspace unit tests for pure logic helpers
make test-unit
```

### Load Safely (Disabled / Passive Observation)

```bash
# Loads disabled (enabled=0, observe_only=1)
sudo insmod ./nf_preface.ko

# Enable read-only passive observation (no packets generated, no ct->mark writes)
echo 1 | sudo tee /sys/module/nf_preface/parameters/enabled

# Optionally observe inbound TCP SYN+ACK packets passively
echo 1 | sudo tee /sys/module/nf_preface/parameters/inbound_synack

# Inspect effective configuration and per-CPU counters
cat /proc/nf_preface/stats

# Disable and unload
echo 0 | sudo tee /sys/module/nf_preface/parameters/enabled
sudo rmmod nf_preface
```

### DKMS Installation

```bash
VER="0.3.0"
sudo mkdir -p "/usr/src/nf-preface-${VER}"
sudo cp Makefile Kbuild dkms.conf nf_preface.c nf_preface_logic.h "/usr/src/nf-preface-${VER}/"
sudo dkms add -m nf-preface -v "${VER}"
sudo dkms build -m nf-preface -v "${VER}"
sudo dkms install -m nf-preface -v "${VER}"
```

On Secure Boot systems, sign the built module with an enrolled MOK key (see
[SECURITY.md](SECURITY.md)).

---

## Repository Layout

```text
nf-preface/
├── .github/workflows/    # CI (style, GCC/Clang, Sparse, matrix, DKMS, VM) & source release
├── docs/                 # Architecture, compatibility, configuration, limitations, benchmarks
├── scripts/              # Reproducible benchmark harness
├── tests/
│   ├── kunit/            # Linux KUnit test module
│   ├── unit/             # Standalone host C11 unit tests
│   └── integration/      # Isolated VM regression test suite
├── Kbuild                # Out-of-tree Kbuild definition
├── Makefile              # Build, check, sparse, checkpatch, unit test, and install targets
├── dkms.conf             # DKMS packaging metadata
├── nf_preface.c          # Kernel module implementation
├── nf_preface_logic.h    # Pure testable classification and validation helpers
├── CHANGELOG.md
├── LICENSE               # GNU General Public License v2.0
└── SECURITY.md
```

---

## Documentation

- [Architecture & Concurrency](docs/architecture.md)
- [Kernel Compatibility & Requirements](docs/compatibility.md)
- [Configuration, Conntrack Marks & Observability](docs/configuration.md)
- [Known Limitations & Non-Goals](docs/limitations.md)
- [Benchmarking Methodology](docs/benchmarks.md)
- [Security Policy](SECURITY.md)

---

## License

GNU General Public License v2.0 — see [LICENSE](LICENSE).
