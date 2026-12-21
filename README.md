# nf-preface

Linux Netfilter kernel module (`nf_preface.ko`) for conservative `NF_INET_POST_ROUTING`
TCP flow observation and optional, opt-in outbound synthetic-packet testing in
isolated environments.

> **Conservative defaults (v0.2.1+):** `nf_preface` loads **disabled**
> (`enabled=0`) and defaults to **read-only passive observation**
> (`observe_only=1`). Active packet generation (`observe_only=0`) is disabled
> in default builds (`-EOPNOTSUPP`) unless explicitly compiled with
> `-DNF_PREFACE_EXPERIMENTAL_ACTIVE_TX` for isolated, authorized lab/VM testing.

---

## Design Guarantees vs. Tested Properties vs. Limitations

| Property | Status | Details |
|---|---|---|
| Ordinary SKBs untouched | **Verified (code + Linux 6.12 VM)** | Headers are read via read-only `skb_header_pointer()`; ordinary SKBs are never modified, linearized, or stolen. IPv4/IPv6 SHA-256 TCP integrity verified in CI VM. |
| Normal Netfilter policy enforcement | **Verified (code + Linux 6.12 VM)** | Every ordinary packet returns `NF_ACCEPT`. Verified `nftables` `postrouting` drop at `INT_MAX` priority and `masquerade` NAT coexistence in CI VM. Active inbound `SYN+ACK` injection (v0.2.2+) defers synthetic packets via a bounded per-CPU softirq `hrtimer` without stealing `SYN+ACK`. |
| Unrelated flow & conntrack isolation | **Guaranteed by code** | `ct->mark` is never modified in passive mode or on non-TCP, private/non-unicast, wrong-`oif`, or unconfirmed flows. |
| Parameter validation & range safety | **Verified (unit + KUnit + VM)** | Load-time and runtime `module_param_cb` validators reject invalid `preset`, `ttl`, `repeat`, `ct_mark_bit`, `oif`, and active mode (`observe_only=0`) in default builds. |
| Address classification & TCP bounds | **Verified (141 host + 4 KUnit tests)** | Boundary tests cover RFC 1918, CGNAT, loopback, link-local, ULA, multicast, TEST-NET-1/2/3, and malformed TCP `doff`/truncated packets. |
| Memory safety, locking & concurrency | **Verified in Linux 6.12 VM (CI)** | Zero KASAN, UBSAN, lockdep, `DEBUG_PREEMPT`, `kmemleak`, or `nf_preface` KCSAN errors across integration, concurrent config/traffic stress, and 10 load/unload cycles. |
| Hardware offloads (TSO/GSO/GRO/TX-csum) | **Design property (bare-metal NIC test pending)** | Ordinary SKBs are not linearized or mutated. Validate on target physical NICs with `ethtool -k` and `scripts/benchmark.sh`. |
| Netfilter flowtable coexistence | **Assumption (unverified)** | Hook runs on `POST_ROUTING`; explicit `nft flow offload` regression testing is still pending. |
| Performance overhead | **Measured in Linux 6.12 VM (bare-metal pending)** | Isolated `veth` KVM benchmark: `71.247 Gbps` unloaded (no conntrack) vs `63.838 Gbps` loaded-disabled (conntrack active via `nf_ct_netns_get`) vs `63.623 Gbps` passive observation (~0.3% delta over loaded-disabled). See [docs/benchmarks.md](docs/benchmarks.md). |
| Active packet generation (`observe_only=0`) | **Disabled in default builds (`-EOPNOTSUPP`)** | Unverified at runtime; requires explicit compile-time `-DNF_PREFACE_EXPERIMENTAL_ACTIVE_TX` opt-in for isolated lab use. If a valid-checksum synthetic packet reaches a peer within `ttl` hops, it will corrupt the TCP stream. |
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
VER="0.2.2"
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
