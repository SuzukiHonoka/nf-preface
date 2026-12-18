# nf-preface

Linux Netfilter kernel module (`nf_preface.ko`) for conservative `NF_INET_POST_ROUTING`
TCP flow observation and optional, opt-in outbound synthetic-packet testing in
isolated environments.

> **Conservative defaults (v0.2.1+):** `nf_preface` loads **disabled**
> (`enabled=0`) and defaults to **read-only passive observation**
> (`observe_only=1`). It does not modify traffic or conntrack state until
> explicitly enabled and configured. Active synthetic packet generation
> (`observe_only=0`) should only be tested in isolated, authorized lab/VM
> environments.

---

## Design Guarantees vs. Tested Properties vs. Limitations

| Property | Status | Details |
|---|---|---|
| Ordinary SKBs untouched | **Guaranteed by code** | Headers are read via read-only `skb_header_pointer()`; ordinary SKBs are never modified, linearized, or stolen. |
| Normal Netfilter policy enforcement | **Guaranteed by code** | Every ordinary packet returns `NF_ACCEPT`. Opt-in synthetic packets use `dst_output()` with `IP_CT_UNTRACKED`, so `POST_ROUTING` firewall/SELinux hooks apply. Active post-`SYN+ACK` injection (`state->okfn()` + `NF_STOLEN`) was removed. |
| Unrelated flow & conntrack isolation | **Guaranteed by code** | `ct->mark` is never modified in passive mode or on non-TCP, private/non-unicast, wrong-`oif`, or unconfirmed flows. |
| Parameter validation & range safety | **Tested (unit tests)** | Load-time and runtime `module_param_cb` validators reject invalid `preset`, `ttl`, `repeat`, `ct_mark_bit`, `oif`, and unsupported mode combinations. |
| Address classification & TCP bounds | **Tested (141 host assertions)** | Boundary tests cover RFC 1918, CGNAT, loopback, link-local, ULA, multicast, TEST-NET-1/2/3, and malformed TCP `doff`/truncated packets. |
| Hardware offloads (TSO/GSO/GRO/TX-csum) | **Design property (VM/NIC test pending)** | Ordinary SKBs are not linearized or mutated; opt-in synthetic packets use `CHECKSUM_NONE`. Validate on target NICs with `ethtool -k` and `scripts/benchmark.sh`. |
| Netfilter flowtable coexistence | **Assumption (VM test pending)** | Hook runs on early packets before flowtable offload; verify on target kernels with `nft flow offload`. |
| Performance overhead | **Unmeasured on v0.2.1** | No nanosecond claim is made without measurements. Run `scripts/benchmark.sh` on target hardware. See [docs/benchmarks.md](docs/benchmarks.md). |
| Active-mode TCP stream safety | **Conditional limitation** | Original TCP segments are untouched, **but** in active mode (`observe_only=0`), if a synthetic packet with valid checksum (`bad_csum=0`) reaches the peer (path ≤ `ttl` hops or `ttl=0`), the peer will accept the synthetic bytes and corrupt the TCP stream. |
| Payload validation | **Arbitrary opaque bytes** | `/proc/nf_preface/payload` stores arbitrary bytes (`1..1400`); the kernel module performs no protocol grammar validation. |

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
VER="0.2.1"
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
