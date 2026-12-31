# Benchmarking Methodology

Previous documentation claimed ~1–2 ns per-packet overhead without reproducible
measurements. That claim has been removed. All performance evaluations for
`nf-preface` must be measured empirically on target hardware using
`scripts/benchmark.sh`.

## Comparison Matrix

Every benchmark run compares three states on the exact same topology, kernel,
NIC offload settings, and `iperf3` workload:

1. **`01_unloaded`**: `nf_preface.ko` not loaded (baseline).
2. **`02_loaded_disabled`**: `nf_preface.ko` loaded with `enabled=0` (no hooks or
   conntrack references registered).
3. **`03_passive_observe`**: `nf_preface.ko` loaded with `enabled=1 observe_only=1`.
   On a host without other conntrack users, this includes the cost of `nf_conntrack`.

## Required Environment Metadata

When publishing results, report:
- CPU model, core count, frequency governor
- Exact kernel version (`uname -a`) and debug options (ensure KASAN/lockdep are
  disabled for performance runs)
- NIC driver and offload settings (`ethtool -k <iface>`)
- Network topology (physical link vs. VM vs. `veth`)
- Number of iterations (`ITERS >= 5`), test duration (`DURATION >= 10s`), and
  stream count (`STREAMS`)

## Metrics to Collect

- **TCP throughput (Gbps)**: `iperf3 --json` sender/receiver bits per second
  across multiple iterations (median, p95, min/max).
- **CPU & softirq utilization**: `mpstat -P ALL 1` (`%soft`, `%sys`, `%idle`).
- **Kernel networking stats**: `nstat` deltas (packet counts, drops,
  retransmits, checksum errors).
- **TCP socket stats**: `ss -s` / `ss -ti`.
- **CPU profiling (optional)**: `perf stat -a` / `perf record -g` for cycles
  per packet and hook symbol share (`nf_preface_hook4` / `nf_preface_hook6`).
- **Module counters**: `/proc/nf_preface/stats` (confirm zero `alloc_errors`
  and `tx_errors`).

## Running the Harness

On an isolated Linux test host with an `iperf3 -s` server at `TARGET_HOST`:

```bash
sudo TARGET_HOST=10.200.2.2 IFACE=eth0 DURATION=15 ITERS=5 STREAMS=4 \
  ./scripts/benchmark.sh
```

## Recorded Results

### Isolated VM veth, Lazy Hook Registration (commits `0e144f5`, `c0f5a1e`)

- **Environment**: GitHub Actions `ubuntu-24.04` KVM guest (QEMU/virtme-ng, 2 vCPUs, 2 GiB RAM), Linux `6.12.123`, same `veth` topology and command as the baseline below.

| Case | Run `52736838213` Median (Min–Max) | Run `52743725380` Median (Min–Max) | Iterations |
|---|---:|---:|---:|
| `01_unloaded` | 116.709 Gbps (115.902–117.186) | 113.060 Gbps (112.209–114.353) | 3 |
| `02_loaded_disabled` (`enabled=0`) | 114.306 Gbps (111.089–116.718) | 118.145 Gbps (117.199–118.949) | 3 |
| `03_passive_observe` (`enabled=1 observe_only=1 skip_private=0`) | 114.236 Gbps (112.908–115.523) | 114.748 Gbps (114.599–117.148) | 3 |

**Interpretation & Caveats**:
- `02_loaded_disabled` measured 2.1% below `01_unloaded` in one run and 4.5% above it in the other. The module registers no hooks in this state, so these differences indicate run-to-run noise, not overhead.
- `03_passive_observe` stayed within that same noise (-2.1% and +1.5% vs. `01_unloaded`), so these runs cannot resolve the cost of conntrack plus the hook.

### Isolated VM veth Baseline Before Lazy Registration (CI Run `50251980657`, commit `f60d354`)

- **Environment**: GitHub Actions `ubuntu-24.04` KVM guest (QEMU/virtme-ng, 2 vCPUs, 2 GiB RAM), Linux `6.12.10` (`CONFIG_KASAN=n`, `CONFIG_PROVE_LOCKING=n`), isolated `veth` network namespaces (`nfp_bench_c` <-> `init_net` router <-> `nfp_bench_s`)
- **Command**: `SELF_TEST_NETNS=1 DURATION=5 ITERS=3 STREAMS=2 ./scripts/benchmark.sh`

| Case | Run `50251980657` Median (Min–Max) | Run `50254211634` Median (Min–Max) | Iterations |
|---|---:|---:|---:|
| `01_unloaded` | 71.247 Gbps (70.320–73.839) | 123.392 Gbps (121.773–124.598) | 3 |
| `02_loaded_disabled` (`enabled=0`) | 63.838 Gbps (62.980–71.079) | 116.719 Gbps (115.595–117.297) | 3 |
| `03_passive_observe` (`enabled=1 observe_only=1 skip_private=0`) | 63.623 Gbps (63.614–63.979) | 116.207 Gbps (115.886–116.392) | 3 |

**Interpretation & Caveats**:
- Across both runs, `01_unloaded` -> `02_loaded_disabled` drops by ~5–10% because loading this older version called `nf_ct_netns_get()` unconditionally, which activated `nf_conntrack` hooks in `init_net` on a clean VM that had no prior stateful firewall rules. On hosts that already run stateful `nftables`/`iptables`/NAT, `nf_conntrack` is already active in the unloaded baseline.
- Incremental overhead of `03_passive_observe` vs. `02_loaded_disabled` was ~0.34%–0.44% across the two runs (within VM run-to-run variance).
- Absolute throughput differs across CI runs due to underlying shared GitHub Actions runner CPU hardware; compare only within the same run.

### Bare-Metal Linux `7.0.0-43-generic` WAN Test (v0.2.1 standard build, 2026-12-18)

- **Environment**: Bare-metal Ubuntu `x86_64` host running Linux `7.0.0-43-generic`, `oif=bond0`, NIC offloads enabled (`tx-checksumming: on`, `TSO: on`, `GSO: on`, `GRO: on`), `iperf3` client over WAN (`3 x 5s`, 2 streams, upload and `-R` reverse download).
- **Results**:
  - `01_unloaded`: upload median `619.99 Mbps` (`617.41–622.79`), download `-R` median `51.62 Mbps` (`48.71–64.20`)
  - `02_loaded_disabled` (`enabled=0`): upload median `620.20 Mbps` (`455.64–627.98`), download `-R` median `48.31 Mbps` (`47.76–70.63`)
  - `03_passive_observe` (`enabled=1 observe_only=1 inbound_synack=1`): upload median `624.27 Mbps` (`617.40–626.80`), download `-R` median `51.90 Mbps` (`48.48–69.19`), `alloc_errors=0`, `tx_errors=0`, NIC offloads intact.
- **Limitation**: WAN link rate (~620 Mbps) does not saturate CPU; high-rate local 10G+ bare-metal NIC `perf`/`mpstat` overhead profiling remains pending.
