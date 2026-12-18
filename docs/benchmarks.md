# Benchmarking Methodology

Previous documentation claimed ~1–2 ns per-packet overhead without reproducible
measurements. That claim has been removed. All performance evaluations for
`nf-preface` must be measured empirically on target hardware using
`scripts/benchmark.sh`.

## Comparison Matrix

Every benchmark run compares three states on the exact same topology, kernel,
NIC offload settings, and `iperf3` workload:

1. **`01_unloaded`**: `nf_preface.ko` not loaded (baseline).
2. **`02_loaded_disabled`**: `nf_preface.ko` loaded with `enabled=0`.
3. **`03_passive_observe`**: `nf_preface.ko` loaded with `enabled=1 observe_only=1`.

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

_No v0.2.1 benchmark measurements have been executed yet (development host is
macOS without a Linux kernel environment). Populate this section only with
measured results from reproducible runs._
