#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# Reproducible benchmark harness comparing:
#   1. Module not loaded
#   2. Module loaded, disabled (enabled=0)
#   3. Module loaded, passive observation (enabled=1, observe_only=1)
#
# Usage:
#   External iperf3 server:
#     sudo TARGET_HOST=10.200.2.2 ./scripts/benchmark.sh
#   Self-contained isolated veth netns inside a VM:
#     sudo SELF_TEST_NETNS=1 ./scripts/benchmark.sh

set -euo pipefail

SELF_TEST_NETNS="${SELF_TEST_NETNS:-0}"
TARGET_HOST="${TARGET_HOST:-}"
TARGET_PORT="${TARGET_PORT:-5201}"
DURATION="${DURATION:-10}"
ITERS="${ITERS:-5}"
STREAMS="${STREAMS:-4}"
MODULE_PATH="${MODULE_PATH:-./nf_preface.ko}"
IFACE="${IFACE:-}"
OUT_DIR="${OUT_DIR:-./bench-results-$(date +%Y%m%d-%H%M%S)}"

NS_CLIENT="nfp_bench_c"
NS_SERVER="nfp_bench_s"
IPERF_SRV_PID=""

if [[ "$(id -u)" -ne 0 ]]; then
	echo "ERROR: Root privileges required to load/unload nf_preface.ko." >&2
	exit 1
fi

if [[ "$SELF_TEST_NETNS" != "1" && -z "$TARGET_HOST" ]]; then
	echo "ERROR: Set TARGET_HOST=<ip> or SELF_TEST_NETNS=1" >&2
	exit 1
fi

for bin in iperf3 ss; do
	command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: missing $bin" >&2; exit 1; }
done

cleanup() {
	set +e
	if [[ -n "$IPERF_SRV_PID" ]]; then
		kill "$IPERF_SRV_PID" 2>/dev/null || true
	fi
	if [[ "$SELF_TEST_NETNS" == "1" ]]; then
		ip netns del "$NS_CLIENT" 2>/dev/null || true
		ip netns del "$NS_SERVER" 2>/dev/null || true
		ip link del veth_bc_r 2>/dev/null || true
		ip link del veth_bs_r 2>/dev/null || true
	fi
	rmmod nf_preface 2>/dev/null || true
}
trap cleanup EXIT

if [[ "$SELF_TEST_NETNS" == "1" ]]; then
	modprobe nf_conntrack 2>/dev/null || true
	sysctl -qw net.ipv4.ip_forward=1
	ip netns add "$NS_CLIENT"
	ip netns add "$NS_SERVER"
	ip link add veth_bc type veth peer name veth_bc_r
	ip link set veth_bc netns "$NS_CLIENT"
	ip link set veth_bc_r up
	ip addr add 10.201.1.1/24 dev veth_bc_r
	ip -n "$NS_CLIENT" link set lo up
	ip -n "$NS_CLIENT" link set veth_bc up
	ip -n "$NS_CLIENT" addr add 10.201.1.2/24 dev veth_bc
	ip -n "$NS_CLIENT" route add default via 10.201.1.1

	ip link add veth_bs type veth peer name veth_bs_r
	ip link set veth_bs netns "$NS_SERVER"
	ip link set veth_bs_r up
	ip addr add 10.201.2.1/24 dev veth_bs_r
	ip -n "$NS_SERVER" link set lo up
	ip -n "$NS_SERVER" link set veth_bs up
	ip -n "$NS_SERVER" addr add 10.201.2.2/24 dev veth_bs
	ip -n "$NS_SERVER" route add default via 10.201.2.1

	TARGET_HOST="10.201.2.2"
	IFACE="veth_bs_r"
	ip netns exec "$NS_SERVER" iperf3 -s -p "$TARGET_PORT" >/dev/null 2>&1 &
	IPERF_SRV_PID=$!
	sleep 0.5
fi

mkdir -p "$OUT_DIR"

{
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "kernel: $(uname -a)"
	echo "cpu: $(lscpu 2>/dev/null | awk -F: '/Model name/ {print $2; exit}' | xargs || true)"
	echo "topology: $([[ "$SELF_TEST_NETNS" == "1" ]] && echo "isolated-veth-netns" || echo "external-target")"
	echo "target: ${TARGET_HOST}:${TARGET_PORT}"
	echo "duration_s: ${DURATION}"
	echo "iterations: ${ITERS}"
	echo "streams: ${STREAMS}"
	if [[ -n "$IFACE" ]] && command -v ethtool >/dev/null 2>&1; then
		echo "--- ethtool -k ${IFACE} ---"
		ethtool -k "$IFACE" 2>/dev/null || true
	fi
} > "${OUT_DIR}/environment.txt"

run_iperf() {
	if [[ "$SELF_TEST_NETNS" == "1" ]]; then
		ip netns exec "$NS_CLIENT" iperf3 "$@"
	else
		iperf3 "$@"
	fi
}

run_case() {
	local name="$1"
	local dir="${OUT_DIR}/${name}"
	mkdir -p "$dir"

	echo "=== Running benchmark case: ${name} (${ITERS} iterations x ${DURATION}s) ==="
	for i in $(seq 1 "$ITERS"); do
		if command -v nstat >/dev/null 2>&1; then
			nstat -r >/dev/null 2>&1 || true
		fi
		if command -v mpstat >/dev/null 2>&1; then
			mpstat -P ALL 1 "$DURATION" > "${dir}/mpstat_${i}.txt" 2>&1 &
			MPSTAT_PID=$!
		else
			MPSTAT_PID=""
		fi

		run_iperf -c "$TARGET_HOST" -p "$TARGET_PORT" -t "$DURATION" -P "$STREAMS" \
			--json > "${dir}/iperf3_${i}.json"

		if [[ -n "$MPSTAT_PID" ]]; then
			wait "$MPSTAT_PID" || true
		fi
		if command -v nstat >/dev/null 2>&1; then
			nstat > "${dir}/nstat_${i}.txt" 2>&1 || true
		fi
		ss -s > "${dir}/ss_${i}.txt" 2>&1 || true
		if [[ -r /proc/nf_preface/stats ]]; then
			cat /proc/nf_preface/stats > "${dir}/nf_preface_stats_${i}.txt"
		fi
	done
}

rmmod nf_preface 2>/dev/null || true
run_case "01_unloaded"

insmod "$MODULE_PATH" enabled=0 observe_only=1 skip_private=0
run_case "02_loaded_disabled"

echo 1 > /sys/module/nf_preface/parameters/enabled
run_case "03_passive_observe"

rmmod nf_preface

echo "=== Benchmark Summary (Gbps) ==="
python3 - "$OUT_DIR" <<'PY'
import glob, json, os, statistics, sys
root = sys.argv[1]
for case in ["01_unloaded", "02_loaded_disabled", "03_passive_observe"]:
    vals = []
    for p in sorted(glob.glob(os.path.join(root, case, "iperf3_*.json"))):
        with open(p) as f:
            d = json.load(f)
        bps = d.get("end", {}).get("sum_sent", {}).get("bits_per_second")
        if bps is not None:
            vals.append(bps / 1e9)
    if vals:
        med = statistics.median(vals)
        mn, mx = min(vals), max(vals)
        print(f"{case:20s} median={med:.3f} Gbps (min={mn:.3f}, max={mx:.3f}, n={len(vals)})")
PY
echo "Benchmark artifacts saved under: ${OUT_DIR}"
