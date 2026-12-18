#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# Reproducible benchmark harness comparing:
#   1. Module not loaded
#   2. Module loaded, disabled (enabled=0)
#   3. Module loaded, passive observation (enabled=1, observe_only=1)
#
# Run inside an isolated Linux test environment with an iperf3 server reachable
# at TARGET_HOST (e.g. a dedicated VM or lab veth/netns peer).

set -euo pipefail

TARGET_HOST="${TARGET_HOST:?Set TARGET_HOST to the iperf3 server IP}"
TARGET_PORT="${TARGET_PORT:-5201}"
DURATION="${DURATION:-10}"
ITERS="${ITERS:-5}"
STREAMS="${STREAMS:-4}"
MODULE_PATH="${MODULE_PATH:-./nf_preface.ko}"
IFACE="${IFACE:-}"
OUT_DIR="${OUT_DIR:-./bench-results-$(date +%Y%m%d-%H%M%S)}"

if [[ "$(id -u)" -ne 0 ]]; then
	echo "ERROR: Root privileges required to load/unload nf_preface.ko." >&2
	exit 1
fi

for bin in iperf3 ss nstat; do
	command -v "$bin" >/dev/null 2>&1 || { echo "ERROR: missing $bin" >&2; exit 1; }
done

mkdir -p "$OUT_DIR"

{
	echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
	echo "kernel: $(uname -a)"
	echo "cpu: $(lscpu 2>/dev/null | awk -F: '/Model name/ {print $2; exit}' | xargs || true)"
	echo "target: ${TARGET_HOST}:${TARGET_PORT}"
	echo "duration_s: ${DURATION}"
	echo "iterations: ${ITERS}"
	echo "streams: ${STREAMS}"
	if [[ -n "$IFACE" ]] && command -v ethtool >/dev/null 2>&1; then
		echo "--- ethtool -k ${IFACE} ---"
		ethtool -k "$IFACE" 2>/dev/null || true
	fi
} > "${OUT_DIR}/environment.txt"

run_case() {
	local name="$1"
	local dir="${OUT_DIR}/${name}"
	mkdir -p "$dir"

	echo "=== Running benchmark case: ${name} (${ITERS} iterations x ${DURATION}s) ==="
	for i in $(seq 1 "$ITERS"); do
		nstat -r >/dev/null 2>&1 || true
		if command -v mpstat >/dev/null 2>&1; then
			mpstat -P ALL 1 "$DURATION" > "${dir}/mpstat_${i}.txt" 2>&1 &
			MPSTAT_PID=$!
		else
			MPSTAT_PID=""
		fi

		iperf3 -c "$TARGET_HOST" -p "$TARGET_PORT" -t "$DURATION" -P "$STREAMS" \
			--json > "${dir}/iperf3_${i}.json"

		[[ -n "$MPSTAT_PID" ]] && wait "$MPSTAT_PID" || true
		nstat > "${dir}/nstat_${i}.txt" 2>&1 || true
		ss -s > "${dir}/ss_${i}.txt" 2>&1 || true
		if [[ -r /proc/nf_preface/stats ]]; then
			cat /proc/nf_preface/stats > "${dir}/nf_preface_stats_${i}.txt"
		fi
	done
}

rmmod nf_preface 2>/dev/null || true
run_case "01_unloaded"

insmod "$MODULE_PATH" enabled=0 observe_only=1
run_case "02_loaded_disabled"

echo 1 > /sys/module/nf_preface/parameters/enabled
run_case "03_passive_observe"

rmmod nf_preface

echo "Benchmark data saved under: ${OUT_DIR}"
echo "Summarize sender Gbps across runs with jq:"
echo "  jq '.end.sum_sent.bits_per_second / 1e9' ${OUT_DIR}/*/iperf3_*.json"
