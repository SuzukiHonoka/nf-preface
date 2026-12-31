#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
#
# Isolated VM regression test suite for nf_preface.ko.
# MUST only be executed inside a disposable/isolated Linux VM with root
# privileges. Set NF_PREFACE_ISOLATED_VM=1 to acknowledge.

set -euo pipefail

if [[ "${NF_PREFACE_ISOLATED_VM:-0}" != "1" ]]; then
	echo "ERROR: Refusing to run outside an isolated VM." >&2
	echo "Set NF_PREFACE_ISOLATED_VM=1 inside a disposable Linux VM." >&2
	exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
	echo "ERROR: Must run as root inside the isolated VM." >&2
	exit 1
fi

MODULE_PATH="${MODULE_PATH:-./nf_preface.ko}"
KUNIT_MODULE_PATH="${KUNIT_MODULE_PATH:-./tests/kunit/nf_preface_test.ko}"
EXPECT_ACTIVE_TX="${EXPECT_ACTIVE_TX:-0}"

if [[ ! -f "$MODULE_PATH" ]]; then
	echo "ERROR: Module not found at $MODULE_PATH (run 'make' first)." >&2
	exit 1
fi

NS_CLIENT="nfp_client"
NS_SERVER="nfp_server"
NFT_TABLE="nfp_test_fw"
NFT_NAT_TABLE="nfp_test_nat"
SERVER_PID=""
FW_SERVER_PID=""
CT_HOOKS_BASELINE=0
DMESG_START_LINE="$(dmesg | wc -l)"

log() { printf '[nf-preface-test] %s\n' "$*"; }
fail() { printf '[nf-preface-test] FAIL: %s\n' "$*" >&2; exit 1; }

cleanup() {
	set +e
	if [[ -n "$SERVER_PID" ]]; then
		kill "$SERVER_PID" 2>/dev/null || true
	fi
	if [[ -n "$FW_SERVER_PID" ]]; then
		kill "$FW_SERVER_PID" 2>/dev/null || true
	fi
	nft delete table inet "$NFT_TABLE" 2>/dev/null || true
	nft delete table ip "$NFT_NAT_TABLE" 2>/dev/null || true
	ip netns del "$NS_CLIENT" 2>/dev/null || true
	ip netns del "$NS_SERVER" 2>/dev/null || true
	ip link del veth_c_r 2>/dev/null || true
	ip link del veth_s_r 2>/dev/null || true
	ip link del nfp_wan 2>/dev/null || true
	rmmod nf_preface_test 2>/dev/null || true
	rmmod nf_preface 2>/dev/null || true
}
trap cleanup EXIT

assert_rejected() {
	local desc="$1"
	shift
	if "$@" 2>/dev/null; then
		fail "Expected failure but succeeded: $desc"
	fi
	log "PASS (rejected as expected): $desc"
}

stat_val() {
	awk -v k="${1}:" '$1 == k {print $2}' /proc/nf_preface/stats
}

check_dmesg_clean() {
	local new_logs
	new_logs="$(dmesg | tail -n +"$((DMESG_START_LINE + 1))")"
	python3 - "$new_logs" <<'PY' || fail "Kernel warning or sanitizer splat detected in dmesg"
import re, sys

text = sys.argv[1]
blocks = re.split(r'(?=\[\s*[0-9.]+\]\s*=+\n)', text)

hard_fail_re = re.compile(
    r'KASAN:|UBSAN:|Call Trace:|general protection fault|lockdep|kmemleak|WARNING:|BUG:(?!\s*KCSAN:)',
    re.IGNORECASE,
)
kcsan_re = re.compile(r'BUG:\s*KCSAN:', re.IGNORECASE)
net_scope_re = re.compile(
    r'nf_preface|nf_hook|nf_conntrack|netfilter|sk_buff|skb_|ip_output|ip6_output|tcp_|dst_|u64_stats|hrtimer',
    re.IGNORECASE,
)
irq_boundary_re = re.compile(
    r'\b(?:asm_common_interrupt|common_interrupt|asm_sysvec_\w+|el1h_64_irq)\b',
)
section_reset_re = re.compile(
    r'\b(?:read|write|race)\b.*\bby\s+(?:task|interrupt)\b',
    re.IGNORECASE,
)

def kcsan_in_scope(block: str) -> bool:
    if re.search(r'\bnf_preface\b', block, re.IGNORECASE):
        return True
    active_lines = []
    in_preempted_ctx = False
    for line in block.splitlines():
        if section_reset_re.search(line):
            in_preempted_ctx = False
        if irq_boundary_re.search(line):
            in_preempted_ctx = True
            continue
        if not in_preempted_ctx:
            active_lines.append(line)
    return bool(net_scope_re.search("\n".join(active_lines)))

failures = []
unrelated_kcsan = []

for b in blocks:
    if kcsan_re.search(b):
        if kcsan_in_scope(b):
            failures.append(b)
        else:
            unrelated_kcsan.append(b)
        continue
    if hard_fail_re.search(b):
        failures.append(b)

if unrelated_kcsan:
    for u in unrelated_kcsan:
        first_bug = next((line for line in u.splitlines() if 'BUG: KCSAN:' in line), 'KCSAN report')
        sys.stderr.write(f"[nf-preface-test] NOTE (unrelated upstream KCSAN, not in nf_preface/net): {first_bug}\n")

if failures:
    for f in failures:
        sys.stderr.write(f + "\n")
    sys.exit(1)
PY
	log "PASS: dmesg clean of nf_preface/net KCSAN races and all kernel warnings/sanitizers"
}

check_kmemleak() {
	if [[ -w /sys/kernel/debug/kmemleak ]]; then
		log "Triggering kmemleak scan"
		echo clear > /sys/kernel/debug/kmemleak
		sleep 1
		echo scan > /sys/kernel/debug/kmemleak
		sleep 1
		echo scan > /sys/kernel/debug/kmemleak
		local leaks
		leaks="$(cat /sys/kernel/debug/kmemleak)"
		if grep -q 'nf_preface' <<< "$leaks"; then
			printf '%s\n' "$leaks" >&2
			fail "kmemleak reported leak referencing nf_preface"
		fi
		log "PASS: kmemleak reports zero nf_preface leaks"
	fi
}

run_kunit_if_present() {
	if [[ -f "$KUNIT_MODULE_PATH" ]]; then
		log "Running KUnit module: $KUNIT_MODULE_PATH"
		local before_kunit after_kunit
		before_kunit="$(dmesg | wc -l)"
		insmod "$KUNIT_MODULE_PATH"
		rmmod nf_preface_test
		after_kunit="$(dmesg | tail -n +"$((before_kunit + 1))")"
		printf '%s\n' "$after_kunit" | grep -E 'KTAP|nf_preface|ok |not ok' || true
		if grep -q 'not ok' <<< "$after_kunit"; then
			fail "KUnit reported test failure"
		fi
		if ! grep -q '# nf_preface: pass:' <<< "$after_kunit"; then
			fail "KUnit summary line for nf_preface not found in dmesg"
		fi
		log "PASS: KUnit suite executed cleanly"
	else
		log "SKIP: KUnit module not found at $KUNIT_MODULE_PATH"
	fi
}

setup_topology() {
	log "Setting up isolated client_ns <-> init_net router <-> server_ns topology"
	modprobe nf_conntrack 2>/dev/null || true
	sysctl -qw net.ipv4.ip_forward=1
	sysctl -qw net.ipv6.conf.all.forwarding=1 2>/dev/null || true

	ip netns add "$NS_CLIENT"
	ip netns add "$NS_SERVER"

	ip link add veth_c type veth peer name veth_c_r
	ip link set veth_c netns "$NS_CLIENT"
	ip link set veth_c_r up
	ip addr add 10.200.1.1/24 dev veth_c_r
	ip -6 addr add fd00:200:1::1/64 dev veth_c_r nodad 2>/dev/null || true
	ip -n "$NS_CLIENT" link set lo up
	ip -n "$NS_CLIENT" link set veth_c up
	ip -n "$NS_CLIENT" addr add 10.200.1.2/24 dev veth_c
	ip -n "$NS_CLIENT" -6 addr add fd00:200:1::2/64 dev veth_c nodad 2>/dev/null || true
	ip -n "$NS_CLIENT" route add default via 10.200.1.1
	ip -n "$NS_CLIENT" -6 route add default via fd00:200:1::1 2>/dev/null || true

	ip link add veth_s type veth peer name veth_s_r
	ip link set veth_s netns "$NS_SERVER"
	ip link set veth_s_r up
	ip addr add 10.200.2.1/24 dev veth_s_r
	ip -6 addr add fd00:200:2::1/64 dev veth_s_r nodad 2>/dev/null || true
	ip -n "$NS_SERVER" link set lo up
	ip -n "$NS_SERVER" link set veth_s up
	ip -n "$NS_SERVER" addr add 10.200.2.2/24 dev veth_s
	ip -n "$NS_SERVER" -6 addr add fd00:200:2::2/64 dev veth_s nodad 2>/dev/null || true
	ip -n "$NS_SERVER" route add default via 10.200.2.1
	ip -n "$NS_SERVER" -6 route add default via fd00:200:2::1 2>/dev/null || true
}

verify_tcp_transfer() {
	local family="$1"
	local addr="$2"
	local port="$3"
	local expected_hash got_hash tmp_payload ready_file
	tmp_payload="$(mktemp)"
	ready_file="$(mktemp -u)"
	dd if=/dev/urandom of="$tmp_payload" bs=65536 count=8 status=none
	expected_hash="$(sha256sum "$tmp_payload" | awk '{print $1}')"

	ip netns exec "$NS_SERVER" python3 - "$family" "$addr" "$port" "$ready_file" <<'PY' &
import hashlib, socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[2], int(sys.argv[3])))
s.listen(1)
with open(sys.argv[4], "w") as f:
    f.write("ready\n")
conn, _ = s.accept()
h = hashlib.sha256()
while True:
    data = conn.recv(65536)
    if not data:
        break
    h.update(data)
conn.sendall(h.hexdigest().encode())
conn.close()
s.close()
PY
	SERVER_PID=$!
	local tries=0
	while [[ ! -f "$ready_file" ]]; do
		tries=$((tries + 1))
		if [[ "$tries" -gt 150 ]]; then
			rm -f "$tmp_payload" "$ready_file"
			fail "TCP test server did not become ready (IPv${family} ${addr}:${port})"
		fi
		sleep 0.1
	done

	got_hash="$(ip netns exec "$NS_CLIENT" python3 - "$family" "$addr" "$port" "$tmp_payload" <<'PY'
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
with open(sys.argv[4], "rb") as f:
    payload = f.read()
s = socket.socket(fam, socket.SOCK_STREAM)
s.settimeout(15.0)
s.connect((sys.argv[2], int(sys.argv[3])))
s.sendall(payload)
s.shutdown(socket.SHUT_WR)
resp = s.recv(128).decode().strip()
s.close()
print(resp)
PY
)"
	wait "$SERVER_PID" || true
	SERVER_PID=""
	rm -f "$tmp_payload" "$ready_file"

	if [[ "$got_hash" != "$expected_hash" ]]; then
		fail "TCP integrity mismatch (IPv${family} ${addr}:${port}): expected=${expected_hash} got=${got_hash}"
	fi
	log "PASS: TCP stream integrity verified (IPv${family} ${addr}:${port})"
}

test_parameter_validation() {
	log "Testing load-time parameter rejection"
	assert_rejected "unknown preset" insmod "$MODULE_PATH" preset=bogus
	assert_rejected "ttl > 255" insmod "$MODULE_PATH" ttl=256
	assert_rejected "repeat = 0" insmod "$MODULE_PATH" repeat=0
	assert_rejected "repeat = 5" insmod "$MODULE_PATH" repeat=5
	assert_rejected "synack_delay_us > 10000" insmod "$MODULE_PATH" synack_delay_us=10001
	assert_rejected "ct_mark_bit = 32" insmod "$MODULE_PATH" ct_mark_bit=32
	assert_rejected "oif = lo" insmod "$MODULE_PATH" oif=lo
	if [[ "$EXPECT_ACTIVE_TX" != "1" ]]; then
		assert_rejected "active observe_only=0 in standard build" insmod "$MODULE_PATH" observe_only=0
		assert_rejected "active inbound_synack in standard build" insmod "$MODULE_PATH" observe_only=0 inbound_synack=1
	fi

	log "Loading module with conservative defaults"
	insmod "$MODULE_PATH"
	[[ "$(stat_val enabled)" == "0" ]] || fail "enabled should default to 0"
	[[ "$(stat_val observe_only)" == "1" ]] || fail "observe_only should default to 1"
	[[ "$(stat_val active_tx_compiled)" == "$EXPECT_ACTIVE_TX" ]] || \
		fail "active_tx_compiled expected=${EXPECT_ACTIVE_TX} got=$(stat_val active_tx_compiled)"
	[[ "$(stat_val inbound_synack)" == "0" ]] || fail "inbound_synack should default to 0"

	log "Testing runtime parameter rejection"
	assert_rejected "runtime ttl=999" bash -c 'echo 999 > /sys/module/nf_preface/parameters/ttl'
	assert_rejected "runtime repeat=0" bash -c 'echo 0 > /sys/module/nf_preface/parameters/repeat'
	assert_rejected "runtime repeat=9" bash -c 'echo 9 > /sys/module/nf_preface/parameters/repeat'
	assert_rejected "runtime synack_delay_us=20000" bash -c 'echo 20000 > /sys/module/nf_preface/parameters/synack_delay_us'
	if [[ "$EXPECT_ACTIVE_TX" != "1" ]]; then
		assert_rejected "runtime observe_only=0 in standard build" \
			bash -c 'echo 0 > /sys/module/nf_preface/parameters/observe_only'
	fi

	log "Testing /proc/nf_preface/payload permissions and validation"
	[[ "$(stat -c '%a' /proc/nf_preface/payload)" == "600" ]] || fail "payload proc file must be 0600"
	assert_rejected "oversized payload (1401B single write)" \
		python3 -c 'import os; fd = os.open("/proc/nf_preface/payload", os.O_WRONLY); os.write(fd, b"A" * 1401); os.close(fd)'
	printf 'SSH-2.0-TestBanner\r\n' > /proc/nf_preface/payload
	[[ "$(stat_val payload_bytes)" == "20" ]] || fail "payload_bytes mismatch after update"
}

test_firewall_enforcement_real_listener() {
	if ! command -v nft >/dev/null 2>&1; then
		log "SKIP: nft binary not installed"
		return 0
	fi

	local ready_file
	ready_file="$(mktemp -u)"

	# Start a REAL listening TCP server on 10.200.2.2:19099 so connect() cannot
	# false-pass with ConnectionRefusedError when testing firewall drop rules.
	ip netns exec "$NS_SERVER" python3 - "$ready_file" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.200.2.2", 19099))
s.listen(8)
with open(sys.argv[1], "w") as f:
    f.write("ready\n")
for _ in range(4):
    try:
        conn, _ = s.accept()
        conn.sendall(b"OK")
        conn.close()
    except Exception:
        break
s.close()
PY
	FW_SERVER_PID=$!
	local tries=0
	while [[ ! -f "$ready_file" ]]; do
		tries=$((tries + 1))
		if [[ "$tries" -gt 150 ]]; then
			rm -f "$ready_file"
			fail "Firewall test listener did not become ready"
		fi
		sleep 0.1
	done
	rm -f "$ready_file"

	# 1. Verify listener is genuinely reachable BEFORE drop rule
	ip netns exec "$NS_CLIENT" python3 - <<'PY' || fail "Firewall test listener unreachable before rule"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect(("10.200.2.2", 19099))
assert s.recv(4) == b"OK"
s.close()
PY
	log "PASS: firewall test listener verified reachable before drop rule"

	# 2. Install INT_MAX postrouting counter+drop rule and verify TIMEOUT + counter > 0
	nft add table inet "$NFT_TABLE"
	nft "add chain inet $NFT_TABLE post { type filter hook postrouting priority 2147483647; policy accept; }"
	nft "add rule inet $NFT_TABLE post ip daddr 10.200.2.2 tcp dport 19099 counter drop"

	ip netns exec "$NS_CLIENT" python3 - <<'PY' || fail "Firewall INT_MAX drop rule did not trigger TimeoutError"
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.2)
try:
    s.connect(("10.200.2.2", 19099))
    sys.stderr.write("ERROR: connection succeeded despite INT_MAX drop rule\n")
    sys.exit(1)
except socket.timeout:
    sys.exit(0)
except Exception as e:
    sys.stderr.write(f"ERROR: expected TimeoutError, got {type(e).__name__}: {e}\n")
    sys.exit(1)
finally:
    s.close()
PY

	local drop_pkts
	drop_pkts="$(nft list chain inet "$NFT_TABLE" post | awk '/counter packets/ {for (i=1;i<=NF;i++) if ($i=="packets") print $(i+1)}')"
	[[ "${drop_pkts:-0}" -gt 0 ]] || fail "Expected nft INT_MAX drop rule counter packets > 0, got ${drop_pkts:-0}"
	log "PASS: firewall INT_MAX postrouting drop enforced (TimeoutError + counter packets=${drop_pkts})"

	# 3. Remove rule and verify reachability is restored
	nft delete table inet "$NFT_TABLE"
	ip netns exec "$NS_CLIENT" python3 - <<'PY' || fail "Firewall test listener unreachable after deleting drop rule"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect(("10.200.2.2", 19099))
assert s.recv(4) == b"OK"
s.close()
PY
	kill "$FW_SERVER_PID" 2>/dev/null || true
	wait "$FW_SERVER_PID" 2>/dev/null || true
	FW_SERVER_PID=""
	log "PASS: listener connectivity restored after removing drop rule"
}

test_networking_and_firewall() {
	log "Testing disabled module baseline (IPv4 + IPv6)"
	verify_tcp_transfer 4 10.200.2.2 19001
	verify_tcp_transfer 6 fd00:200:2::2 19002 || log "IPv6 transfer skipped/unavailable"

	log "Testing passive observation mode (enabled=1 observe_only=1 skip_private=0 inbound_synack=1)"
	echo 0 > /sys/module/nf_preface/parameters/skip_private
	echo 1 > /sys/module/nf_preface/parameters/inbound_synack
	echo 1 > /sys/module/nf_preface/parameters/enabled
	verify_tcp_transfer 4 10.200.2.2 19003
	verify_tcp_transfer 6 fd00:200:2::2 19005 || true
	local obs_v4
	obs_v4="$(stat_val observed_v4_out_packets)"
	[[ "${obs_v4:-0}" -gt 0 ]] || fail "Expected observed_v4_out_packets > 0 in passive mode"
	log "PASS: passive observation counted ${obs_v4} IPv4 outbound data packets"

	log "Testing skip_private=1 passthrough"
	echo 1 > /sys/module/nf_preface/parameters/skip_private
	local priv_before priv_after
	priv_before="$(stat_val skipped_private_packets)"
	verify_tcp_transfer 4 10.200.2.2 19004
	priv_after="$(stat_val skipped_private_packets)"
	[[ "$priv_after" -gt "$priv_before" ]] || fail "Expected skipped_private_packets to increase"
	log "PASS: private traffic skipped (${priv_before} -> ${priv_after})"

	log "Testing NAT (nftables masquerade) and firewall policy coexistence"
	if command -v nft >/dev/null 2>&1; then
		if nft add table ip "$NFT_NAT_TABLE" 2>/dev/null; then
			nft "add chain ip $NFT_NAT_TABLE post { type nat hook postrouting priority srcnat; policy accept; }"
			nft "add rule ip $NFT_NAT_TABLE post oifname \"veth_s_r\" masquerade"
			verify_tcp_transfer 4 10.200.2.2 19006
			nft delete table ip "$NFT_NAT_TABLE"
			log "PASS: TCP integrity preserved under nftables masquerade NAT"
		else
			log "SKIP: nftables NAT unavailable in kernel config"
		fi
	fi

	test_firewall_enforcement_real_listener
}

test_active_tx_if_compiled() {
	if [[ "$(stat_val active_tx_compiled)" != "1" ]]; then
		log "SKIP: active_tx_compiled=0 (standard build); active TX tests skipped"
		return 0
	fi

	log "Testing EXPERIMENTAL ACTIVE_TX=1 outbound path (inbound_synack=0)"
	echo 0 > /sys/module/nf_preface/parameters/skip_private
	echo 1 > /sys/module/nf_preface/parameters/bad_csum
	echo 2 > /sys/module/nf_preface/parameters/ttl
	echo 0 > /sys/module/nf_preface/parameters/inbound_synack
	echo 0 > /sys/module/nf_preface/parameters/observe_only
	echo 1 > /sys/module/nf_preface/parameters/enabled

	verify_tcp_transfer 4 10.200.2.2 19020
	verify_tcp_transfer 6 fd00:200:2::2 19021

	local v4_out v6_out sent_out aerr terr
	v4_out="$(stat_val inject_v4_out_success)"
	v6_out="$(stat_val inject_v6_out_success)"
	sent_out="$(stat_val decoy_packets_sent)"
	aerr="$(stat_val alloc_errors)"
	terr="$(stat_val tx_errors)"

	[[ "${v4_out:-0}" -gt 0 ]] || fail "Expected inject_v4_out_success > 0"
	[[ "${v6_out:-0}" -gt 0 ]] || fail "Expected inject_v6_out_success > 0"
	[[ "${sent_out:-0}" -ge 2 ]] || fail "Expected decoy_packets_sent >= 2, got ${sent_out:-0}"
	[[ "${aerr:-0}" -eq 0 ]] || fail "Expected alloc_errors == 0, got ${aerr:-0}"
	[[ "${terr:-0}" -eq 0 ]] || fail "Expected tx_errors == 0, got ${terr:-0}"
	log "PASS: ACTIVE_TX=1 outbound verified (v4_out=${v4_out} v6_out=${v6_out} sent=${sent_out})"

	log "Testing EXPERIMENTAL ACTIVE_TX=1 deferred inbound SYN+ACK path (synack_delay_us=1000)"
	echo 1000 > /sys/module/nf_preface/parameters/synack_delay_us
	echo 1 > /sys/module/nf_preface/parameters/inbound_synack

	verify_tcp_transfer 4 10.200.2.2 19022
	verify_tcp_transfer 6 fd00:200:2::2 19023
	# Allow deferred 1ms hrtimer callbacks to complete
	sleep 0.1

	local v4_in v6_in sent_in
	v4_in="$(stat_val inject_v4_in_synack_success)"
	v6_in="$(stat_val inject_v6_in_synack_success)"
	sent_in="$(stat_val decoy_packets_sent)"
	aerr="$(stat_val alloc_errors)"
	terr="$(stat_val tx_errors)"

	[[ "${v4_in:-0}" -gt 0 ]] || fail "Expected inject_v4_in_synack_success > 0"
	[[ "${v6_in:-0}" -gt 0 ]] || fail "Expected inject_v6_in_synack_success > 0"
	[[ "${sent_in:-0}" -ge $((sent_out + 2)) ]] || \
		fail "Expected decoy_packets_sent >= $((sent_out + 2)), got ${sent_in:-0}"
	[[ "${aerr:-0}" -eq 0 ]] || fail "Expected alloc_errors == 0, got ${aerr:-0}"
	[[ "${terr:-0}" -eq 0 ]] || fail "Expected tx_errors == 0, got ${terr:-0}"
	log "PASS: ACTIVE_TX=1 deferred inbound SYN+ACK verified (v4_in=${v4_in} v6_in=${v6_in} sent=${sent_in})"

	log "Testing runtime disable immediately stops pending deferred SYN+ACK transmissions"
	echo 10000 > /sys/module/nf_preface/parameters/synack_delay_us
	local ready_file
	ready_file="$(mktemp -u)"
	ip netns exec "$NS_SERVER" python3 - "$ready_file" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.200.2.2", 19024))
s.listen(32)
with open(sys.argv[1], "w") as f:
    f.write("ready\n")
for _ in range(16):
    try:
        conn, _ = s.accept()
        conn.close()
    except Exception:
        break
s.close()
PY
	FW_SERVER_PID=$!
	local tries=0
	while [[ ! -f "$ready_file" ]]; do
		tries=$((tries + 1))
		if [[ "$tries" -gt 150 ]]; then
			rm -f "$ready_file"
			fail "Deferred disable test listener did not become ready"
		fi
		sleep 0.1
	done
	rm -f "$ready_file"

	# Connect rapidly so SYN+ACK enqueues a 10ms deferred decoy, then IMMEDIATELY
	# write enabled=0 before the 10ms hrtimer can fire, and verify both that at
	# least one queued decoy was cancelled AND zero transmissions occur afterwards.
	ip netns exec "$NS_CLIENT" python3 - <<'PY' || fail "Runtime disable deferred-TX check failed"
import socket, time

def read_stats():
    out = {}
    with open("/proc/nf_preface/stats", "r") as f:
        for line in f:
            if ":" in line:
                k, v = line.split(":", 1)
                toks = v.strip().split()
                if toks and toks[0].isdigit():
                    out[k.strip()] = int(toks[0])
    return out

before = read_stats()
socks = []
for _ in range(4):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(("10.200.2.2", 19024))
    socks.append(s)

# Disable immediately while the 10ms deferred decoys are still pending
with open("/sys/module/nf_preface/parameters/enabled", "w") as f:
    f.write("0\n")

after_disable = read_stats()
for s in socks:
    s.close()

time.sleep(0.08)
later = read_stats()

att_delta = after_disable["inject_v4_in_synack_attempts"] - before["inject_v4_in_synack_attempts"]
suc_delta = after_disable["inject_v4_in_synack_success"] - before["inject_v4_in_synack_success"]
assert att_delta >= 4, f"Expected >=4 deferred attempts, got {att_delta}"
assert suc_delta < att_delta, (
    f"Expected at least one queued decoy cancelled before firing "
    f"(attempts_delta={att_delta}, success_delta={suc_delta})"
)
assert later["decoy_packets_sent"] == after_disable["decoy_packets_sent"], (
    f"Deferred packet sent AFTER enabled=0! "
    f"({after_disable['decoy_packets_sent']} -> {later['decoy_packets_sent']})"
)
assert later["inject_v4_in_synack_success"] == after_disable["inject_v4_in_synack_success"], (
    f"Deferred inbound counter increased AFTER enabled=0! "
    f"({after_disable['inject_v4_in_synack_success']} -> {later['inject_v4_in_synack_success']})"
)
print(f"cancelled={att_delta - suc_delta}/{att_delta} post_disable_delta=0")
PY
	kill "$FW_SERVER_PID" 2>/dev/null || true
	wait "$FW_SERVER_PID" 2>/dev/null || true
	FW_SERVER_PID=""
	log "PASS: enabled=0 drained pending deferred queue with zero post-disable transmissions"

	# Restore passive enabled state for remaining tests
	echo 1 > /sys/module/nf_preface/parameters/observe_only
	echo 1 > /sys/module/nf_preface/parameters/enabled
	echo 1 > /sys/module/nf_preface/parameters/skip_private
}

test_concurrent_config_and_traffic() {
	log "Testing concurrent runtime config changes and /proc reads under active TCP traffic"
	(
		for _ in $(seq 1 20); do
			echo 0 > /sys/module/nf_preface/parameters/skip_private
			echo 1 > /sys/module/nf_preface/parameters/skip_private
			echo 1 > /sys/module/nf_preface/parameters/inbound_synack
			echo 0 > /sys/module/nf_preface/parameters/inbound_synack
			if [[ "$EXPECT_ACTIVE_TX" == "1" ]]; then
				echo 0 > /sys/module/nf_preface/parameters/observe_only
				echo 1 > /sys/module/nf_preface/parameters/observe_only
			fi
			echo 4 > /sys/module/nf_preface/parameters/ttl
			echo 3 > /sys/module/nf_preface/parameters/ttl
			printf 'SSH-2.0-ConcurrentTest\r\n' > /proc/nf_preface/payload
			cat /proc/nf_preface/stats >/dev/null
		done
	) &
	local cfg_pid=$!

	verify_tcp_transfer 4 10.200.2.2 19010
	verify_tcp_transfer 4 10.200.2.2 19011
	wait "$cfg_pid"
	log "PASS: concurrent config updates and TCP traffic completed without errors"
}

test_reload_stress() {
	log "Testing repeated load/unload lifecycle (10 iterations)"
	rmmod nf_preface
	for _ in $(seq 1 10); do
		if [[ "$EXPECT_ACTIVE_TX" == "1" ]]; then
			insmod "$MODULE_PATH" enabled=1 observe_only=0 inbound_synack=1 synack_delay_us=1000
		else
			insmod "$MODULE_PATH" enabled=1 observe_only=1
		fi
		cat /proc/nf_preface/stats >/dev/null
		rmmod nf_preface
	done
	log "PASS: 10 load/unload cycles completed cleanly"
}

# Continuously open and reset TCP connections through the init_net router, so the
# POST_ROUTING hook keeps seeing SYN+ACKs. Stop with stop_synack_traffic.
start_synack_traffic() {
	local port="$1" ready_file tries=0
	ready_file="$(mktemp -u)"
	ip netns exec "$NS_SERVER" python3 - "$port" "$ready_file" <<'PY' &
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.200.2.2", int(sys.argv[1])))
s.listen(512)
with open(sys.argv[2], "w") as f:
    f.write("ready\n")
while True:
    conn, _ = s.accept()
    conn.close()
PY
	FW_SERVER_PID=$!
	while [[ ! -f "$ready_file" ]]; do
		tries=$((tries + 1))
		[[ "$tries" -le 150 ]] || fail "SYN+ACK traffic listener did not become ready"
		sleep 0.1
	done
	rm -f "$ready_file"

	# RST on close (SO_LINGER 0) avoids exhausting ports through TIME_WAIT.
	ip netns exec "$NS_CLIENT" python3 - "$port" <<'PY' &
import os, socket, struct, sys
for _ in range(3):
    if os.fork() == 0:
        break
parent = os.getppid()
while os.getppid() == parent:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    try:
        s.connect(("10.200.2.2", int(sys.argv[1])))
    except OSError:
        pass
    s.close()
PY
	SERVER_PID=$!
}

stop_synack_traffic() {
	kill "$SERVER_PID" "$FW_SERVER_PID" 2>/dev/null || true
	wait "$SERVER_PID" "$FW_SERVER_PID" 2>/dev/null || true
	SERVER_PID=""
	FW_SERVER_PID=""
}

# Unload while SYN+ACKs are being forwarded, so hooks are in flight and deferred
# timers are pending during nf_preface_exit(). Expects the module to be unloaded.
test_unload_under_traffic() {
	if [[ "$EXPECT_ACTIVE_TX" != "1" ]]; then
		return 0
	fi

	local cycles="${UNLOAD_CYCLES:-30}" tries i attempts
	log "Testing unload under live SYN+ACK traffic (${cycles} cycles)"
	start_synack_traffic 19030

	for ((i = 1; i <= cycles; i++)); do
		# Alternate short delays (callbacks running) and long ones (timers that
		# would outlive a broken unload).
		insmod "$MODULE_PATH" enabled=1 observe_only=0 inbound_synack=1 \
			skip_private=0 bad_csum=1 synack_delay_us="$((i % 2 ? 10000 : 50))"
		tries=0
		while :; do
			attempts="$(stat_val inject_v4_in_synack_attempts)"
			[[ "${attempts:-0}" -lt 20 ]] || break
			tries=$((tries + 1))
			[[ "$tries" -le 200 ]] || fail "No SYN+ACK traffic reached the hook (cycle $i)"
			sleep 0.02
		done
		rmmod nf_preface
	done

	stop_synack_traffic
	# Outlast the maximum synack_delay_us so a leaked timer fires before the dmesg check.
	sleep 0.1
	log "PASS: ${cycles} unloads under live SYN+ACK traffic"
}

count_hooks() {
	nft list hooks | grep -cE "$1" || true
}

assert_hooks() {
	local desc="$1" want_v4="$2" want_v6="$3" want_ct="$4" v4 v6 ct
	v4="$(count_hooks 'nf_preface_hook4')"
	v6="$(count_hooks 'nf_preface_hook6')"
	ct="$(count_hooks 'ipv[46]_conntrack')"
	[[ "$v4" -eq "$want_v4" && "$v6" -eq "$want_v6" ]] || \
		fail "$desc: expected hooks v4=${want_v4} v6=${want_v6}, got v4=${v4} v6=${v6}"
	if [[ "$want_ct" == "baseline" ]]; then
		[[ "$ct" -eq "$CT_HOOKS_BASELINE" ]] || \
			fail "$desc: expected ${CT_HOOKS_BASELINE} conntrack hooks, got ${ct}"
	else
		[[ "$ct" -gt 0 ]] || fail "$desc: expected conntrack hooks to be registered"
	fi
	log "PASS: $desc (v4=${v4} v6=${v6} conntrack=${ct})"
}

# Hooks and conntrack references must exist only while enabled=1.
test_lazy_hook_lifecycle() {
	local params=/sys/module/nf_preface/parameters
	log "Testing lazy hook and conntrack registration"
	CT_HOOKS_BASELINE="$(count_hooks 'ipv[46]_conntrack')"

	insmod "$MODULE_PATH"
	assert_hooks "loaded with enabled=0" 0 0 baseline
	echo 1 > "$params/enabled"
	assert_hooks "enabled=1" 1 1 active
	echo 0 > "$params/enable_ipv6"
	assert_hooks "enable_ipv6=0" 1 0 active
	echo 0 > "$params/enable_ipv4"
	assert_hooks "enable_ipv4=0 enable_ipv6=0" 0 0 baseline
	echo 1 > "$params/enable_ipv4"
	echo 1 > "$params/enable_ipv6"
	assert_hooks "both families re-enabled" 1 1 active
	echo 0 > "$params/enabled"
	assert_hooks "enabled=0 at runtime" 0 0 baseline
	echo 1 > "$params/enabled"
	rmmod nf_preface
	assert_hooks "unloaded while enabled" 0 0 baseline
}

# Renames the server-side router interface. Taking it down flushes its IPv6 address.
rename_link() {
	ip link set "$1" down
	ip link set "$1" name "$2"
	ip link set "$2" up
	ip -6 addr replace fd00:200:2::1/64 dev "$2" nodad 2>/dev/null || true
}

# The cached oif ifindex must follow the configured name across renames.
test_oif_rename() {
	local absent matched away
	log "Testing oif matching across interface renames"
	insmod "$MODULE_PATH" enabled=1 skip_private=0 oif=nfp_wan

	verify_tcp_transfer 4 10.200.2.2 19040
	absent="$(stat_val observed_v4_out_packets)"
	[[ "$absent" -eq 0 ]] || fail "oif=nfp_wan matched while no such interface exists ($absent)"

	rename_link veth_s_r nfp_wan
	verify_tcp_transfer 4 10.200.2.2 19041
	matched="$(stat_val observed_v4_out_packets)"
	[[ "$matched" -gt 0 ]] || fail "oif did not match after renaming veth_s_r to nfp_wan"

	rename_link nfp_wan veth_s_r
	verify_tcp_transfer 4 10.200.2.2 19042
	away="$(stat_val observed_v4_out_packets)"
	[[ "$away" -eq "$matched" ]] || fail "oif still matched after renaming away ($matched -> $away)"

	rmmod nf_preface
	log "PASS: oif follows interface renames (absent=${absent} matched=${matched} away=${away})"
}

# Race hook registration, static key updates and queue drains against each other
# and against live packets, then unload.
test_toggle_under_traffic() {
	local params=/sys/module/nf_preface/parameters seconds="${TOGGLE_SECONDS:-5}"
	local p pid tries=0 stat=observed_v4_in_synack_packets
	local toggles=(enabled enable_ipv4 inbound_synack auto_mode) pids=()
	log "Testing concurrent parameter toggles under live SYN+ACK traffic (${seconds}s)"

	if [[ "$EXPECT_ACTIVE_TX" == "1" ]]; then
		stat=inject_v4_in_synack_attempts
		toggles+=(observe_only)
		insmod "$MODULE_PATH" enabled=1 observe_only=0 inbound_synack=1 \
			skip_private=0 bad_csum=1 synack_delay_us=3000
	else
		insmod "$MODULE_PATH" enabled=1 inbound_synack=1 skip_private=0
	fi
	start_synack_traffic 19050

	for p in "${toggles[@]}"; do
		(
			end=$((SECONDS + seconds))
			while [[ "$SECONDS" -lt "$end" ]]; do
				echo 0 > "$params/$p"
				echo 1 > "$params/$p"
			done
		) &
		pids+=("$!")
	done
	for pid in "${pids[@]}"; do
		wait "$pid" || fail "Parameter toggle loop failed"
	done

	# All toggles ended on 1; processing must resume from here.
	if [[ "$EXPECT_ACTIVE_TX" == "1" ]]; then
		echo 0 > "$params/observe_only"
	fi
	local before
	before="$(stat_val "$stat")"
	while [[ "$(stat_val "$stat")" -le "$before" ]]; do
		tries=$((tries + 1))
		[[ "$tries" -le 100 ]] || fail "$stat stopped increasing after toggles"
		sleep 0.05
	done

	rmmod nf_preface
	stop_synack_traffic
	log "PASS: concurrent toggles under traffic, then live unload"
}

# Send datagrams on one flow without any reply and report what the server sees.
# Prints "<decoys> <index of first decoy or -1> <real datagrams>".
probe_udp_flow() {
	local family="$1" addr="$2" port="$3" count="$4" ready_file out_file tries=0
	ready_file="$(mktemp -u)"
	out_file="$(mktemp)"
	ip netns exec "$NS_SERVER" python3 - "$family" "$addr" "$port" "$ready_file" > "$out_file" <<'PY' &
import socket, sys
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.bind((sys.argv[2], int(sys.argv[3])))
s.settimeout(10.0)
open(sys.argv[4], "w").close()
got = []
try:
    while True:
        data = s.recv(2048)
        s.settimeout(1.0)
        got.append(len(data) == 20 and data[:8] == bytes.fromhex("000100002112a442"))
except socket.timeout:
    pass
print(sum(got), got.index(True) if True in got else -1, len(got) - sum(got))
PY
	SERVER_PID=$!
	while [[ ! -f "$ready_file" ]]; do
		tries=$((tries + 1))
		[[ "$tries" -le 150 ]] || fail "UDP test server did not become ready"
		sleep 0.1
	done
	ip netns exec "$NS_CLIENT" python3 - "$family" "$addr" "$port" "$count" <<'PY'
import socket, sys, time
fam = socket.AF_INET6 if sys.argv[1] == "6" else socket.AF_INET
s = socket.socket(fam, socket.SOCK_DGRAM)
s.connect((sys.argv[2], int(sys.argv[3])))
for i in range(int(sys.argv[4])):
    s.send(b"real-%d" % i)
    time.sleep(0.02)
PY
	wait "$SERVER_PID" || true
	SERVER_PID=""
	cat "$out_file"
	rm -f "$ready_file" "$out_file"
}

# The very first packet of a UDP flow must be handled, before any reply is seen.
test_udp_first_packet() {
	local fam addr result
	log "Testing UDP handling from the first packet of a flow"

	insmod "$MODULE_PATH" enabled=1 udp_stun=1 udp_port=19060 skip_private=0
	for fam in 4 6; do
		addr=10.200.2.2
		[[ "$fam" == "4" ]] || addr=fd00:200:2::2
		result="$(probe_udp_flow "$fam" "$addr" 19060 3)"
		[[ "$result" == "0 -1 3" ]] || fail "passive IPv${fam} UDP altered traffic: $result"
		[[ "$(stat_val "observed_v${fam}_udp_packets")" -eq 3 ]] || \
			fail "expected 3 observed IPv${fam} UDP packets, got $(stat_val "observed_v${fam}_udp_packets")"
	done
	rmmod nf_preface
	log "PASS: passive mode observes one-way UDP flows from the first packet"

	if [[ "$EXPECT_ACTIVE_TX" != "1" ]]; then
		return 0
	fi

	# udp_ttl=0 inherits the TTL so the decoy reaches the server and can be counted.
	insmod "$MODULE_PATH" enabled=1 observe_only=0 udp_stun=1 udp_ttl=0 \
		udp_port=19060 skip_private=0
	for fam in 4 6; do
		addr=10.200.2.2
		[[ "$fam" == "4" ]] || addr=fd00:200:2::2
		result="$(probe_udp_flow "$fam" "$addr" 19060 4)"
		[[ "$result" == "1 0 4" ]] || \
			fail "IPv${fam} UDP: expected one decoy ahead of 4 datagrams, got (decoys first_index real) = $result"
	done
	rmmod nf_preface
	log "PASS: exactly one STUN decoy precedes the first datagram (IPv4 + IPv6)"
}

run_kunit_if_present
setup_topology
test_parameter_validation
test_networking_and_firewall
test_active_tx_if_compiled
test_concurrent_config_and_traffic
test_reload_stress
test_unload_under_traffic
test_lazy_hook_lifecycle
test_oif_rename
test_toggle_under_traffic
test_udp_first_packet
check_kmemleak
check_dmesg_clean
log "ALL ISOLATED VM INTEGRATION TESTS PASSED"
