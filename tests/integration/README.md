# Isolated VM Integration Tests

`run_integration.sh` validates `nf_preface.ko` inside a disposable Linux VM
using isolated network namespaces (`nfp_client` <-> `init_net` router <->
`nfp_server`).

## Requirements

- Disposable Linux VM (e.g., QEMU/KVM or virtme-ng) with root privileges
- Kernel headers and built `nf_preface.ko`
- `iproute2`, `python3`, `nftables`, `nf_conntrack` kernel module
- `CONFIG_NETFILTER_NETLINK_HOOK` (for `nft list hooks` in the lifecycle test)

## Running

```bash
make
sudo NF_PREFACE_ISOLATED_VM=1 ./tests/integration/run_integration.sh
```

## Scenarios Covered

1. Load-time and runtime parameter rejection (`preset`, `ttl`, `repeat`,
   `ct_mark_bit`, `oif=lo`, `observe_only=0 inbound_synack=1`).
2. Conservative default state (`enabled=0`, `observe_only=1`, `inbound_synack=0`).
3. `/proc/nf_preface/payload` permission (`0600`) and size validation.
4. TCP stream SHA-256 payload integrity (disabled baseline, passive observation,
   private address passthrough, IPv4 and IPv6).
5. `nftables` `postrouting` policy coexistence at `INT_MAX` priority (verifying
   no hook bypass).
6. Repeated module load/unload lifecycle and `dmesg` inspection for kernel
   warnings or KASAN/KCSAN/UBSAN/lockdep/kmemleak diagnostics.
7. Unload under live `SYN+ACK` traffic (`ACTIVE_TX=1`).
8. Lazy registration: hooks and conntrack references exist only while
   `enabled=1`, per address family, and are gone after unload.
9. `oif` matching across interface renames.
10. Concurrent parameter toggles under live traffic, followed by a live unload.
11. UDP flows handled from their first packet; exactly one decoy per flow, sent
    ahead of the first datagram (`ACTIVE_TX=1`).
