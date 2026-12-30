# Compatibility Matrix and Kernel Requirements

## Required Kernel Configuration Options

`nf_preface` validates mandatory kernel options at compile time (`#error` if missing):

- `CONFIG_MODULES=y`
- `CONFIG_NETFILTER=y`
- `CONFIG_NF_CONNTRACK=y` or `m`
- `CONFIG_NF_CONNTRACK_MARK=y`

Optional kernel options handled cleanly at compile time:

- `CONFIG_IPV6=y` or `m` (when disabled, `nf_preface` builds IPv4-only and rejects `enable_ipv6=1` with `-EOPNOTSUPP`)
- `CONFIG_PROC_FS=y` (when disabled, `/proc/nf_preface/` is omitted cleanly)
- `CONFIG_NF_CONNTRACK_EVENTS=y` (when disabled, `nf_conntrack_event_cache()` is a no-op)
- `CONFIG_XFRM=y` (when disabled, `dst_xfrm()` returns `NULL`)

## Target vs. Verified Kernel Compatibility Matrix

> **Verification boundary:** Entries marked **Verified (CI)** were actually
> compiled and/or executed in GitHub Actions CI. Entries marked **Intended /
> Unverified** rely on the same upstream kernel APIs (`proc_ops`, `u64_stats_t`,
> `u64_stats_fetch_begin`, `try_cmpxchg`, `struct_size`, `sysfs_emit`,
> `skb_dst_force`, `nf_ct_netns_get`, `get_random_u16`) with zero
> `#if LINUX_VERSION_CODE` conditionals, but have not yet been executed in CI
> for v0.2.1.

| Linux Kernel | Support Tier | Compiler / Config | Verification Status (v0.2.2) |
|---|---|---|---|
| Linux 6.1 LTS | Optional legacy | GCC / Clang | **Intended (unverified)** |
| Linux 6.6 LTS (`6.6.166`) | Required | GCC (`W=1`), standard + `ACTIVE_TX=1` (`hrtimer_init`) | **CI matrix target** (`nf_preface.o` + export audit + KUnit) |
| Linux 6.12 LTS (`6.12.123`) | Required | GCC (`W=1`, IPv6/IPv4-only/`arm64`), Clang (`LLVM=1`), standard + `ACTIVE_TX=1` | **CI matrix + full VM runtime** (KUnit 4/4, standard + `ACTIVE_TX=1` integration, NAT, real-listener `INT_MAX` firewall, KASAN+UBSAN+lockdep+kmemleak, KCSAN+UBSAN+lockdep, VM benchmark) |
| Ubuntu 24.04 distro kernel | Required | GCC (`W=1`), Sparse (`C=2 W=1`, standard + `ACTIVE_TX=1`), DKMS | **CI verified** |
| Linux 6.18 LTS (`6.18.70`) | Required | GCC (`W=1`), standard + `ACTIVE_TX=1` (`hrtimer_setup`) | **CI matrix target** (`nf_preface.o` + export audit + KUnit) |
| Linux 7.0 (`7.0`, Ubuntu `7.0.0-43/48-generic`) | Required | GCC (`W=1`), standard + `ACTIVE_TX=1` (`hrtimer_setup`) | **CI matrix target**; v0.2.1 passive build + DKMS MOK signing + WAN `iperf3` verified on bare-metal Ubuntu `7.0.0-43-generic` |
| Linux 7.3 LTS (`7.3`) | Required | GCC (`W=1`), standard + `ACTIVE_TX=1` (`hrtimer_setup`) | **CI matrix target** (`nf_preface.o` + export audit + KUnit); benefits automatically from stabilized SLUB sheaves and BIG TCP UDP tunnel support |

## Target vs. Verified Architecture Matrix

| Architecture | Support Tier | Verification Status (v0.2.2) |
|---|---|---|
| `x86_64` | Required | **CI verified** — compilation, Sparse, DKMS, KUnit, VM integration, KASAN/KCSAN debug kernels |
| `arm64` | Required | **CI cross-compile target** (`aarch64-linux-gnu-gcc` on Linux `6.12.123`, standard + `ACTIVE_TX=1` + export audit); runtime ARM64 VM test pending |
| `arm` (32-bit) | Optional | **Intended (unverified)** — uses `u64_stats_sync` seqcount for tear-free 64-bit stats |
| `riscv` | Optional | **Intended (unverified)** — no arch-specific code |

## Network Namespace Boundary

`nf_preface` registers hooks **only in `init_net`** (the root network
namespace).

- Connections originating inside non-init network namespaces (such as Docker
  containers, Podman pods, or `ip netns` namespaces) are **not** hooked inside
  those namespaces directly.
- Forwarded traffic leaving a container/namespace that is routed through
  `init_net` **does** traverse `init_net`'s `NF_INET_POST_ROUTING` hook.
- Per-namespace registration (`register_pernet_subsys`) is intentionally out of
  scope for v0.2.x to keep module complexity and lifecycle footprint minimal.

## Secure Boot and Module Signing

Prebuilt `.ko` files are **not** distributed because Linux kernel modules are
tied to the exact target kernel build, config, and compiler ABI. Build from
source or via DKMS against the target kernel's headers (`KDIR=/lib/modules/<kver>/build`).
On Secure Boot / `CONFIG_MODULE_SIG_FORCE=y` systems, sign `nf_preface.ko` with
an enrolled Machine Owner Key (MOK) using the kernel's `scripts/sign-file`.
