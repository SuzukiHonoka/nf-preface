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

## Target Kernel Compatibility Matrix

> **Note:** Status below distinguishes *target support* from *verified builds*.
> Automated builds across Linux 6.6 and 6.12 (both IPv6-enabled and IPv4-only)
> are configured in `.github/workflows/ci.yml`. No version-specific `#if LINUX_VERSION_CODE`
> conditionals are used; all APIs used (`proc_ops`, `u64_stats_t`,
> `u64_stats_fetch_begin`, `try_cmpxchg`, `struct_size`, `sysfs_emit`,
> `skb_dst_force`, `get_random_u16`) are standard across Linux 6.1–7.0.

| Linux Kernel | Support Tier | Compiler Targets | Status |
|---|---|---|---|
| Linux 6.1 LTS | Optional legacy | GCC / Clang | Targeted (APIs compatible; CI verification pending) |
| Linux 6.6 LTS | Required | GCC / Clang | Targeted (included in CI matrix) |
| Linux 6.12 LTS | Required | GCC / Clang | Targeted (included in CI matrix: IPv6 + IPv4-only) |
| Linux 6.18 | Required | GCC / Clang | Targeted (add to CI matrix once released on kernel.org) |
| Linux 7.0 | Required | GCC / Clang | Baseline v0.2.0 built on `7.0.0-43-generic`; v0.2.1 CI/host verification pending |

## Target Architecture Matrix

| Architecture | Support Tier | Notes |
|---|---|---|
| `x86_64` | Required | Primary CI and VM integration target |
| `arm64` | Required | Endian-safe and 64-bit `u64_stats_sync` compatible |
| `arm` (32-bit) | Optional | Uses `u64_stats_sync` seqcount for tear-free 64-bit per-CPU stats |
| `riscv` | Optional | No arch-specific assembly or assumptions |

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
