# Security Policy

## Scope and Intended Use

`nf-preface` is a Linux Netfilter kernel module designed for controlled,
authorized network experimentation and passive TCP observation. Because it runs
in kernel space on the network egress path:

- Load and test active synthetic packet generation (`observe_only=0`) **only in
  isolated, authorized test environments** (such as dedicated VMs or lab
  network namespaces).
- Keep the default conservative settings (`enabled=0`, `observe_only=1`) unless
  you have explicitly verified network policy coexistence, firewall rules, and
  conntrack mark allocation on the target host.
- Do not use this module against third-party networks without authorization.

## Privilege Boundaries

- Loading and unloading the module requires `CAP_SYS_MODULE` (and a trusted
  signature when Secure Boot / kernel module signature enforcement is enabled).
- Modifying runtime module parameters under `/sys/module/nf_preface/parameters/`
  requires root (`0644` sysfs attributes).
- Reading and updating `/proc/nf_preface/payload` requires root (`0600`) and
  `CAP_NET_ADMIN`. Payloads are stored as arbitrary opaque bytes (`1..1400`
  bytes) with no kernel-side protocol parser.
- `/proc/nf_preface/stats` is read-only (`0444`) and exposes aggregate counters
  and effective module configuration without packet contents or IP addresses.

## Secure Boot and Module Signing

On systems with UEFI Secure Boot or `CONFIG_MODULE_SIG_FORCE=y`, unsigned
out-of-tree `.ko` modules will be rejected by the kernel. Sign the built module
with a locally enrolled Machine Owner Key (MOK) using the target kernel's
`scripts/sign-file` (or DKMS MOK signing integration). Prebuilt generic `.ko`
binaries are not distributed.

## Reporting a Vulnerability

If you discover a kernel crash, memory corruption, race condition, SKB leak,
privilege escalation, or Netfilter policy bypass in `nf-preface`:

1. Do **not** open a public issue with exploit details before a fix is available.
2. Report it privately via GitHub Security Advisories on the repository
   (`SuzukiHonoka/nf-preface`), including kernel version, architecture, module
   parameters, reproduction steps, and any kernel oops/KASAN/KCSAN/lockdep log.
3. Expect an acknowledgement and remediation plan targeting the next patch
   release.
