#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Verify that every undefined kernel symbol in an out-of-tree .o is exported
by the target kernel source tree (used for modules_prepare-only matrix builds
where vmlinux Module.symvers is unavailable, avoiding silent KBUILD_MODPOST_WARN).
"""

import os
import re
import subprocess
import sys

# Compiler / toolchain / kernel-build intrinsics that are not EXPORT_SYMBOL'd
# in C source (resolved by vmlinux linker script, arch libgcc, or ftrace/cfi).
IGNORED_PREFIXES = (
    "__fentry__",
    "_mcount",
    "__sanitizer_cov",
    "__asan_",
    "__ubsan_",
    "__tsan_",
    "__kcsan_",
    "__x86_return_thunk",
    "__x86_indirect_thunk",
    "__cfi_",
    "__stack_chk_fail",
    "__stack_chk_guard",
    "__SCT__",
    "__SCK__",
    "__tracepoint_",
    "__this_module",
    "__preempt_count",
    "pcpu_hot",
    "this_cpu_off",
    "__per_cpu_offset",
    "__put_user_",
    "__get_user_",
    "__sw_hweight",
    "__ashl",
    "__lshr",
    "__div",
    "__udiv",
    "__mod",
    "__umod",
    "__aeabi_",
    "__arm64_",
    "__pi_",
    "__fortify_panic",
    "fortify_panic",
    "__warn_printk",
    "_printk",
    "printk",
)


def get_undefined_symbols(obj_path: str, nm_bin: str) -> list[str]:
    out = subprocess.check_output([nm_bin, "-u", obj_path], text=True)
    syms = []
    for line in out.splitlines():
        parts = line.strip().split()
        if not parts:
            continue
        sym = parts[-1]
        if sym.startswith(IGNORED_PREFIXES):
            continue
        syms.append(sym)
    return sorted(set(syms))


def symbol_exported_in_tree(kdir: str, sym: str) -> bool:
    # Handle macro-generated kernel/params.c exports:
    # STANDARD_PARAM_DEF(uint, ...) expands to EXPORT_SYMBOL(param_{ops,get,set}_uint)
    param_match = re.match(r"^param_(?:ops|get|set)_([a-z0-9_]+)$", sym)
    if param_match:
        params_c = os.path.join(kdir, "kernel", "params.c")
        if os.path.isfile(params_c):
            pat = rf"\bSTANDARD_PARAM_DEF\s*\(\s*{re.escape(param_match.group(1))}\s*,"
            res = subprocess.run(
                ["grep", "-qE", pat, params_c],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if res.returncode == 0:
                return True

    # Handle macro-generated kernel/locking/spinlock.c exports:
    # BUILD_LOCK_OPS(spin, raw_spinlock) expands to EXPORT_SYMBOL(_raw_spin_lock*)
    lock_match = re.match(r"^_raw_(spin|read|write)_lock(?:_irq|_irqsave|_bh)?$", sym)
    if lock_match:
        spinlock_c = os.path.join(kdir, "kernel", "locking", "spinlock.c")
        if os.path.isfile(spinlock_c):
            pat = rf"\bBUILD_LOCK_OPS\s*\(\s*{re.escape(lock_match.group(1))}\s*,"
            res = subprocess.run(
                ["grep", "-qE", pat, spinlock_c],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if res.returncode == 0:
                return True

    # Handle macro-generated drivers/char/random.c exports:
    # DEFINE_BATCHED_ENTROPY(u16) expands to EXPORT_SYMBOL(get_random_u16)
    rng_match = re.match(r"^get_random_(u8|u16|u32|u64)$", sym)
    if rng_match:
        random_c = os.path.join(kdir, "drivers", "char", "random.c")
        if os.path.isfile(random_c):
            pat = rf"\bDEFINE_BATCHED_ENTROPY\s*\(\s*{re.escape(rng_match.group(1))}\s*\)"
            res = subprocess.run(
                ["grep", "-qE", pat, random_c],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if res.returncode == 0:
                return True

    # Match EXPORT_SYMBOL*(sym), EXPORT_PER_CPU_SYMBOL*(sym), EXPORT_INDIRECT_CALLABLE(sym),
    # and EXPORT_IPV6_MOD(sym) across C/H/S sources.
    pattern = (
        rf"\b(EXPORT_(PER_CPU_)?SYMBOL"
        rf"(_GPL|_NS|_NS_GPL|_NOCFI|_IF_KUNIT|_FOR_MODULES)?"
        rf"|EXPORT_INDIRECT_CALLABLE|EXPORT_IPV6_MOD)"
        rf"\s*\(\s*{re.escape(sym)}\s*[,)]"
    )
    res = subprocess.run(
        ["grep", "-rqE", "--include=*.c", "--include=*.h", "--include=*.S", pattern, kdir],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return res.returncode == 0


def main() -> int:
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <KDIR> <object.o> [nm-binary]", file=sys.stderr)
        return 2

    kdir = sys.argv[1]
    obj = sys.argv[2]
    nm_bin = sys.argv[3] if len(sys.argv) > 3 else "nm"

    if not os.path.isdir(kdir) or not os.path.isfile(obj):
        print(f"ERROR: invalid KDIR ({kdir}) or object ({obj})", file=sys.stderr)
        return 2

    syms = get_undefined_symbols(obj, nm_bin)
    print(f"[check_exports] Checking {len(syms)} undefined symbols in {obj} against {kdir}")

    missing = []
    for sym in syms:
        if not symbol_exported_in_tree(kdir, sym):
            missing.append(sym)

    if missing:
        print(f"[check_exports] ERROR: {len(missing)} unverified symbols in {obj}:", file=sys.stderr)
        for sym in missing:
            print(f"  - {sym}", file=sys.stderr)
        return 1

    print(f"[check_exports] OK: all {len(syms)} symbols verified exported in {kdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
