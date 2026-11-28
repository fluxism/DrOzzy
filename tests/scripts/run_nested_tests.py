#!/usr/bin/env python3
"""
Automated Nested-SVM QEMU/KVM Test Harness for DrOzzy (ring1_surgeon.ko).
Boots the host's exact CachyOS Linux kernel with 8 vCPUs and 6 GiB RAM (>4 GiB
physical addressing) under nested AMD SVM (-machine q35,accel=kvm -cpu host,+svm)
and runs automated verification suites without touching the live host OS.
"""
from __future__ import annotations
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KVER = os.uname().release
VMLINUZ = os.environ.get("VMLINUZ", f"/usr/lib/modules/{KVER}/vmlinuz")
BUSYBOX = os.environ.get("BUSYBOX", "/usr/lib/initcpio/busybox")


def copy_elf_deps(work_dir: str, elf_path: str) -> None:
    try:
        out = subprocess.check_output(["ldd", elf_path], stderr=subprocess.DEVNULL, text=True)
    except Exception:
        return
    for line in out.splitlines():
        line = line.strip()
        src = None
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip()
            tok = rhs.split()[0] if rhs else ""
            if tok.startswith("/") and os.path.exists(tok):
                src = tok
        else:
            tok = line.split()[0] if line else ""
            if tok.startswith("/") and os.path.exists(tok):
                src = tok
        if src:
            real_src = os.path.realpath(src)
            base = os.path.basename(src)
            for target_rel in {src.lstrip("/"), f"usr/lib/{base}", f"lib/{base}", f"lib64/{base}"}:
                dst = os.path.join(work_dir, target_rel)
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                if not os.path.exists(dst):
                    shutil.copy2(real_src, dst)


def build_initramfs(work_dir: str, init_script: str, extra_files: dict[str, str]) -> str:
    for d in ["bin", "sbin", "lib", "lib64", "usr/lib", "proc", "sys", "dev", "etc", "tmp", "lib/modules", "var/lib/ring1-surgeon"]:
        os.makedirs(os.path.join(work_dir, d), exist_ok=True)

    bb_dst = os.path.join(work_dir, "bin", "busybox")
    shutil.copy2(BUSYBOX, bb_dst)
    os.chmod(bb_dst, 0o755)
    copy_elf_deps(work_dir, BUSYBOX)
    applets = subprocess.check_output([BUSYBOX, "--list"], text=True).splitlines()
    for ap in applets:
        ap = ap.strip()
        if not ap or "/" in ap:
            continue
        link = os.path.join(work_dir, "bin", ap)
        if not os.path.exists(link):
            os.symlink("busybox", link)

    # Copy essential host utilities missing from mkinitcpio's minimal busybox
    for tool_path, aliases in [
        ("/usr/bin/mount", ["mount"]),
        ("/usr/bin/umount", ["umount"]),
        ("/usr/bin/kmod", ["kmod", "insmod", "rmmod", "lsmod", "modinfo"]),
        ("/usr/bin/tr", ["tr"]),
        ("/usr/bin/dmesg", ["dmesg"]),
        ("/usr/bin/chcpu", ["chcpu"]),
        ("/usr/bin/taskset", ["taskset"]),
    ]:
        if os.path.exists(tool_path):
            primary = os.path.basename(tool_path)
            dst = os.path.join(work_dir, "bin", primary)
            if os.path.islink(dst) or os.path.exists(dst):
                os.unlink(dst)
            shutil.copy2(tool_path, dst)
            os.chmod(dst, 0o755)
            copy_elf_deps(work_dir, tool_path)
            for al in aliases:
                if al == primary:
                    continue
                lnk = os.path.join(work_dir, "bin", al)
                if os.path.islink(lnk) or os.path.exists(lnk):
                    os.unlink(lnk)
                os.symlink(primary, lnk)

    for rel_dst, src_path in extra_files.items():
        dst = os.path.join(work_dir, rel_dst.lstrip("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy2(src_path, dst)
        if not src_path.endswith(".ko") and not src_path.endswith(".r1m"):
            copy_elf_deps(work_dir, src_path)

    init_path = os.path.join(work_dir, "init")
    with open(init_path, "w", encoding="utf-8") as f:
        f.write(init_script)
    os.chmod(init_path, 0o755)

    out_cpio = os.path.join(work_dir, "..", "initrd.cpio.gz")
    cmd = f"cd {work_dir} && find . | cpio -H newc -o 2>/dev/null | gzip -1 > {out_cpio}"
    subprocess.check_call(["bash", "-c", cmd])
    return out_cpio


def run_qemu(initrd: str, smp: int = 8, mem_gb: int = 6, timeout_s: int = 120, cpu: str = "host,+svm,+topoext") -> tuple[int, str]:
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm",
        "-cpu", cpu,
        "-smp", f"{smp},sockets=1,cores={max(1, smp // 2)},threads=2",
        "-m", f"{mem_gb}G",
        "-kernel", VMLINUZ,
        "-initrd", initrd,
        "-append", "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=1",
        "-display", "none",
        "-serial", "stdio",
        "-monitor", "none",
        "-no-reboot",
    ]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        out, _ = proc.communicate(timeout=timeout_s)
        return proc.returncode, out
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        return 124, out + "\n[HARNESS] TIMEOUT EXPIRED\n"


M2_INIT = r"""#!/bin/sh
export PATH=/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
echo 7 > /proc/sys/kernel/printk

FAIL=0
check() {
    name="$1"
    cond="$2"
    if eval "$cond"; then
        echo "[PASS] $name"
    else
        echo "[FAIL] $name"
        FAIL=$((FAIL + 1))
    fi
}

echo "=== M2 NESTED-SVM SMP + >4GiB + NPT + LIFECYCLE SUITE ==="
echo "Kernel: $(uname -r) | CPUs: $(nproc) | MemTotal: $(awk '/MemTotal/{print $2,$3}' /proc/meminfo)"
echo "High RAM check: $(grep 'System RAM' /proc/iomem | tail -n 3 | tr '\n' '; ')"

# 1. Load hypervisor and test module
insmod /lib/modules/ring1_surgeon.ko
RC_INS=$?
check "insmod ring1_surgeon.ko succeeds" "[ $RC_INS -eq 0 ]"

insmod /lib/modules/ring1_test_fault.ko
check "insmod ring1_test_fault.ko succeeds" "[ $? -eq 0 ]"

cat /proc/ring1_surgeon

# 2. Verify all 8 vCPUs virtualized (CPUID + VMMCALL + SVM hidden)
echo verify_all_cpus > /proc/ring1_test
RES_CPUS=$(cat /proc/ring1_test)
echo "$RES_CPUS"
check "all 8 vCPUs virtualized via CPUID+VMMCALL" "echo '$RES_CPUS' | grep -q 'status=PASS'"

# 3. Verify hardware AMD NPT isolation (#NPF blocks Ring 0 write to Ring -1 private page)
echo npf_test > /proc/ring1_test
RES_NPF=$(cat /proc/ring1_test)
echo "$RES_NPF"
check "NPT isolation traps #NPF and protects Ring -1 canary" "echo '$RES_NPF' | grep -q 'status=PASS'"

# 4. Verify CPU hotplug offline/online (cpu3)
echo 0 > /sys/devices/system/cpu/cpu3/online
echo verify_all_cpus > /proc/ring1_test
RES_OFF=$(cat /proc/ring1_test)
echo "After cpu3 offline: $RES_OFF"
check "7 online vCPUs remain virtualized after cpu3 offline" "echo '$RES_OFF' | grep -q 'status=PASS online=7'"

echo 1 > /sys/devices/system/cpu/cpu3/online
echo verify_all_cpus > /proc/ring1_test
RES_ON=$(cat /proc/ring1_test)
echo "After cpu3 online: $RES_ON"
check "cpu3 automatically re-virtualized via cpuhp online" "echo '$RES_ON' | grep -q 'status=PASS online=8'"

# 5. Verify REAL suspend/resume PM lifecycle (s2idle via pm_test=devices AND S3 via pm_test=core!)
if [ -w /sys/power/pm_test ]; then
    echo devices > /sys/power/pm_test
    echo freeze > /sys/power/state
    echo none > /sys/power/pm_test
    echo verify_all_cpus > /proc/ring1_test
    RES_PM=$(cat /proc/ring1_test)
    echo "After s2idle (freeze) suspend/resume: $RES_PM"
    check "s2idle PM prepare/resume fired in dmesg" "dmesg | grep -q 'PM resume -> re-virtualized all CPUs (rc=0)'"
    check "s2idle suspend/resume devirtualizes and re-virtualizes all 8 CPUs" "echo '$RES_PM' | grep -q 'status=PASS online=8'"

    if grep -q 'mem' /sys/power/state; then
        echo core > /sys/power/pm_test
        echo mem > /sys/power/state
        echo none > /sys/power/pm_test
        echo verify_all_cpus > /proc/ring1_test
        RES_S3=$(cat /proc/ring1_test)
        echo "After S3 (mem+core) suspend/resume: $RES_S3"
        check "S3 core suspend/resume (cpuhp + syscore) re-virtualizes all 8 CPUs" "echo '$RES_S3' | grep -q 'status=PASS online=8'"
    fi
else
    echo "[FAIL] /sys/power/pm_test unavailable"
    FAIL=$((FAIL + 1))
fi

# 6. Verify 10x rmmod devirtualization + insmod reload cycles!
RELOAD_OK=1
for i in 1 2 3 4 5 6 7 8 9 10; do
    rmmod ring1_surgeon || { RELOAD_OK=0; break; }
    insmod /lib/modules/ring1_surgeon.ko || { RELOAD_OK=0; break; }
    echo verify_all_cpus > /proc/ring1_test
    if ! grep -q 'status=PASS online=8' /proc/ring1_test; then
        RELOAD_OK=0
        break
    fi
done
check "10x clean rmmod devirtualization + reload cycles" "[ $RELOAD_OK -eq 1 ]"

# Final clean unload
rmmod ring1_test_fault
rmmod ring1_surgeon
check "final clean rmmod leaves no Ring -1 hypervisor" "[ $? -eq 0 ]"

echo "=== M2_SUMMARY FAIL=$FAIL ==="
poweroff -f
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="m2", choices=["m2"])
    ap.add_argument("--smp", type=int, default=8)
    ap.add_argument("--mem", type=int, default=6)
    args = ap.parse_args()

    hv_ko = os.path.join(ROOT, "kernel", "ring1_surgeon.ko")
    test_ko = os.path.join(ROOT, "tests", "guest_mods", "ring1_test_fault.ko")
    for p in [hv_ko, test_ko]:
        if not os.path.exists(p):
            print(f"[ERROR] Missing built module: {p}", file=sys.stderr)
            sys.exit(1)

    with tempfile.TemporaryDirectory(prefix="drozzy_vm_") as tmp:
        root_dir = os.path.join(tmp, "rootfs")
        os.makedirs(root_dir)
        initrd = build_initramfs(
            root_dir,
            M2_INIT,
            {
                "/lib/modules/ring1_surgeon.ko": hv_ko,
                "/lib/modules/ring1_test_fault.ko": test_ko,
            },
        )
        rc, out = run_qemu(initrd, smp=args.smp, mem_gb=args.mem, timeout_s=120)
        print(out)
        if "=== M2_SUMMARY FAIL=0 ===" not in out:
            print(f"[HARNESS] FAILED (qemu rc={rc})", file=sys.stderr)
            sys.exit(1)
        print("[HARNESS] ALL M2 NESTED-SVM TESTS PASSED!")


if __name__ == "__main__":
    main()
