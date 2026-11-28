#!/usr/bin/env python3
"""
Automated Nested-SVM QEMU/KVM Test Harness for DrOzzy (ring1_surgeon.ko).
Boots the host's exact CachyOS Linux kernel with 8 vCPUs and 6 GiB RAM (>4 GiB
physical addressing) under nested AMD SVM (-machine q35,accel=kvm -cpu host,+svm,+topoext)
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
    for d in ["bin", "sbin", "lib", "lib64", "usr/lib", "proc", "sys", "dev", "etc", "tmp",
              "lib/modules", "var/lib/ring1-surgeon"]:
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
            os.chmod(dst, 0o755)
            copy_elf_deps(work_dir, src_path)

    init_path = os.path.join(work_dir, "init")
    with open(init_path, "w", encoding="utf-8") as f:
        f.write(init_script)
    os.chmod(init_path, 0o755)

    out_cpio = os.path.join(work_dir, "..", "initrd.cpio.gz")
    cmd = f"cd {work_dir} && find . | cpio -H newc -o 2>/dev/null | gzip -1 > {out_cpio}"
    subprocess.check_call(["bash", "-c", cmd])
    return out_cpio


def run_qemu(initrd: str, smp: int = 8, mem_gb: int = 6, timeout_s: int = 120,
             cpu: str = "host,+svm,+topoext", extra_cmdline: str = "") -> tuple[int, str]:
    cmdline = f"console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=1 {extra_cmdline}".strip()
    smp_arg = "1" if smp == 1 else f"{smp},sockets=1,cores={max(1, smp // 2)},threads=2"
    cmd = [
        "qemu-system-x86_64",
        "-machine", "q35,accel=kvm",
        "-cpu", cpu,
        "-smp", smp_arg,
        "-m", f"{mem_gb}G",
        "-kernel", VMLINUZ,
        "-initrd", initrd,
        "-append", cmdline,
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
insmod /lib/modules/ring1_surgeon.ko
check "insmod ring1_surgeon.ko succeeds" "[ $? -eq 0 ]"
insmod /lib/modules/ring1_test_fault.ko
check "insmod ring1_test_fault.ko succeeds" "[ $? -eq 0 ]"

echo verify_all_cpus > /proc/ring1_test
RES_CPUS=$(cat /proc/ring1_test)
echo "$RES_CPUS"
check "all 8 vCPUs virtualized via CPUID+VMMCALL" "echo '$RES_CPUS' | grep -q 'status=PASS online=8'"

echo npf_test > /proc/ring1_test
RES_NPF=$(cat /proc/ring1_test)
echo "$RES_NPF"
check "NPT isolation traps #NPF and protects Ring -1 canary" "echo '$RES_NPF' | grep -q 'status=PASS'"

echo 0 > /sys/devices/system/cpu/cpu3/online
echo verify_all_cpus > /proc/ring1_test
RES_OFF=$(cat /proc/ring1_test)
check "7 online vCPUs remain virtualized after cpu3 offline" "echo '$RES_OFF' | grep -q 'status=PASS online=7'"

echo 1 > /sys/devices/system/cpu/cpu3/online
echo verify_all_cpus > /proc/ring1_test
RES_ON=$(cat /proc/ring1_test)
check "cpu3 automatically re-virtualized via cpuhp online" "echo '$RES_ON' | grep -q 'status=PASS online=8'"

echo devices > /sys/power/pm_test
echo freeze > /sys/power/state
echo none > /sys/power/pm_test
echo verify_all_cpus > /proc/ring1_test
RES_PM=$(cat /proc/ring1_test)
check "s2idle PM prepare/resume fired in dmesg" "dmesg | grep -q 'PM resume -> re-virtualized all CPUs (rc=0)'"
check "s2idle suspend/resume re-virtualizes all 8 CPUs" "echo '$RES_PM' | grep -q 'status=PASS online=8'"

if grep -q 'mem' /sys/power/state; then
    echo core > /sys/power/pm_test
    echo mem > /sys/power/state
    echo none > /sys/power/pm_test
    echo verify_all_cpus > /proc/ring1_test
    RES_S3=$(cat /proc/ring1_test)
    check "S3 core suspend/resume re-virtualizes all 8 CPUs" "echo '$RES_S3' | grep -q 'status=PASS online=8'"
fi

# Pause-for-KVM & Resume lifecycle test
surgeonctl pause-for-kvm
echo verify_all_cpus > /proc/ring1_test
check "pause-for-kvm cleanly devirtualizes all CPUs" "grep -q 'ok=0 fail=8' /proc/ring1_test"
surgeonctl resume
echo verify_all_cpus > /proc/ring1_test
check "resume re-virtualizes all 8 CPUs" "grep -q 'status=PASS online=8' /proc/ring1_test"

# 10x rmmod + insmod reload cycles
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

rmmod ring1_test_fault
rmmod ring1_surgeon
check "final clean rmmod succeeds" "[ $? -eq 0 ]"
echo "=== M2_SUMMARY FAIL=$FAIL ==="
poweroff -f
"""

M3_MAIN_INIT = r"""#!/bin/sh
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

echo "=== M3 FAULT-RECOVERY MATRIX (ENFORCE + ROLLBACK + STRICT-PF + STORM) ==="
insmod /lib/modules/ring1_surgeon.ko start_mode=1
check "insmod ring1_surgeon.ko start_mode=1 (enforce)" "[ $? -eq 0 ]"
insmod /lib/modules/ring1_test_fault.ko
check "insmod ring1_test_fault.ko" "[ $? -eq 0 ]"

# 1. Zero-VMEXIT #PF NULL-pointer store
echo pf_store > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "#PF NULL store healed cleanly in Ring -1 (0-VMEXIT fast path)" "echo '$R' | grep -q 'PF_STORE status=PASS'"

# Verify hardware #PF VMEXIT counter is still 0 in default fast-path mode!
ST=$(surgeonctl status --json); echo "$ST"
check "zero hardware #PF VMEXITs in default fast-path mode" "echo '$ST' | grep -q '\"vmexit_pf\":0'"

# 2. Zero-VMEXIT #PF NULL-pointer register load
echo pf_load > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "#PF NULL load healed cleanly (destination register zeroed)" "echo '$R' | grep -q 'PF_LOAD status=PASS val=0x0'"

# 3. Hardware #DE divide-by-zero
echo de > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "#DE div-by-zero healed cleanly (quotient=0, rem=0)" "echo '$R' | grep -q 'DE_TEST status=PASS quot_or_rem=0'"

# 4. Hardware #UD non-BUG ud2 trap
echo ud > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "#UD non-BUG ud2 healed cleanly" "echo '$R' | grep -q 'UD_TEST status=PASS'"
echo check_ud_bytes > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "After #UD heal: $R"
check "#UD .text bytes patched to 90 90" "echo '$R' | grep -q 'UD_BYTES 90 90'"

# 5. Benign _ASM_EXTABLE control (PASS_TO_LINUX)
echo extable > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "_ASM_EXTABLE get_user(0x10) handled natively -> -14" "echo '$R' | grep -q 'EXTABLE_TEST status=PASS rc=-14'"

# 6. Benign WARN_ON_ONCE control (PASS_TO_LINUX via __bug_table)
echo warn > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "WARN_ON_ONCE delegated to Linux natively (not patched)" "echo '$R' | grep -q 'WARN_TEST status=PASS'"

# 7. Patch Ledger inspection & Rollback + Re-heal test!
echo "--- PATCH LEDGER BEFORE ROLLBACK ---"
surgeonctl patches
RB_OUT=$(surgeonctl rollback --all)
echo "Rollback: $RB_OUT"
check "rollback restored all 4 active patches" "echo '$RB_OUT' | grep -q 'rolled_back=4'"
echo check_ud_bytes > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "After rollback: $R"
check "#UD .text bytes restored cleanly to 0f 0b after rollback" "echo '$R' | grep -q 'UD_BYTES 0f 0b'"

# Re-trigger #UD after rollback to prove live re-healing works!
echo ud > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "Re-heal #UD: $R"
check "#UD healed cleanly a second time after rollback" "echo '$R' | grep -q 'UD_TEST status=PASS'"

# 8. Strict-PF hardware #PF mode test (verifies hw #PF intercept + extable PASS_TO_LINUX + NULL heal)
surgeonctl mode strict-pf
echo extable > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "strict-pf extable: $R"
check "strict-pf mode delegates _ASM_EXTABLE to Linux -> -14" "echo '$R' | grep -q 'EXTABLE_TEST status=PASS rc=-14'"
echo ud_strict_pf > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "strict-pf store: $R"
check "strict-pf mode heals NULL store directly on hw #PF VMEXIT" "echo '$R' | grep -q 'STRICT_PF_STORE status=PASS'"
ST=$(surgeonctl status --json)
check "strict-pf mode recorded hardware #PF VMEXITs > 0" "! echo '$ST' | grep -q '\"vmexit_pf\":0'"

# Switch back to zero-VMEXIT enforce mode for concurrent 8-CPU fault storm!
surgeonctl mode enforce

# 9. Concurrent 8-CPU Multi-Core Fault Storm!
echo storm > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "8-CPU concurrent fault storm (#UD + #PF) survived with zero deadlocks" "echo '$R' | grep -q 'STORM_TEST status=PASS threads=8 survived=8'"

echo "--- FINAL RING -1 STATUS & EVENTS ---"
surgeonctl status
surgeonctl events

rmmod ring1_test_fault
rmmod ring1_surgeon
check "clean rmmod after full M3 fault matrix" "[ $? -eq 0 ]"
echo "=== M3_MAIN_SUMMARY FAIL=$FAIL ==="
poweroff -f
"""

M3_HAZARD_INIT_TMPL = r"""#!/bin/sh
export PATH=/bin:/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
echo 7 > /proc/sys/kernel/printk
echo 0 > /proc/sys/kernel/panic_on_oops

insmod /lib/modules/ring1_surgeon.ko start_mode={start_mode}
insmod /lib/modules/ring1_test_fault.ko
{extra_setup}

echo "=== HAZARD SUB-TEST: {label} ==="
# Run triggering command in a background/subshell so parent survives non-fatal task oops if possible
( echo {trigger_cmd} > /proc/ring1_test )
sleep 1
echo "--- EVENTS AFTER {label} ---"
surgeonctl events
echo "--- STATUS AFTER {label} ---"
surgeonctl status --json
echo "=== HAZARD_DONE {label} ==="
poweroff -f
"""


M4_LLM_INIT = r"""#!/bin/sh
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

echo "=== M4 TIER 1 .r1m LLM + NPT ISOLATION + ON-DEMAND SMP + ZEN 5 AVX-512 XSAVE SUITE ==="
insmod /lib/modules/ring1_surgeon.ko start_mode=1
check "insmod ring1_surgeon.ko start_mode=1" "[ $? -eq 0 ]"
insmod /lib/modules/ring1_test_fault.ko
check "insmod ring1_test_fault.ko" "[ $? -eq 0 ]"

# 1. Dynamically load .r1m model into NPT-isolated RAM
surgeonctl model load /var/lib/ring1-surgeon/tiny_test.r1m
check "surgeonctl model load tiny_test.r1m succeeds" "[ $? -eq 0 ]"
ST=$(surgeonctl status --json); echo "$ST"
check "status reports llm_ready=1" "echo '$ST' | grep -q '\"llm_ready\":1'"

# 2. Start 6 userspace AVX-512 (ZMM0/ZMM1) stress threads across CPUs to prove Zen 5 XSAVE/XRSTOR isolation!
/bin/avx_check 6 /tmp/avx_check.res &
AVX_PID=$!
sleep 1

# 3. Trigger live Ring 0 #UD -> handled by Tier 1 .r1m LLM across ALL 8 quiesced SMP cores!
echo ud > /proc/ring1_test
R=$(cat /proc/ring1_test); echo "$R"
check "Tier 1 .r1m LLM healed live Ring 0 #UD trap" "echo '$R' | grep -q 'UD_TEST status=PASS'"

# Stop AVX-512 checker and verify ZERO ZMM register corruptions across Ring -1 AVX2 inference!
kill -TERM $AVX_PID 2>/dev/null || true
wait $AVX_PID 2>/dev/null || true
AVX_RES=$(cat /tmp/avx_check.res 2>/dev/null || echo "AVX_CHECK status=FAIL")
echo "$AVX_RES"
check "Zen 5 AVX-512 ZMM registers 100% preserved across Ring -1 LLM SMP matmul" "echo '$AVX_RES' | grep -q 'AVX_CHECK status=PASS width=512 corruptions=0'"

# 4. Verify event log shows tier=TIER1_LLM AND verify NPT isolation + parallel SMP workers ran!
EV=$(surgeonctl events); echo "$EV"
check "event ring recorded tier=TIER1_LLM action=PATCH_BYTES" "echo '$EV' | grep -q 'action=PATCH_BYTES tier=TIER1_LLM'"

echo llm_npf_check > /proc/ring1_test
LLM_CHK=$(cat /proc/ring1_test); echo "$LLM_CHK"
check "NPT blocks Ring 0 writes to loaded .r1m model page (#NPF)" "echo '$LLM_CHK' | grep -q 'LLM_CHECK status=PASS'"
check "on-demand SMP AP workers executed parallel matmul jobs (>0)" "! echo '$LLM_CHK' | grep -q 'worker_jobs=0'"
check "Tier 1 LLM inference counter incremented (>=1)" "! echo '$LLM_CHK' | grep -q 'inferences=0'"

# 5. Unload .r1m model and verify graceful fallback to Tier 0!
surgeonctl model unload
check "surgeonctl model unload succeeds" "[ $? -eq 0 ]"
ST2=$(surgeonctl status --json)
check "status reports llm_ready=0 after unload" "echo '$ST2' | grep -q '\"llm_ready\":0'"

echo de > /proc/ring1_test
R2=$(cat /proc/ring1_test); echo "$R2"
check "graceful fallback to Tier 0 heals #DE after model unload" "echo '$R2' | grep -q 'DE_TEST status=PASS'"

rmmod ring1_test_fault
rmmod ring1_surgeon
check "clean rmmod after Tier 1 LLM suite" "[ $? -eq 0 ]"
echo "=== M4_SUMMARY FAIL=$FAIL ==="
poweroff -f
"""


def run_one_vm(label: str, init_script: str, extra_files: dict[str, str],
               smp: int, mem_gb: int, timeout_s: int = 90) -> tuple[int, str]:
    with tempfile.TemporaryDirectory(prefix=f"drozzy_{label}_") as tmp:
        root_dir = os.path.join(tmp, "rootfs")
        os.makedirs(root_dir)
        initrd = build_initramfs(root_dir, init_script, extra_files)
        return run_qemu(initrd, smp=smp, mem_gb=mem_gb, timeout_s=timeout_s)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="all", choices=["m2", "m3", "m4", "all"])
    ap.add_argument("--smp", type=int, default=8)
    ap.add_argument("--mem", type=int, default=6)
    args = ap.parse_args()

    hv_ko = os.path.join(ROOT, "kernel", "ring1_surgeon.ko")
    test_ko = os.path.join(ROOT, "tests", "guest_mods", "ring1_test_fault.ko")
    ctl_bin = os.path.join(ROOT, "build", "surgeonctl")
    avx_bin = os.path.join(ROOT, "build", "avx_check")
    tiny_r1m = os.path.join(ROOT, "build", "tiny_test.r1m")
    for p in [hv_ko, test_ko, ctl_bin]:
        if not os.path.exists(p):
            print(f"[ERROR] Missing built artifact: {p}", file=sys.stderr)
            sys.exit(1)

    common_files = {
        "/lib/modules/ring1_surgeon.ko": hv_ko,
        "/lib/modules/ring1_test_fault.ko": test_ko,
        "/bin/surgeonctl": ctl_bin,
    }

    overall_fail = 0

    if args.suite in ("m2", "all"):
        print("\n>>> RUNNING SUITE: M2 (SMP + >4GiB + NPT + Hotplug + s2idle/S3 + KVM-pause + 10x Reload)")
        rc, out = run_one_vm("m2", M2_INIT, common_files, args.smp, args.mem, timeout_s=120)
        print(out)
        if "=== M2_SUMMARY FAIL=0 ===" not in out:
            print(f"[HARNESS] M2 FAILED (rc={rc})", file=sys.stderr)
            overall_fail += 1

    if args.suite in ("m3", "all"):
        print("\n>>> RUNNING SUITE: M3-MAIN (#PF/#DE/#UD/extable/WARN/rollback/strict-pf/8-CPU storm)")
        rc, out = run_one_vm("m3_main", M3_MAIN_INIT, common_files, args.smp, args.mem, timeout_s=120)
        print(out)
        if "=== M3_MAIN_SUMMARY FAIL=0 ===" not in out:
            print(f"[HARNESS] M3-MAIN FAILED (rc={rc})", file=sys.stderr)
            overall_fail += 1

        # Hazard sub-VMs: prove audit mode, spinlock-held fault, IRQ-context fault, and denylist
        # are ALL cleanly refused (never unsafely mutated!)
        hazards = [
            ("audit_mode", 0, "", "audit_pf", "action=AUDIT_ONLY", "ERROR_AUDIT_PF_SURVIVED"),
            ("lock_held",  1, "", "lock_fault", "action=HALT_FOR_DUMP", "ERROR_LOCK_FAULT_SURVIVED"),
            ("irq_ctx",    1, "", "irq_fault", "Fatal exception in interrupt", "ERROR_IRQ_FAULT_SURVIVED"),
            ("denylist",   1, "surgeonctl policy deny ring1_test_fault", "pf_store", "action=HALT_FOR_DUMP", "PF_STORE status=PASS"),
        ]
        for label, smode, setup, trig, must_have, must_not in hazards:
            print(f"\n>>> RUNNING SUITE: M3-HAZARD ({label})")
            init_s = M3_HAZARD_INIT_TMPL.format(
                start_mode=smode, extra_setup=setup, label=label, trigger_cmd=trig
            )
            rc, out = run_one_vm(f"m3_{label}", init_s, common_files, 4, 4, timeout_s=45)
            print(out[-2500:])
            ok = (must_have in out) and (must_not not in out)
            if ok:
                print(f"[PASS] M3-HAZARD {label}: safely refused/audited ({must_have})")
            else:
                print(f"[FAIL] M3-HAZARD {label}: expected '{must_have}' and no '{must_not}'", file=sys.stderr)
                overall_fail += 1

    if args.suite in ("m4", "all"):
        print("\n>>> RUNNING SUITE: M4 (Tier 1 .r1m LLM + NPT Isolation + On-Demand SMP + Zen 5 AVX-512 XSAVE)")
        m4_files = dict(common_files)
        m4_files["/bin/avx_check"] = avx_bin
        m4_files["/var/lib/ring1-surgeon/tiny_test.r1m"] = tiny_r1m
        rc, out = run_one_vm("m4_llm", M4_LLM_INIT, m4_files, args.smp, args.mem, timeout_s=120)
        print(out)
        if "=== M4_SUMMARY FAIL=0 ===" not in out:
            print(f"[HARNESS] M4 FAILED (rc={rc})", file=sys.stderr)
            overall_fail += 1

    if overall_fail != 0:
        print(f"\n[HARNESS] SUITE FAILED (failures={overall_fail})", file=sys.stderr)
        sys.exit(1)

    print("\n[HARNESS] ALL NESTED-SVM TEST SUITES PASSED!")


if __name__ == "__main__":
    main()
