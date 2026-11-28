/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tests/guest_mods/ring1_test_fault.c — Nested-SVM verification & fault-injection
 * module. Exposes /proc/ring1_test for:
 *   - verify_all_cpus : checks CPUID + VMMCALL on every online logical CPU
 *   - npf_test        : attempts Ring 0 write to Ring -1 NPT-isolated canary page
 *                       under _ASM_EXTABLE to prove hardware #NPF protection
 *   - (M3 will add pf / de / ud / extable / lock_fault / irq_fault / storm / etc.)
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/smp.h>
#include <linux/io.h>
#include <linux/string.h>
#include <asm/extable.h>

#include "r1_uapi.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("DrOzzy Test Harness");
MODULE_DESCRIPTION("Nested-SVM verification & fault-injection test module");

static struct proc_dir_entry *g_proc;
static char g_last_out[512];

struct cpu_verify_state {
	atomic_t ok_cpus;
	atomic_t fail_cpus;
	atomic_t svm_hidden_ok;
};

static void verify_one_cpu(void *info)
{
	struct cpu_verify_state *st = (struct cpu_verify_state *)info;
	u32 a = R1_CPUID_LEAF, b = 0, c = 0, d = 0;
	u32 ea = 0x80000001U, eb = 0, ec = 0, ed = 0;
	u64 rax = R1_HC_PING, rbx = 0, rcx = 0, rdx = 0;
	bool cpuid_ok, vmmcall_ok;

	asm volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d));
	cpuid_ok = (b == R1_CPUID_SIG_EBX && c == R1_CPUID_SIG_ECX && d == R1_CPUID_SIG_EDX);

	asm volatile("cpuid" : "+a"(ea), "=b"(eb), "=c"(ec), "=d"(ed));
	if (!(ec & (1U << 2)))
		atomic_inc(&st->svm_hidden_ok);

	if (cpuid_ok) {
		asm volatile("vmmcall"
			     : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx)
			     :
			     : "memory");
		vmmcall_ok = (rax == R1_VMMCALL_MAGIC_RET && rcx == (u64)smp_processor_id());
	} else {
		vmmcall_ok = false;
	}

	if (cpuid_ok && vmmcall_ok)
		atomic_inc(&st->ok_cpus);
	else
		atomic_inc(&st->fail_cpus);
}

/* Attempt a Ring 0 write to an address protected by _ASM_EXTABLE.
 * Returns 0 if write succeeded, -EFAULT if hardware exception (#GP/#PF) trapped! */
static noinline int try_write_u64_extable(void *addr, u64 val)
{
	int err = 0;

	asm volatile(
		"1: movq %[val], (%[addr])\n\t"
		"2:\n\t"
		_ASM_EXTABLE_TYPE_REG(1b, 2b, EX_TYPE_EFAULT_REG, %[err])
		: [err] "+r"(err)
		: [addr] "r"(addr), [val] "r"(val)
		: "memory"
	);
	return err;
}

static void run_npf_isolation_test(void)
{
	u64 rax = R1_HC_GET_CANARY_GPA, val_before = 0, npf_before = 0, rdx = 0;
	u64 canary_gpa, val_after = 0, npf_after = 0;
	void *canary_va;
	int wrc;

	asm volatile("vmmcall"
		     : "+a"(rax), "+b"(val_before), "+c"(npf_before), "+d"(rdx)
		     :
		     : "memory");
	canary_gpa = rax;
	canary_va = phys_to_virt(canary_gpa);

	/* Attempt illegal Ring 0 tamper write to NPT-isolated Ring -1 private page! */
	wrc = try_write_u64_extable(canary_va, 0xBADBADBADBADBAD0ULL);

	rax = R1_HC_GET_CANARY_GPA;
	rdx = 0;
	asm volatile("vmmcall"
		     : "+a"(rax), "+b"(val_after), "+c"(npf_after), "+d"(rdx)
		     :
		     : "memory");

	snprintf(g_last_out, sizeof(g_last_out),
		 "NPF_TEST status=%s write_rc=%d npf_delta=%llu canary_intact=%d gpa=0x%llx\n",
		 (wrc == -EFAULT && (npf_after > npf_before) && (val_after == val_before)) ? "PASS" : "FAIL",
		 wrc,
		 (unsigned long long)(npf_after - npf_before),
		 (val_after == val_before) ? 1 : 0,
		 (unsigned long long)canary_gpa);
	pr_info("ring1_test: %s", g_last_out);
}

static ssize_t r1_test_write(struct file *file, const char __user *ubuf,
			     size_t count, loff_t *ppos)
{
	char cmd[64];
	size_t len = min(count, sizeof(cmd) - 1);

	if (copy_from_user(cmd, ubuf, len))
		return -EFAULT;
	cmd[len] = '\0';

	if (strncmp(cmd, "verify_all_cpus", 15) == 0) {
		struct cpu_verify_state st = {
			.ok_cpus = ATOMIC_INIT(0),
			.fail_cpus = ATOMIC_INIT(0),
			.svm_hidden_ok = ATOMIC_INIT(0),
		};
		unsigned int online = num_online_cpus();

		on_each_cpu(verify_one_cpu, &st, 1);
		snprintf(g_last_out, sizeof(g_last_out),
			 "VERIFY_CPUS status=%s online=%u ok=%d fail=%d svm_hidden=%d\n",
			 (atomic_read(&st.ok_cpus) == (int)online &&
			  atomic_read(&st.fail_cpus) == 0 &&
			  atomic_read(&st.svm_hidden_ok) == (int)online) ? "PASS" : "FAIL",
			 online,
			 atomic_read(&st.ok_cpus),
			 atomic_read(&st.fail_cpus),
			 atomic_read(&st.svm_hidden_ok));
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "npf_test", 8) == 0) {
		run_npf_isolation_test();
	} else {
		snprintf(g_last_out, sizeof(g_last_out), "UNKNOWN_CMD\n");
	}
	return count;
}

static ssize_t r1_test_read(struct file *file, char __user *ubuf,
			    size_t count, loff_t *ppos)
{
	return simple_read_from_buffer(ubuf, count, ppos, g_last_out, strlen(g_last_out));
}

static const struct proc_ops g_test_proc_ops = {
	.proc_write = r1_test_write,
	.proc_read  = r1_test_read,
};

static int __init r1_test_init(void)
{
	strscpy(g_last_out, "READY\n", sizeof(g_last_out));
	g_proc = proc_create("ring1_test", 0666, NULL, &g_test_proc_ops);
	if (!g_proc)
		return -ENOMEM;
	return 0;
}

static void __exit r1_test_exit(void)
{
	if (g_proc)
		proc_remove(g_proc);
}

module_init(r1_test_init);
module_exit(r1_test_exit);
