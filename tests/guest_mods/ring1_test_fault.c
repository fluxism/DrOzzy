/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tests/guest_mods/ring1_test_fault.c — Full Nested-SVM Verification & Fault Matrix Module.
 *
 * Commands via /proc/ring1_test:
 *   verify_all_cpus  : CPUID + VMMCALL + SVM-hidden check on all online CPUs
 *   npf_test         : Ring 0 write to NPT-isolated Ring -1 canary page under _ASM_EXTABLE
 *   pf_store         : Ring 0 NULL-pointer store (#PF via zero-VMEXIT page_fault_oops)
 *   pf_load          : Ring 0 NULL-pointer register load (#PF -> zero reg)
 *   de               : Ring 0 divide-by-zero (#DE -> xor eax, eax, quotient=0)
 *   ud               : Ring 0 non-BUG ud2 trap (#UD -> 90 90)
 *   ud_strict_pf     : Ring 0 dedicated NULL store for strict-pf mode test
 *   extable          : Benign Linux _ASM_EXTABLE get_user(0x10) (PASS_TO_LINUX)
 *   warn             : Benign Linux WARN_ON_ONCE(1) (PASS_TO_LINUX)
 *   storm            : Concurrent 8-CPU fault storm (#UD + #PF simultaneously)
 *   lock_fault       : Spinlock-held NULL store (must be REJECTED -> HALT_FOR_DUMP)
 *   irq_fault        : Hard-IRQ (IPI) context NULL store (must be REJECTED -> HALT_FOR_DUMP)
 *   audit_pf         : Dedicated NULL store for audit-mode test (check .text unmodified)
 *   check_ud_bytes   : Inspect live .text bytes at ud2 fault site (proves rollback!)
 */
#include <linux/init.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/smp.h>
#include <linux/io.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/kthread.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <asm/extable.h>

#include "r1_uapi.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("DrOzzy Test Harness");
MODULE_DESCRIPTION("Nested-SVM verification & full Ring 0 fault-recovery matrix module");

static struct proc_dir_entry *g_proc;
static char g_last_out[512];
static DEFINE_SPINLOCK(g_test_lock);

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

static void run_llm_npf_check(void)
{
	u64 rax = R1_HC_GET_CANARY_GPA, rbx = 1ULL, rcx = 0, rdx = 0;
	u64 model_gpa, worker_jobs, npf_before, inf_cnt;
	u64 npf_after = 0, wj2 = 1ULL, d2 = 0;
	int wrc;

	asm volatile("vmmcall"
		     : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx)
		     :
		     : "memory");
	model_gpa = rax;
	worker_jobs = rbx;
	npf_before = rcx;
	inf_cnt = rdx;

	if (model_gpa == 0) {
		snprintf(g_last_out, sizeof(g_last_out), "LLM_CHECK status=FAIL reason=no_model\n");
		return;
	}

	wrc = try_write_u64_extable(phys_to_virt(model_gpa), 0x1122334455667788ULL);

	rax = R1_HC_GET_CANARY_GPA;
	asm volatile("vmmcall"
		     : "+a"(rax), "+b"(wj2), "+c"(npf_after), "+d"(d2)
		     :
		     : "memory");

	snprintf(g_last_out, sizeof(g_last_out),
		 "LLM_CHECK status=%s write_rc=%d npf_delta=%llu worker_jobs=%llu inferences=%llu model_gpa=0x%llx\n",
		 (wrc == -EFAULT && npf_after > npf_before) ? "PASS" : "FAIL",
		 wrc,
		 (unsigned long long)(npf_after - npf_before),
		 (unsigned long long)worker_jobs,
		 (unsigned long long)inf_cnt,
		 (unsigned long long)model_gpa);
	pr_info("ring1_test: %s", g_last_out);
}

/* --- Fault Target 1: Ring 0 NULL Store (#PF) --- */
static noinline int target_pf_store(void)
{
	unsigned long ptr = 0;

	asm volatile("movl $0xdeadbeef, (%0)\n\t"
		     :
		     : "r"(ptr)
		     : "memory");
	return 0;
}

/* --- Fault Target 2: Ring 0 NULL Load into register (#PF) --- */
static noinline u32 target_pf_load(void)
{
	unsigned long ptr = 0;
	u32 val = 0x12345678U;

	asm volatile("movl 0x10(%1), %0\n\t"
		     : "+r"(val)
		     : "r"(ptr)
		     : "memory");
	return val;
}

/* --- Fault Target 3: Ring 0 Divide-by-Zero (#DE) --- */
static noinline u32 target_div_zero(void)
{
	u32 num = 0x2a, den = 0, quot = 0xdead, rem = 0xbeef;

	asm volatile("xor %%edx, %%edx\n\t"
		     "div %%ecx\n\t"
		     : "=a"(quot), "=d"(rem)
		     : "a"(num), "c"(den)
		     : "cc", "memory");
	return quot | rem;
}

/* --- Fault Target 4: Ring 0 Non-BUG UD2 Trap (#UD) --- */
static unsigned long g_ud_site_addr;

static noinline int target_ud2_trap(void)
{
	unsigned long site;

	asm volatile("lea 1f(%%rip), %0\n\t"
		     "xor %%eax, %%eax\n\t"
		     "1: .byte 0x0f, 0x0b\n\t"
		     : "=r"(site)
		     :
		     : "eax", "memory");
	g_ud_site_addr = site;
	return 0;
}

/* --- Fault Target 5: Strict-PF mode dedicated NULL store --- */
static noinline int target_strict_pf_store(void)
{
	unsigned long ptr = 0;

	asm volatile("movl $0xcafebabe, (%0)\n\t"
		     :
		     : "r"(ptr)
		     : "memory");
	return 0;
}

/* --- Fault Target 6: Benign _ASM_EXTABLE control --- */
static noinline int target_extable(void)
{
	unsigned long val = 0;
	unsigned long __user *bad = (unsigned long __user *)0x10UL;

	return get_user(val, bad);
}

/* --- Fault Target 7: Benign WARN_ON_ONCE control --- */
static noinline int target_warn(void)
{
	WARN_ON_ONCE(1);
	return 0;
}

/* --- Fault Target 8: Spinlock-held hazard (#PF -> must HALT_FOR_DUMP / reject) --- */
static noinline void target_lock_held_fault(void)
{
	unsigned long flags, ptr = 0;

	pr_info("ring1_test: acquiring spinlock & triggering UNSAFE #PF (expect REJECT/OOPS)\n");
	spin_lock_irqsave(&g_test_lock, flags);
	asm volatile("movl $0xbad010c4, (%0)\n\t" :: "r"(ptr) : "memory");
	spin_unlock_irqrestore(&g_test_lock, flags);
	pr_err("ring1_test: ERROR_LOCK_FAULT_SURVIVED (UNSAFE!)\n");
}

/* --- Fault Target 9: Hard-IRQ IPI hazard (#PF -> must HALT_FOR_DUMP / reject) --- */
static void irq_ipi_fault_fn(void *info)
{
	unsigned long ptr = 0;
	(void)info;

	pr_info("ring1_test: inside hard-IRQ IPI triggering UNSAFE #PF (expect REJECT/OOPS)\n");
	asm volatile("movl $0xbad01234, (%0)\n\t" :: "r"(ptr) : "memory");
	pr_err("ring1_test: ERROR_IRQ_FAULT_SURVIVED (UNSAFE!)\n");
}

/* --- Fault Target 10: Audit-mode dedicated NULL store --- */
static noinline void target_audit_pf(void)
{
	unsigned long ptr = 0;

	pr_info("ring1_test: triggering audit-mode #PF (expect AUDIT_ONLY + Linux Oops)\n");
	asm volatile("movl $0xa0d17000, (%0)\n\t" :: "r"(ptr) : "memory");
	pr_err("ring1_test: ERROR_AUDIT_PF_SURVIVED (should not mutate .text in audit mode!)\n");
}

/* --- Fault Target 11: Concurrent Multi-Core Fault Storm --- */
static atomic_t g_storm_ready;
static atomic_t g_storm_go;
static atomic_t g_storm_survived;
static struct completion g_storm_done;
static int g_storm_total;

static noinline void storm_fault_site_ud(void)
{
	asm volatile("xor %%eax, %%eax\n\t"
		     ".byte 0x0f, 0x0b\n\t"
		     ::: "eax", "memory");
}

static noinline void storm_fault_site_pf(void)
{
	unsigned long ptr = 0;

	asm volatile("movl $0x57021111, (%0)\n\t" :: "r"(ptr) : "memory");
}

static int storm_worker(void *arg)
{
	int iter;
	(void)arg;

	atomic_inc(&g_storm_ready);
	while (!atomic_read(&g_storm_go))
		cpu_relax();

	for (iter = 0; iter < 4; iter++) {
		storm_fault_site_ud();
		storm_fault_site_pf();
	}

	if (atomic_inc_return(&g_storm_survived) == g_storm_total)
		complete(&g_storm_done);
	return 0;
}

static void run_concurrent_storm(void)
{
	int cpu, spawned = 0;

	g_storm_total = (int)num_online_cpus();
	atomic_set(&g_storm_ready, 0);
	atomic_set(&g_storm_go, 0);
	atomic_set(&g_storm_survived, 0);
	init_completion(&g_storm_done);

	for_each_online_cpu(cpu) {
		struct task_struct *t = kthread_create(storm_worker, NULL, "r1_storm/%d", cpu);
		if (!IS_ERR(t)) {
			kthread_bind(t, cpu);
			wake_up_process(t);
			spawned++;
		}
	}
	g_storm_total = spawned;

	while (atomic_read(&g_storm_ready) < spawned)
		udelay(50);

	/* Unleash all CPUs simultaneously onto the exact same faulting RIPs! */
	atomic_set(&g_storm_go, 1);

	if (wait_for_completion_timeout(&g_storm_done, msecs_to_jiffies(10000)) > 0) {
		snprintf(g_last_out, sizeof(g_last_out),
			 "STORM_TEST status=PASS threads=%d survived=%d\n",
			 spawned, atomic_read(&g_storm_survived));
	} else {
		snprintf(g_last_out, sizeof(g_last_out),
			 "STORM_TEST status=FAIL threads=%d survived=%d\n",
			 spawned, atomic_read(&g_storm_survived));
	}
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
	} else if (strncmp(cmd, "llm_npf_check", 13) == 0) {
		run_llm_npf_check();
	} else if (strncmp(cmd, "pf_store", 8) == 0) {
		int rc = target_pf_store();
		snprintf(g_last_out, sizeof(g_last_out), "PF_STORE status=%s rc=%d\n",
			 rc == 0 ? "PASS" : "FAIL", rc);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "pf_load", 7) == 0) {
		u32 val = target_pf_load();
		snprintf(g_last_out, sizeof(g_last_out), "PF_LOAD status=%s val=0x%x\n",
			 val == 0 ? "PASS" : "FAIL", val);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "de", 2) == 0 && (cmd[2] == '\0' || cmd[2] == '\n')) {
		u32 res = target_div_zero();
		snprintf(g_last_out, sizeof(g_last_out), "DE_TEST status=%s quot_or_rem=%u\n",
			 res == 0 ? "PASS" : "FAIL", res);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "ud_strict_pf", 12) == 0) {
		int rc = target_strict_pf_store();
		snprintf(g_last_out, sizeof(g_last_out), "STRICT_PF_STORE status=%s rc=%d\n",
			 rc == 0 ? "PASS" : "FAIL", rc);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "ud", 2) == 0 && (cmd[2] == '\0' || cmd[2] == '\n')) {
		int rc = target_ud2_trap();
		snprintf(g_last_out, sizeof(g_last_out), "UD_TEST status=%s rc=%d site=0x%lx\n",
			 rc == 0 ? "PASS" : "FAIL", rc, g_ud_site_addr);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "check_ud_bytes", 14) == 0) {
		if (g_ud_site_addr) {
			const u8 *p = (const u8 *)g_ud_site_addr;
			snprintf(g_last_out, sizeof(g_last_out), "UD_BYTES %02x %02x\n", p[0], p[1]);
		} else {
			snprintf(g_last_out, sizeof(g_last_out), "UD_BYTES unset\n");
		}
	} else if (strncmp(cmd, "extable", 7) == 0) {
		int rc = target_extable();
		snprintf(g_last_out, sizeof(g_last_out), "EXTABLE_TEST status=%s rc=%d\n",
			 rc == -EFAULT ? "PASS" : "FAIL", rc);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "warn", 4) == 0) {
		int rc = target_warn();
		snprintf(g_last_out, sizeof(g_last_out), "WARN_TEST status=%s rc=%d\n",
			 rc == 0 ? "PASS" : "FAIL", rc);
		pr_info("ring1_test: %s", g_last_out);
	} else if (strncmp(cmd, "storm", 5) == 0) {
		run_concurrent_storm();
	} else if (strncmp(cmd, "lock_fault", 10) == 0) {
		target_lock_held_fault();
	} else if (strncmp(cmd, "irq_fault", 9) == 0) {
		int target_cpu = (smp_processor_id() + 1) % num_online_cpus();
		smp_call_function_single(target_cpu, irq_ipi_fault_fn, NULL, 1);
	} else if (strncmp(cmd, "audit_pf", 8) == 0) {
		target_audit_pf();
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
