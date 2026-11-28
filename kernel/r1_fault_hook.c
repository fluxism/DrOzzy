/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_fault_hook.c — Zero-VMEXIT #PF Escalation Shim & Kernel Metadata Sync.
 *
 * Hooks ONLY page_fault_oops() via ftrace (FTRACE_OPS_FL_SAVE_REGS | IPMODIFY),
 * so normal userspace/kernel demand paging, COW, and _ASM_EXTABLE fixups incur
 * ZERO VMEXITs and ZERO hook invocations!
 *
 * When an unhandled fatal Ring 0 #PF reaches page_fault_oops(), gathers real
 * kernel context (pt_regs, CR2, preempt_count, locks, IRQ/NMI, kallsyms, module,
 * stack bounds, kmsg tail) and escalates into Ring -1 via VMMCALL. If Ring -1
 * verifies and applies a live patch, redirects IP to a clean return stub before
 * oops_begin() can run.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/kprobes.h>
#include <linux/ftrace.h>
#include <linux/kallsyms.h>
#include <linux/kmsg_dump.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/vmalloc.h>
#include <linux/preempt.h>
#include <linux/hardirq.h>
#include <linux/list.h>
#include <asm/extable.h>
#include <asm/processor.h>
#include <asm/ptrace.h>
#include <asm/nmi.h>

#include "r1_internal.h"

typedef unsigned long (*kallsyms_lookup_name_t)(const char *name);
typedef const struct exception_table_entry *(*search_extable_t)(unsigned long addr);
typedef struct bug_entry *(*find_bug_t)(unsigned long bugaddr);
typedef struct module *(*module_addr_t)(unsigned long addr);

static kallsyms_lookup_name_t p_kallsyms_lookup_name;
static search_extable_t       p_search_exception_tables;
static find_bug_t             p_find_bug;
static module_addr_t          p_module_address;
static struct list_head      *p_modules_list;
static unsigned long          g_page_fault_oops_addr;
static u64                    g_core_ex_start, g_core_ex_stop;
static u64                    g_core_bug_start, g_core_bug_stop;
static u32                    g_ftrace_pc_delta;
static bool                   g_ftrace_registered;
static bool                   g_mod_nb_registered;
static bool                   g_nmi_registered;
static DEFINE_PER_CPU(atomic_t, g_in_pf_hook);

/* NMI_FLAG_FIRST handler for Ring -1 SMP Rendezvous (consumes NMI cleanly via iretq!) */
static int notrace r1_nmi_rendezvous_cb(unsigned int type, struct pt_regs *regs)
{
	unsigned int cpu;
	(void)type; (void)regs;

	if (!g_r0_ctl.active)
		return NMI_DONE;
	cpu = smp_processor_id();
	if (cpu >= g_r0_ctl.nr_cpus)
		return NMI_DONE;

	if (atomic_read(&g_r0_ctl.rzv_active)) {
		r1_vmmcall_4(R1_HC_RZV_JOIN, 0, 0, 0, NULL, NULL, NULL);
		return NMI_HANDLED;
	}
	if (atomic_xchg(&g_r0_ctl.rzv_nmi_pending[cpu], 0))
		return NMI_HANDLED;
	return NMI_DONE;
}

/* Clean no-op return target for ftrace IPMODIFY when Ring -1 heals a #PF */
static noinline void r1_oops_bypass_ret(void)
{
	asm volatile("" ::: "memory");
}

/* Measure exact preempt_count delta added by ftrace trampoline on this kernel */
static noinline void r1_pc_probe_target(void)
{
	asm volatile("" ::: "memory");
}

static u32 g_probe_base_pc;

static void notrace r1_pc_probe_cb(unsigned long ip, unsigned long parent_ip,
				   struct ftrace_ops *op, struct ftrace_regs *fregs)
{
	u32 cur = (u32)(preempt_count() & PREEMPT_MASK);
	(void)ip; (void)parent_ip; (void)op; (void)fregs;
	g_ftrace_pc_delta = (cur >= g_probe_base_pc) ? (cur - g_probe_base_pc) : 0;
}

static void measure_ftrace_preempt_delta(void)
{
	static struct ftrace_ops probe_ops = {
		.func  = r1_pc_probe_cb,
		.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION,
	};

	if (ftrace_set_filter_ip(&probe_ops, (unsigned long)r1_pc_probe_target, 0, 0) != 0)
		return;
	if (register_ftrace_function(&probe_ops) != 0)
		return;

	g_probe_base_pc = (u32)(preempt_count() & PREEMPT_MASK);
	r1_pc_probe_target();

	unregister_ftrace_function(&probe_ops);
	ftrace_set_filter_ip(&probe_ops, (unsigned long)r1_pc_probe_target, 1, 0);
}

static int resolve_kernel_symbols(void)
{
	struct kprobe kp = { .symbol_name = "kallsyms_lookup_name" };
	int rc = register_kprobe(&kp);

	if (rc < 0) {
		pr_err("ring1_surgeon: failed to resolve kallsyms_lookup_name via kprobe (rc=%d)\n", rc);
		return rc;
	}
	p_kallsyms_lookup_name = (kallsyms_lookup_name_t)kp.addr;
	unregister_kprobe(&kp);

	if (!p_kallsyms_lookup_name)
		return -ENOENT;

	g_page_fault_oops_addr    = p_kallsyms_lookup_name("page_fault_oops");
	p_search_exception_tables = (search_extable_t)p_kallsyms_lookup_name("search_exception_tables");
	p_find_bug                = (find_bug_t)p_kallsyms_lookup_name("find_bug");
	p_module_address          = (module_addr_t)p_kallsyms_lookup_name("__module_address");
	p_modules_list            = (struct list_head *)p_kallsyms_lookup_name("modules");
	g_core_ex_start           = p_kallsyms_lookup_name("__start___ex_table");
	g_core_ex_stop            = p_kallsyms_lookup_name("__stop___ex_table");
	g_core_bug_start          = p_kallsyms_lookup_name("__start___bug_table");
	g_core_bug_stop           = p_kallsyms_lookup_name("__stop___bug_table");

	if (!g_page_fault_oops_addr) {
		pr_err("ring1_surgeon: failed to resolve page_fault_oops\n");
		return -ENOENT;
	}
	pr_info("ring1_surgeon: resolved page_fault_oops=0x%lx ex_table=[0x%llx..0x%llx] bug_table=[0x%llx..0x%llx]\n",
		g_page_fault_oops_addr,
		(unsigned long long)g_core_ex_start, (unsigned long long)g_core_ex_stop,
		(unsigned long long)g_core_bug_start, (unsigned long long)g_core_bug_stop);
	return 0;
}

unsigned long r1_kallsyms_lookup(const char *name)
{
	if (!p_kallsyms_lookup_name || !name)
		return 0;
	return p_kallsyms_lookup_name(name);
}

/* ============================================================================
 * Module / Extable / Bug-Table Snapshot Sync (Ring 0 -> Ring -1)
 * ============================================================================ */
static void fill_mod_snapshot(struct r1_mod_snapshot *snap)
{
	struct module *mod;

	memset(snap, 0, sizeof(*snap));
	snap->core_ex_start  = g_core_ex_start;
	snap->core_ex_stop   = g_core_ex_stop;
	snap->core_bug_start = g_core_bug_start;
	snap->core_bug_stop  = g_core_bug_stop;

	if (!p_modules_list)
		return;

	rcu_read_lock();
	list_for_each_entry_rcu(mod, p_modules_list, list) {
		struct r1_mod_entry *e;

		if (mod->state == MODULE_STATE_UNFORMED)
			continue;
		if (snap->count >= R1_MAX_MOD_SNAPSHOT)
			break;
		e = &snap->mods[snap->count++];
		e->text_start = (u64)mod->mem[MOD_TEXT].base;
		e->text_end   = e->text_start + (u64)mod->mem[MOD_TEXT].size;
		e->init_start = (u64)mod->mem[MOD_INIT_TEXT].base;
		e->init_end   = e->init_start + (u64)mod->mem[MOD_INIT_TEXT].size;
		e->extable_start = (u64)mod->extable;
		e->num_exentries = mod->num_exentries;
#ifdef CONFIG_GENERIC_BUG
		e->bug_table_start = (u64)mod->bug_table;
		e->num_bugs        = mod->num_bugs;
#endif
		strscpy(e->name, mod->name, sizeof(e->name));
	}
	rcu_read_unlock();
}

void r1_sync_modules_to_ring1(void)
{
	struct r1_mod_snapshot *tmp = vmalloc(sizeof(*tmp));

	if (!tmp)
		return;
	fill_mod_snapshot(tmp);

	if (g_r0_ctl.active) {
		r1_vmmcall_4(R1_HC_SYNC_MOD_TABLE, (u64)tmp, 0, 0, NULL, NULL, NULL);
	} else if (g_r1 && g_r1->mod_snap) {
		memcpy(g_r1->mod_snap, tmp, sizeof(*tmp));
	}
	vfree(tmp);
}

static int r1_mod_notify(struct notifier_block *nb, unsigned long action, void *data)
{
	(void)nb; (void)data;
	if (action == MODULE_STATE_LIVE || action == MODULE_STATE_GOING)
		r1_sync_modules_to_ring1();
	return NOTIFY_OK;
}

static struct notifier_block g_mod_nb = {
	.notifier_call = r1_mod_notify,
};

/* ============================================================================
 * Zero-VMEXIT #PF Escalation Callback on page_fault_oops()
 * ============================================================================ */
static void notrace r1_pf_oops_ftrace_cb(unsigned long ip, unsigned long parent_ip,
					 struct ftrace_ops *op, struct ftrace_regs *fregs)
{
	struct pt_regs *call_regs, *fault_regs;
	unsigned long error_code, cr2_addr;
	unsigned int cpu;
	struct r1_fault_packet *pkt;
	u32 pc, ctx_flags = 0;
	unsigned long stack_base;
	(void)ip; (void)parent_ip; (void)op;

	if (!g_r0_ctl.active)
		return;

	call_regs = ftrace_get_regs(fregs);
	if (!call_regs)
		return;

	fault_regs = (struct pt_regs *)call_regs->di;
	error_code = call_regs->si;
	cr2_addr   = call_regs->dx;

	if (!fault_regs || user_mode(fault_regs))
		return;

	cpu = smp_processor_id();
	if (cpu >= g_r0_ctl.nr_cpus)
		return;
	pkt = g_r0_ctl.fault_pkts[cpu];
	if (!pkt)
		return;

	/* Prevent re-entrancy on same CPU */
	if (atomic_cmpxchg(this_cpu_ptr(&g_in_pf_hook), 0, 1) != 0)
		return;

	memset(pkt, 0, sizeof(*pkt));
	pkt->magic      = R1_FAULT_PKT_MAGIC;
	pkt->vector     = 14;
	pkt->error_code = error_code;
	pkt->cr2        = cr2_addr;
	pkt->rip        = fault_regs->ip;
	pkt->rsp        = fault_regs->sp;
	pkt->rflags     = fault_regs->flags;
	pkt->rax        = fault_regs->ax;
	pkt->rdx        = fault_regs->dx;
	pkt->cpl        = (u32)(fault_regs->cs & 3UL);

	/* Real kernel context: preempt_count, locks, IRQ/NMI, stack bounds, extable, kallsyms */
	pc = (u32)(preempt_count() & ~PREEMPT_NEED_RESCHED);
	pkt->preempt_cnt = pc;

	if (pc & NMI_MASK)
		ctx_flags |= R1_CTX_NMI_CTX;
	if (pc & (HARDIRQ_MASK | SOFTIRQ_MASK))
		ctx_flags |= R1_CTX_IRQ_CTX;
	if ((pc & PREEMPT_MASK) > g_ftrace_pc_delta || (pc & SOFTIRQ_MASK))
		ctx_flags |= R1_CTX_LOCK_HELD;
	if (!(fault_regs->flags & X86_EFLAGS_IF))
		ctx_flags |= R1_CTX_IF_DISABLED | R1_CTX_LOCK_HELD;

	if (p_search_exception_tables && p_search_exception_tables(fault_regs->ip))
		ctx_flags |= R1_CTX_EXTABLE;

	if (p_find_bug) {
		struct bug_entry *b = p_find_bug(fault_regs->ip);
		if (b)
			ctx_flags |= (b->flags & BUGFLAG_WARNING) ? R1_CTX_BUG_WARN : R1_CTX_BUG_FATAL;
	}

	/* Verify fault_regs->sp is safely inside current task stack and CR2 is NOT stack guard page */
	stack_base = (unsigned long)task_stack_page(current);
	if (fault_regs->sp >= stack_base + 512UL &&
	    fault_regs->sp < stack_base + THREAD_SIZE &&
	    !(cr2_addr >= stack_base - PAGE_SIZE && cr2_addr < stack_base)) {
		ctx_flags |= R1_CTX_STACK_OK;
	}

	pkt->ctx_flags = ctx_flags;
	sprint_symbol(pkt->symbol, fault_regs->ip);

	if (p_module_address) {
		struct module *mod = p_module_address(fault_regs->ip);
		if (mod)
			strscpy(pkt->module, mod->name, sizeof(pkt->module));
		else
			strscpy(pkt->module, "vmlinux", sizeof(pkt->module));
	}

	/* Lockless kernel log ring tail snapshot */
	{
		struct kmsg_dump_iter iter;
		size_t out_len = 0;

		kmsg_dump_rewind(&iter);
		kmsg_dump_get_buffer(&iter, false, pkt->log_tail, sizeof(pkt->log_tail) - 1, &out_len);
		pkt->log_tail[min(out_len, sizeof(pkt->log_tail) - 1)] = '\0';
	}

	/* Escalate unhandled fatal Ring 0 #PF into Ring -1 via VMMCALL! */
	r1_vmmcall_4(R1_HC_ESCALATE_FAULT, (u64)pkt, 0, 0, NULL, NULL, NULL);

	if (pkt->out_action == R1_ACT_PATCH_BYTES) {
		if (pkt->out_zero_rdx)
			fault_regs->dx = 0;
		/* Bypass page_fault_oops() cleanly -> returns directly to exc_page_fault -> iretq! */
		ftrace_regs_set_instruction_pointer(fregs, (unsigned long)r1_oops_bypass_ret);
	}

	atomic_set(this_cpu_ptr(&g_in_pf_hook), 0);
}

static struct ftrace_ops g_pf_fops = {
	.func  = r1_pf_oops_ftrace_cb,
	.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_IPMODIFY | FTRACE_OPS_FL_RECURSION,
};

int r1_fault_hook_init(void)
{
	int rc;

	rc = resolve_kernel_symbols();
	if (rc)
		return rc;

	measure_ftrace_preempt_delta();
	pr_info("ring1_surgeon: measured ftrace preempt_count delta=%u\n", g_ftrace_pc_delta);

	/* Allocate NPT-isolated module snapshot buffer inside g_r1 (before NPT isolation!) */
	g_r1->mod_snap = vzalloc(PAGE_ALIGN(sizeof(*g_r1->mod_snap)));
	if (!g_r1->mod_snap)
		return -ENOMEM;
	fill_mod_snapshot(g_r1->mod_snap);

	rc = register_module_notifier(&g_mod_nb);
	if (rc == 0)
		g_mod_nb_registered = true;

	rc = register_nmi_handler(NMI_LOCAL, r1_nmi_rendezvous_cb, NMI_FLAG_FIRST, "ring1_surgeon");
	if (rc == 0)
		g_nmi_registered = true;

	rc = ftrace_set_filter_ip(&g_pf_fops, g_page_fault_oops_addr, 0, 0);
	if (rc) {
		pr_err("ring1_surgeon: ftrace_set_filter_ip(page_fault_oops) failed (rc=%d)\n", rc);
		goto err_mod;
	}
	rc = register_ftrace_function(&g_pf_fops);
	if (rc) {
		pr_err("ring1_surgeon: register_ftrace_function(page_fault_oops) failed (rc=%d)\n", rc);
		ftrace_set_filter_ip(&g_pf_fops, g_page_fault_oops_addr, 1, 0);
		goto err_mod;
	}
	g_ftrace_registered = true;
	return 0;

err_mod:
	if (g_nmi_registered) {
		unregister_nmi_handler(NMI_LOCAL, "ring1_surgeon");
		g_nmi_registered = false;
	}
	if (g_mod_nb_registered) {
		unregister_module_notifier(&g_mod_nb);
		g_mod_nb_registered = false;
	}
	vfree(g_r1->mod_snap);
	g_r1->mod_snap = NULL;
	return rc;
}

void r1_fault_hook_exit(void)
{
	if (g_ftrace_registered) {
		unregister_ftrace_function(&g_pf_fops);
		ftrace_set_filter_ip(&g_pf_fops, g_page_fault_oops_addr, 1, 0);
		g_ftrace_registered = false;
	}
	if (g_nmi_registered) {
		unregister_nmi_handler(NMI_LOCAL, "ring1_surgeon");
		g_nmi_registered = false;
	}
	if (g_mod_nb_registered) {
		unregister_module_notifier(&g_mod_nb);
		g_mod_nb_registered = false;
	}
	if (g_r1 && g_r1->mod_snap) {
		vfree(g_r1->mod_snap);
		g_r1->mod_snap = NULL;
	}
}
