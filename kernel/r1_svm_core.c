/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_svm_core.c — Full-SMP AMD SVM Late-Launch Virtualization,
 * VMCB_CLEAN Fast-Path VMEXIT Dispatcher, NPT Isolation Trap, and Devirtualization.
 *
 * Compiled with -fno-stack-protector so Ring -1 Host Mode never touches %gs.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/io.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/smp.h>
#include <linux/percpu.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <asm/desc.h>
#include <asm/msr.h>
#include <asm/processor.h>
#include <asm/special_insns.h>
#include <asm/cpufeature.h>

#include "r1_internal.h"

static_assert(offsetof(struct r1_cpu, regs) == R1_CPU_OFF_REGS, "regs offset");
static_assert(offsetof(struct r1_cpu, guest_vmcb_pa) == R1_CPU_OFF_GUEST_VMCB_PA, "guest_vmcb_pa");
static_assert(offsetof(struct r1_cpu, host_vmcb_pa) == R1_CPU_OFF_HOST_VMCB_PA, "host_vmcb_pa");
static_assert(offsetof(struct r1_cpu, host_stack_top) == R1_CPU_OFF_HOST_STACK_TOP, "host_stack_top");
static_assert(offsetof(struct r1_cpu, host_cr3) == R1_CPU_OFF_HOST_CR3, "host_cr3");
static_assert(offsetof(struct r1_cpu, guest_vmcb) == R1_CPU_OFF_GUEST_VMCB, "guest_vmcb");

/* ============================================================================
 * Hardware Capability Detection (Strix Point Zen 5 & Nested KVM)
 * ============================================================================ */
static notrace inline void r1_cpuid_raw(u32 leaf, u32 sub, u32 *a, u32 *b, u32 *c, u32 *d)
{
	asm volatile("cpuid"
		     : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
		     : "a"(leaf), "c"(sub));
}

static notrace inline u64 r1_rdmsr_raw(u32 msr)
{
	u32 lo, hi;
	asm volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
	return ((u64)hi << 32) | lo;
}

static notrace inline void r1_wrmsr_raw(u32 msr, u64 val)
{
	asm volatile("wrmsr" :: "c"(msr), "a"((u32)val), "d"((u32)(val >> 32)));
}

int r1_svm_check_hardware(struct r1_global *g)
{
	u32 a, b, c, d;
	u64 vm_cr, efer, apic_base;
	u64 feat = 0;

	/* Check AuthenticAMD */
	r1_cpuid_raw(0, 0, &a, &b, &c, &d);
	if (b != 0x68747541U || d != 0x69746E65U || c != 0x444D4163U) {
		pr_err("ring1_surgeon: CPU is not AuthenticAMD\n");
		return -ENODEV;
	}

	/* Check SVM + PDPE1GB */
	r1_cpuid_raw(0x80000001U, 0, &a, &b, &c, &d);
	if (!(c & (1U << 2))) {
		pr_err("ring1_surgeon: AMD SVM not supported by CPU\n");
		return -ENODEV;
	}
	feat |= R1_FEAT_SVM;
	if (d & (1U << 26))
		feat |= R1_FEAT_PDPE1GB;

	vm_cr = r1_rdmsr_raw(R1_MSR_VM_CR);
	if (vm_cr & R1_VM_CR_SVMDIS) {
		pr_err("ring1_surgeon: SVM disabled in BIOS (MSR_VM_CR.SVMDIS=1)\n");
		return -EPERM;
	}

	efer = r1_rdmsr_raw(R1_MSR_EFER);
	if (efer & R1_EFER_SVME) {
		pr_err("ring1_surgeon: EFER.SVME already active (another hypervisor/KVM is running)\n");
		return -EBUSY;
	}

	/* SVM feature leaf 0x8000000A */
	r1_cpuid_raw(0x8000000AU, 0, &a, &b, &c, &d);
	g->svm_rev = a & 0xFFU;
	g->nasid = b;
	if (d & (1U << 0))  feat |= R1_FEAT_NPT;
	if (d & (1U << 3))  feat |= R1_FEAT_NRIP_SAVE;
	if (d & (1U << 5))  feat |= R1_FEAT_VMCB_CLEAN;
	if (d & (1U << 6))  feat |= R1_FEAT_FLUSHBYASID;
	if (d & (1U << 7))  feat |= R1_FEAT_DECODEASSISTS;
	if (d & (1U << 15)) feat |= R1_FEAT_V_VMSAVE_VMLOAD;
	if (d & (1U << 16)) feat |= R1_FEAT_VGIF;
	if (d & (1U << 20)) feat |= R1_FEAT_V_SPEC_CTRL;
	if (d & (1U << 25)) feat |= R1_FEAT_VNMI;

	if (!(feat & R1_FEAT_NPT)) {
		pr_err("ring1_surgeon: AMD Nested Page Tables (NPT) required\n");
		return -ENODEV;
	}

	/* Detect outer hypervisor (e.g. nested KVM/QEMU) via CPUID 0x1 ECX[31] */
	r1_cpuid_raw(1, 0, &a, &b, &c, &d);
	g->nested_under_hv = (c & (1U << 31)) != 0;

	/* AVX2 / AVX-512 detection */
	r1_cpuid_raw(7, 0, &a, &b, &c, &d);
	if (b & (1U << 5))  feat |= R1_FEAT_AVX2;
	if (b & (1U << 16)) feat |= R1_FEAT_AVX512;

	/* x2APIC vs xAPIC MMIO setup for Ring -1 NMI rendezvous IPIs */
	apic_base = r1_rdmsr_raw(R1_MSR_APIC_BASE);
	if (apic_base & R1_APIC_BASE_EXTD) {
		feat |= R1_FEAT_X2APIC;
		g->x2apic_enabled = true;
	} else {
		void __iomem *mmio = ioremap(apic_base & R1_PT_ADDR_MASK, PAGE_SIZE);
		if (mmio)
			g->lapic_mmio_va = (u64)mmio;
	}

	g->svm_features = feat;
	pr_info("ring1_surgeon: AMD SVM rev=%u nasid=%u feat=0x%llx (NPT=%d NRIP=%d CLEAN=%d 1G=%d VGIF=%d X2APIC=%d)\n",
		g->svm_rev, g->nasid, (unsigned long long)feat,
		!!(feat & R1_FEAT_NPT), !!(feat & R1_FEAT_NRIP_SAVE),
		!!(feat & R1_FEAT_VMCB_CLEAN), !!(feat & R1_FEAT_PDPE1GB),
		!!(feat & R1_FEAT_VGIF), !!g->x2apic_enabled);
	return 0;
}

static void msrpm_set_intercept(u8 *msrpm, u32 msr, bool rd, bool wr)
{
	u32 base_byte, idx, bit, byte_off, bit_off;

	if (msr <= 0x00001FFFU) {
		base_byte = 0x0000;
		idx = msr;
	} else if (msr >= 0xC0000000U && msr <= 0xC0001FFFU) {
		base_byte = 0x0800;
		idx = msr - 0xC0000000U;
	} else if (msr >= 0xC0010000U && msr <= 0xC0011FFFU) {
		base_byte = 0x1000;
		idx = msr - 0xC0010000U;
	} else {
		return;
	}

	bit = idx * 2U;
	byte_off = base_byte + (bit / 8U);
	bit_off  = bit % 8U;
	if (rd)
		msrpm[byte_off] |= (u8)(1U << bit_off);
	if (wr)
		msrpm[byte_off] |= (u8)(1U << (bit_off + 1U));
}

void r1_svm_sync_host_pgt(struct r1_global *g)
{
	u64 cr3_pa;
	const u64 *cur_pgt;
	u64 *host_pgt = (u64 *)g->host_root_pgt;

	if (!host_pgt)
		return;
	asm volatile("mov %%cr3, %0" : "=r"(cr3_pa));
	cur_pgt = (const u64 *)phys_to_virt(cr3_pa & R1_PT_ADDR_MASK);
	/* Copy upper-half permanent kernel mappings [256..511]; keep lower half [0..255] zeroed */
	memcpy(&host_pgt[256], &cur_pgt[256], 256 * sizeof(u64));
}

int r1_svm_alloc_cpus(struct r1_global *g)
{
	u32 cpu, xsave_max = 4096;
	u32 a, b, c, d;
	struct page *pg;

	g->nr_cpus = min_t(u32, nr_cpu_ids, R1_MAX_CPUS_TRACKED);
	g->page_offset_base = PAGE_OFFSET;
	g->mask_preempt = PREEMPT_MASK;
	g->mask_softirq = SOFTIRQ_MASK;
	g->mask_hardirq = HARDIRQ_MASK;
	g->mask_nmi     = NMI_MASK;

	/* Query maximum XSAVE area size (supports Zen 5 AVX-512 ~2688B -> 4 KiB) */
	r1_cpuid_raw(0x0DU, 0, &a, &b, &c, &d);
	if (c > xsave_max)
		xsave_max = PAGE_ALIGN(c);

	/* Shared 8 KiB MSRPM: intercept ONLY MSR_EFER, MSR_VM_CR, MSR_VM_HSAVE_PA */
	pg = alloc_pages(GFP_KERNEL | __GFP_ZERO, R1_MSRPM_ORDER);
	if (!pg)
		return -ENOMEM;
	g->msrpm = page_address(pg);
	g->msrpm_pa = page_to_phys(pg);
	msrpm_set_intercept(g->msrpm, R1_MSR_EFER, true, true);
	msrpm_set_intercept(g->msrpm, R1_MSR_VM_CR, true, true);
	msrpm_set_intercept(g->msrpm, R1_MSR_VM_HSAVE_PA, true, true);

	/* Permanent Ring -1 Host root page table (never freed when insmod exits!) */
	pg = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!pg)
		return -ENOMEM;
	g->host_root_pgt = page_address(pg);
	g->host_cr3 = page_to_phys(pg);
	r1_svm_sync_host_pgt(g);

	/* Dedicated NPT-isolated canary page for live #NPF isolation self-tests */
	pg = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!pg)
		return -ENOMEM;
	g->canary_page = page_address(pg);
	g->canary_gpa = page_to_phys(pg);
	g->canary_magic = 0xD0022A11C0DEC0DEULL;
	*(u64 *)g->canary_page = g->canary_magic;

	/* Allocate per-CPU isolated resources indexed by logical CPU ID (0..nr_cpu_ids-1) */
	for_each_possible_cpu(cpu) {
		struct r1_cpu *c;
		struct page *p_gvmcb, *p_hvmcb, *p_hsave, *p_stk, *p_xs, *p_cpu;
		unsigned int xs_order = get_order(xsave_max);

		if (cpu >= g->nr_cpus)
			break;

		p_cpu = alloc_pages_node(cpu_to_node(cpu), GFP_KERNEL | __GFP_ZERO, 0);
		p_gvmcb = alloc_pages_node(cpu_to_node(cpu), GFP_KERNEL | __GFP_ZERO, 0);
		p_hvmcb = alloc_pages_node(cpu_to_node(cpu), GFP_KERNEL | __GFP_ZERO, 0);
		p_hsave = alloc_pages_node(cpu_to_node(cpu), GFP_KERNEL | __GFP_ZERO, 0);
		p_stk = alloc_pages_node(cpu_to_node(cpu), GFP_KERNEL | __GFP_ZERO, R1_HOST_STACK_ORDER);
		p_xs = alloc_pages_node(cpu_to_node(cpu), GFP_KERNEL | __GFP_ZERO, xs_order);
		if (!p_cpu || !p_gvmcb || !p_hvmcb || !p_hsave || !p_stk || !p_xs) {
			if (p_cpu) __free_pages(p_cpu, 0);
			if (p_gvmcb) __free_pages(p_gvmcb, 0);
			if (p_hvmcb) __free_pages(p_hvmcb, 0);
			if (p_hsave) __free_pages(p_hsave, 0);
			if (p_stk) __free_pages(p_stk, R1_HOST_STACK_ORDER);
			if (p_xs) __free_pages(p_xs, xs_order);
			return -ENOMEM;
		}

		c = (struct r1_cpu *)page_address(p_cpu);
		c->cpu_id = cpu;
		c->apic_id = cpu_data(cpu).topo.apicid;
		c->guest_vmcb = (r1_vmcb_t *)page_address(p_gvmcb);
		c->guest_vmcb_pa = page_to_phys(p_gvmcb);
		c->host_vmcb = (r1_vmcb_t *)page_address(p_hvmcb);
		c->host_vmcb_pa = page_to_phys(p_hvmcb);
		c->hsave = page_address(p_hsave);
		c->hsave_pa = page_to_phys(p_hsave);
		c->host_stack = page_address(p_stk);
		c->host_stack_top = (u64)c->host_stack + R1_HOST_STACK_SIZE;
		c->host_cr3 = g->host_cr3;
		c->xsave_area = page_address(p_xs);
		c->xsave_size = xsave_max;
		c->preempt_cnt_gva = (u64)&per_cpu(__preempt_count, cpu);
		c->fault_pkt = kzalloc_node(sizeof(*c->fault_pkt), GFP_KERNEL, cpu_to_node(cpu));
		if (!c->fault_pkt)
			return -ENOMEM;

		g_r0_ctl.fault_pkts[cpu] = c->fault_pkt;
		g->cpus[cpu] = c;
	}

	return 0;
}

void r1_svm_free_cpus(struct r1_global *g)
{
	u32 i;

	for (i = 0; i < g->nr_cpus; i++) {
		struct r1_cpu *c = g->cpus[i];
		if (!c)
			continue;
		kfree(c->fault_pkt);
		if (c->xsave_area)
			free_pages((unsigned long)c->xsave_area, get_order(c->xsave_size));
		if (c->host_stack)
			free_pages((unsigned long)c->host_stack, R1_HOST_STACK_ORDER);
		if (c->hsave)
			free_page((unsigned long)c->hsave);
		if (c->host_vmcb)
			free_page((unsigned long)c->host_vmcb);
		if (c->guest_vmcb)
			free_page((unsigned long)c->guest_vmcb);
		free_page((unsigned long)c);
		g_r0_ctl.fault_pkts[i] = NULL;
		g->cpus[i] = NULL;
	}
	if (g->lapic_mmio_va) {
		iounmap((void __iomem *)g->lapic_mmio_va);
		g->lapic_mmio_va = 0;
	}
	if (g->canary_page) {
		free_page((unsigned long)g->canary_page);
		g->canary_page = NULL;
	}
	if (g->host_root_pgt) {
		free_page((unsigned long)g->host_root_pgt);
		g->host_root_pgt = NULL;
	}
	if (g->msrpm) {
		free_pages((unsigned long)g->msrpm, R1_MSRPM_ORDER);
		g->msrpm = NULL;
	}
}

/* ============================================================================
 * Segment Descriptor Capture & Per-CPU VMCB Setup
 * ============================================================================ */
static void capture_seg_from_gdt(u16 sel, const struct desc_ptr *gdtr, r1_vmcb_seg_t *seg)
{
	u16 idx = sel & ~7U;

	seg->selector = sel;
	if (sel == 0 || (u32)idx + 7U > gdtr->size) {
		seg->attrib = 0;
		seg->limit = 0;
		seg->base = 0;
		return;
	}

	{
		const u64 *gdt = (const u64 *)gdtr->address;
		u64 d = gdt[idx >> 3];
		u32 limit = (u32)((d & 0xFFFFULL) | (((d >> 48) & 0xFULL) << 16));
		u16 attrib = (u16)(((d >> 40) & 0xFFULL) | (((d >> 52) & 0xFULL) << 8));
		u64 base = ((d >> 16) & 0xFFFFFFULL) | (((d >> 56) & 0xFFULL) << 24);

		/* Granularity bit (G=1) scales limit to 4 KiB pages */
		if (attrib & (1U << 11))
			limit = (limit << 12) | 0xFFFU;
		seg->attrib = attrib;
		seg->limit = limit;
		seg->base = base;
	}
}

static u32 compute_exception_intercepts(const struct r1_global *g)
{
	/* Always intercept rare fatal hardware exceptions: #DE (0), #UD (6), #DF (8).
	 * NEVER intercept #PF (14) by default (0 VMEXITs on normal Linux paging!),
	 * ONLY intercept #PF in opt-in R1_MODE_STRICT_PF diagnostic mode. */
	u32 mask = (1U << 0) | (1U << 6) | (1U << 8);
	if (g->policy.mode == R1_MODE_STRICT_PF)
		mask |= (1U << 14);
	return mask;
}

static void setup_guest_vmcb(struct r1_global *g, struct r1_cpu *c)
{
	r1_vmcb_t *v = c->guest_vmcb;
	struct desc_ptr gdtr, idtr;
	u16 cs_sel, ds_sel, es_sel, ss_sel;
	u64 cr0, cr2, cr3, cr4, dr6, dr7, efer, pat;

	memset(v, 0, sizeof(*v));
	memset(c->host_vmcb, 0, sizeof(*c->host_vmcb));

	/* Capture FS, GS, TR, LDTR, KERNEL_GS_BASE, STAR, LSTAR, CSTAR, SFMASK, SYSENTER_* */
	asm volatile("vmsave" :: "a"(c->guest_vmcb_pa) : "memory");

	asm volatile("sgdt %0" : "=m"(gdtr));
	asm volatile("sidt %0" : "=m"(idtr));
	asm volatile("mov %%cs, %0" : "=r"(cs_sel));
	asm volatile("mov %%ds, %0" : "=r"(ds_sel));
	asm volatile("mov %%es, %0" : "=r"(es_sel));
	asm volatile("mov %%ss, %0" : "=r"(ss_sel));

	capture_seg_from_gdt(cs_sel, &gdtr, &v->save.cs);
	capture_seg_from_gdt(ds_sel, &gdtr, &v->save.ds);
	capture_seg_from_gdt(es_sel, &gdtr, &v->save.es);
	capture_seg_from_gdt(ss_sel, &gdtr, &v->save.ss);

	v->save.gdtr.limit = gdtr.size;
	v->save.gdtr.base  = gdtr.address;
	v->save.idtr.limit = idtr.size;
	v->save.idtr.base  = idtr.address;

	asm volatile("mov %%cr0, %0" : "=r"(cr0));
	asm volatile("mov %%cr2, %0" : "=r"(cr2));
	asm volatile("mov %%cr3, %0" : "=r"(cr3));
	asm volatile("mov %%cr4, %0" : "=r"(cr4));
	asm volatile("mov %%dr6, %0" : "=r"(dr6));
	asm volatile("mov %%dr7, %0" : "=r"(dr7));
	efer = r1_rdmsr_raw(R1_MSR_EFER) | R1_EFER_SVME;
	pat  = r1_rdmsr_raw(R1_MSR_PAT);

	v->save.cpl   = 0;
	v->save.efer  = efer;
	v->save.cr0   = cr0;
	v->save.cr2   = cr2;
	v->save.cr3   = cr3;
	v->save.cr4   = cr4;
	v->save.dr6   = dr6;
	v->save.dr7   = dr7;
	v->save.g_pat = pat;

	/* Control area: minimal intercepts for negligible steady-state overhead.
	 * Note: INTERCEPT_NMI is 0 so normal perf/watchdog NMIs incur 0 VMEXITs;
	 * Ring -1 SMP rendezvous NMIs enter via NMI_FLAG_FIRST -> VMMCALL(R1_HC_RZV_JOIN). */
	v->control.intercept_exceptions = compute_exception_intercepts(g);
	v->control.intercept_misc1 = R1_INTERCEPT_CPUID | R1_INTERCEPT_MSR_PROT |
				     R1_INTERCEPT_SHUTDOWN;
	v->control.intercept_misc2 = R1_INTERCEPT_VMRUN | R1_INTERCEPT_VMMCALL |
				     R1_INTERCEPT_VMLOAD | R1_INTERCEPT_VMSAVE |
				     R1_INTERCEPT_STGI | R1_INTERCEPT_CLGI |
				     R1_INTERCEPT_SKINIT;
	v->control.msrpm_base_pa = g->msrpm_pa;
	v->control.guest_asid = 1;
	v->control.tlb_control = R1_TLB_CTL_FLUSH_ASID;
	v->control.np_enable = 1;
	v->control.n_cr3 = g->npt.pml4_pa;
	v->control.clean = 0; /* First entry loads full VMCB; subsequent exits use VMCB_CLEAN */

	/* Enable Zen 4/5 hardware SVM accelerators when supported */
	if (g->svm_features & R1_FEAT_VGIF)
		v->control.int_ctl |= R1_V_GIF_ENABLE | R1_V_GIF_MASK;
	if (g->svm_features & R1_FEAT_V_VMSAVE_VMLOAD)
		v->control.misc_ctl2 |= R1_MISC2_V_VMLOAD_VMSAVE;
}

/* ============================================================================
 * Ring -1 Lock-Free Event Ring Recorder (Host Mode safe)
 * ============================================================================ */
notrace void r1_record_event(struct r1_global *g, const struct r1_event_uapi *ev)
{
	u64 seq;
	struct r1_event_uapi *slot;

	if (!g || !ev)
		return;
	seq = (u64)atomic64_inc_return(&g->event_seq);
	slot = &g->events[(seq - 1ULL) % R1_EVENT_RING_CAP];
	*slot = *ev;
	slot->seq = seq;
}

/* ============================================================================
 * Ring -1 Host Mode VMEXIT Dispatcher (runs with GIF=0, Host CR3, Host Stack)
 * ============================================================================ */
static notrace inline void inject_exception(r1_vmcb_t *v, u32 vec, bool has_err, u32 err)
{
	u64 inj = (u64)(vec & 0xFFU) | R1_EVTINJ_TYPE_EXCP | R1_EVTINJ_VALID;
	if (has_err)
		inj |= R1_EVTINJ_EV | ((u64)err << 32);
	v->control.eventinj = inj;
}

static notrace inline void inject_nmi(r1_vmcb_t *v)
{
	v->control.eventinj = 2ULL | R1_EVTINJ_TYPE_NMI | R1_EVTINJ_VALID;
}

static notrace inline void advance_rip(r1_vmcb_t *v, u64 fallback_len)
{
	if (v->control.next_rip != 0)
		v->save.rip = v->control.next_rip;
	else
		v->save.rip += fallback_len;
}

/* M3 will implement full Tier 0/Tier 1 escalation here; M2 provides core fast-path */
static notrace int handle_vmmcall(struct r1_global *g, struct r1_cpu *c)
{
	r1_vmcb_t *v = c->guest_vmcb;
	u64 cmd = v->save.rax;

	c->vmexit_vmmcall++;

	if (cmd == R1_HC_DEVIRT) {
		/* Allow only Ring 0 to devirtualize */
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0); /* #GP(0) */
			return 0;
		}
		advance_rip(v, 3);
		v->save.rax = 0;
		c->virtualized = 0;
		c->in_ring1 = 0;
		return 1; /* Signal assembly to exit SVM cleanly! */
	}

	if (cmd == R1_HC_PING) {
		v->save.rax = R1_VMMCALL_MAGIC_RET;
		c->regs.rbx = (u64)atomic64_read(&g->faults_healed);
		c->regs.rcx = (u64)c->cpu_id;
		c->regs.rdx = (u64)c->apic_id;
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_GET_STATS) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		{
			struct r1_status_uapi *dst = (struct r1_status_uapi *)c->regs.rbx;
			if (dst) {
				r1_fill_status_uapi(dst);
				v->save.rax = 0;
			} else {
				v->save.rax = (u64)-EINVAL;
			}
		}
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_GET_CANARY_GPA) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		/* If RBX==1, return loaded .r1m model sample GPA + worker job count for M4 test! */
		if (c->regs.rbx == 1ULL) {
			v->save.rax = g->llm_model_sample_gpa;
			c->regs.rbx = (u64)atomic64_read(&g->llm_worker_jobs);
			c->regs.rcx = (u64)atomic64_read(&g->npf_violations);
			c->regs.rdx = (u64)atomic64_read(&g->llm_inferences);
		} else {
			v->save.rax = g->canary_gpa;
			c->regs.rbx = *(const volatile u64 *)g->canary_page;
			c->regs.rcx = (u64)atomic64_read(&g->npf_violations);
		}
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_SET_MODE) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		{
			u32 new_mode = (u32)c->regs.rbx;
			u32 i;
			if (new_mode <= R1_MODE_STRICT_PF) {
				g->policy.mode = new_mode;
				for (i = 0; i < g->nr_cpus; i++) {
					if (g->cpus[i])
						g->cpus[i]->need_intercept_sync = 1;
				}
				v->control.intercept_exceptions = compute_exception_intercepts(g);
				c->dirty_clean_mask |= R1_VMCB_CLEAN_I;
				v->save.rax = 0;
			} else {
				v->save.rax = (u64)-EINVAL;
			}
		}
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_ESCALATE_FAULT) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		r1_surgeon_handle_escalated_fault(g, c, (struct r1_fault_packet *)c->regs.rbx);
		v->save.rax = 0;
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_READ_EVENTS) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		v->save.rax = r1_surgeon_read_events(g, c->regs.rbx,
						     (struct r1_event_uapi *)c->regs.rcx,
						     (u32)c->regs.rdx);
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_READ_PATCHES) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		v->save.rax = r1_surgeon_read_patches(g,
						      (struct r1_patch_entry_uapi *)c->regs.rbx,
						      (u32)c->regs.rcx);
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_ROLLBACK_PATCH) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		v->save.rax = r1_surgeon_rollback_patch(g, c, (u32)c->regs.rbx);
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_SET_POLICY) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		if (c->regs.rcx == 0)
			r1_surgeon_set_policy(g, (const struct r1_policy_uapi *)c->regs.rbx);
		else
			r1_surgeon_get_policy(g, (struct r1_policy_uapi *)c->regs.rbx);
		v->control.intercept_exceptions = compute_exception_intercepts(g);
		c->dirty_clean_mask |= R1_VMCB_CLEAN_I;
		v->save.rax = 0;
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_SYNC_MOD_TABLE) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		if (g->mod_snap && c->regs.rbx) {
			r1_memcpy(g->mod_snap, (const void *)c->regs.rbx, sizeof(*g->mod_snap));
			/* Also refresh upper-half kernel PGD entries in Host CR3 for newly loaded modules */
			{
				const u64 *guest_pgt = (const u64 *)(g->page_offset_base +
								     (v->save.cr3 & R1_PT_ADDR_MASK));
				u64 *host_pgt = (u64 *)g->host_root_pgt;
				r1_memcpy(&host_pgt[256], &guest_pgt[256], 256 * sizeof(u64));
			}
			v->save.rax = 0;
		} else {
			v->save.rax = (u64)-EINVAL;
		}
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_RZV_JOIN) {
		if (v->save.cpl != 0) {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		r1_rendezvous_worker_join(g, c);
		v->save.rax = 0;
		advance_rip(v, 3);
		return 0;
	}

	if (cmd == R1_HC_NPT_FLUSH) {
		if (v->save.cpl == 0) {
			c->need_tlb_flush = 1;
			c->dirty_clean_mask |= R1_VMCB_CLEAN_NP;
			v->save.rax = 0;
		} else {
			inject_exception(v, 13, true, 0);
			return 0;
		}
		advance_rip(v, 3);
		return 0;
	}

	/* Non-DrOzzy VMMCALL (e.g. KVM PV IPI / PV spinlock kick when running nested):
	 * forward transparently to the outer hypervisor if nested; else return -ENOSYS. */
	if (g->nested_under_hv) {
		u64 nr  = v->save.rax;
		u64 a0  = c->regs.rbx;
		u64 a1  = c->regs.rcx;
		u64 a2  = c->regs.rdx;
		u64 a3  = c->regs.rsi;

		asm volatile("vmmcall"
			     : "+a"(nr), "+b"(a0), "+c"(a1), "+d"(a2), "+S"(a3)
			     :
			     : "memory");
		v->save.rax = nr;
		c->regs.rbx = a0;
		c->regs.rcx = a1;
		c->regs.rdx = a2;
		c->regs.rsi = a3;
	} else {
		v->save.rax = (u64)-ENOSYS;
	}
	advance_rip(v, 3);
	return 0;
}

notrace int r1_handle_vmexit(struct r1_cpu *c)
{
	struct r1_global *g = g_r1;
	r1_vmcb_t *v = c->guest_vmcb;
	u64 code  = v->control.exitcode;
	u64 info1 = v->control.exitinfo1;
	u64 info2 = v->control.exitinfo2;
	int devirt = 0;

	c->in_ring1 = 1;
	c->vmexit_total++;
	c->dirty_clean_mask = 0;

	/* Refresh exception intercept mask if mode changed on another CPU */
	if (unlikely(c->need_intercept_sync)) {
		c->need_intercept_sync = 0;
		v->control.intercept_exceptions = compute_exception_intercepts(g);
		c->dirty_clean_mask |= R1_VMCB_CLEAN_I;
	}

	switch (code) {
	case R1_VMEXIT_CPUID: {
		u32 leaf = (u32)v->save.rax;
		u32 sub  = (u32)c->regs.rcx;
		u32 a, b, cc, d;

		c->vmexit_cpuid++;
		if (leaf == R1_CPUID_LEAF) {
			a = R1_CPUID_LEAF;
			b = R1_CPUID_SIG_EBX;
			cc = R1_CPUID_SIG_ECX;
			d = R1_CPUID_SIG_EDX;
		} else {
			r1_cpuid_raw(leaf, sub, &a, &b, &cc, &d);
			/* Hide AMD SVM feature bit from Ring 0 */
			if (leaf == 0x80000001U)
				cc &= ~(1U << 2);
		}
		v->save.rax = a;
		c->regs.rbx = b;
		c->regs.rcx = cc;
		c->regs.rdx = d;
		advance_rip(v, 2);
		break;
	}

	case R1_VMEXIT_MSR: {
		u32 msr = (u32)c->regs.rcx;
		bool is_write = (info1 != 0);

		c->vmexit_msr++;
		if (msr == R1_MSR_EFER) {
			if (!is_write) {
				u64 val = v->save.efer & ~R1_EFER_SVME;
				v->save.rax = (u32)val;
				c->regs.rdx = (u32)(val >> 32);
			} else {
				u64 val = ((u64)(u32)c->regs.rdx << 32) | (u32)v->save.rax;
				v->save.efer = val | R1_EFER_SVME;
				c->dirty_clean_mask |= R1_VMCB_CLEAN_CRX;
			}
		} else if (msr == R1_MSR_VM_CR) {
			if (!is_write) {
				u64 val = r1_rdmsr_raw(R1_MSR_VM_CR) | R1_VM_CR_SVMDIS;
				v->save.rax = (u32)val;
				c->regs.rdx = (u32)(val >> 32);
			}
			/* Ignore Ring 0 writes to VM_CR */
		} else if (msr == R1_MSR_VM_HSAVE_PA) {
			if (!is_write) {
				v->save.rax = 0;
				c->regs.rdx = 0;
			}
			/* Reject/ignore Ring 0 tamper with HSAVE_PA */
		} else {
			if (!is_write) {
				u64 val = r1_rdmsr_raw(msr);
				v->save.rax = (u32)val;
				c->regs.rdx = (u32)(val >> 32);
			} else {
				u64 val = ((u64)(u32)c->regs.rdx << 32) | (u32)v->save.rax;
				r1_wrmsr_raw(msr, val);
			}
		}
		advance_rip(v, 2);
		break;
	}

	case R1_VMEXIT_VMMCALL:
		devirt = handle_vmmcall(g, c);
		break;

	case R1_VMEXIT_NMI:
		c->vmexit_nmi++;
		/* Absorb Ring -1 SMP rendezvous NMIs; re-inject normal Linux NMIs transparently */
		if (!r1_rendezvous_handle_nmi(g, c))
			inject_nmi(v);
		break;

	case R1_VMEXIT_NPF: {
		struct r1_event_uapi ev;

		c->vmexit_npf++;
		atomic64_inc(&g->npf_violations);
		memset(&ev, 0, sizeof(ev));
		ev.cpu = c->cpu_id;
		ev.apic_id = c->apic_id;
		ev.vector = 14;
		ev.source = R1_SRC_NPF;
		ev.action = R1_ACT_NPF_VIOLATION;
		ev.tier = R1_TIER_POLICY;
		ev.cpl = v->save.cpl;
		ev.error_code = info1;
		ev.cr2 = info2;
		ev.rip_gva = v->save.rip;
		ev.rip_gpa = info2;
		r1_memcpy(ev.diagnosis, "NPT isolation violation blocked (#NPF -> #GP(0))", 49);
		r1_record_event(g, &ev);

		/* Block access completely (do NOT advance RIP, do NOT map page); inject #GP(0) */
		inject_exception(v, 13, true, 0);
		break;
	}

	case R1_VMEXIT_EXCP_DE:
		c->vmexit_de++;
		if (r1_surgeon_handle_hw_fault(g, c, 0, 0, 0, R1_SRC_HW_VMEXIT) == 0)
			inject_exception(v, 0, false, 0);
		break;

	case R1_VMEXIT_EXCP_UD:
		c->vmexit_ud++;
		if (r1_surgeon_handle_hw_fault(g, c, 6, 0, 0, R1_SRC_HW_VMEXIT) == 0)
			inject_exception(v, 6, false, 0);
		break;

	case R1_VMEXIT_EXCP_DF:
		c->vmexit_df++;
		r1_surgeon_handle_hw_fault(g, c, 8, info1, 0, R1_SRC_HW_VMEXIT);
		inject_exception(v, 8, true, (u32)info1);
		break;

	case R1_VMEXIT_EXCP_PF:
		c->vmexit_pf++;
		if (r1_surgeon_handle_hw_fault(g, c, 14, info1, info2, R1_SRC_STRICT_PF) == 0) {
			v->save.cr2 = info2;
			c->dirty_clean_mask |= R1_VMCB_CLEAN_CR2;
			inject_exception(v, 14, true, (u32)info1);
		}
		break;

	case R1_VMEXIT_VMRUN:
	case R1_VMEXIT_VMLOAD:
	case R1_VMEXIT_VMSAVE:
	case R1_VMEXIT_STGI:
	case R1_VMEXIT_CLGI:
	case R1_VMEXIT_SKINIT:
		/* SVM is hidden from Ring 0 -> inject #UD */
		inject_exception(v, 6, false, 0);
		break;

	default:
		/* Fallback: inject #GP(0) rather than hanging host */
		inject_exception(v, 13, true, 0);
		break;
	}

	if (!devirt) {
		if (c->need_tlb_flush) {
			c->need_tlb_flush = 0;
			v->control.tlb_control = R1_TLB_CTL_FLUSH_ASID;
		} else {
			v->control.tlb_control = R1_TLB_CTL_NONE;
		}

		/* VMCB_CLEAN optimization: keep clean bits set except explicitly dirtied state */
		if (g->svm_features & R1_FEAT_VMCB_CLEAN)
			v->control.clean = R1_VMCB_CLEAN_ALL & ~c->dirty_clean_mask;
		else
			v->control.clean = 0;
	}

	c->in_ring1 = 0;
	return devirt;
}

/* ============================================================================
 * Per-CPU Launch / Devirtualize & SMP Lifecycle Wrappers
 * ============================================================================ */
int r1_virtualize_cpu_local(unsigned int cpu_id)
{
	struct r1_cpu *c;
	unsigned long flags;
	u64 efer;
	int rc;

	if (!g_r1 || cpu_id >= g_r1->nr_cpus)
		return -EINVAL;
	c = g_r1->cpus[cpu_id];
	if (!c || c->virtualized)
		return 0;

	local_irq_save(flags);

	efer = r1_rdmsr_raw(R1_MSR_EFER);
	if (efer & R1_EFER_SVME) {
		local_irq_restore(flags);
		return -EBUSY;
	}

	/* Enable EFER.SVME and program VM_HSAVE_PA on this CPU */
	r1_wrmsr_raw(R1_MSR_EFER, efer | R1_EFER_SVME);
	r1_wrmsr_raw(R1_MSR_VM_HSAVE_PA, c->hsave_pa);

	c->apic_id = cpu_data(cpu_id).topo.apicid;
	setup_guest_vmcb(g_r1, c);
	c->virtualized = 1;

	/* Transparently launch this CPU into Guest Mode beneath Ring -1! */
	rc = r1_svm_launch_cpu_asm(c);
	/* NOTE: Now executing in Guest Mode with NPT ON — do NOT dereference g_r1 or c! */
	if (rc == 0)
		g_r0_ctl.cpu_virt[cpu_id] = true;

	local_irq_restore(flags);
	return rc;
}

void r1_devirtualize_cpu_local(unsigned int cpu_id)
{
	unsigned long flags;
	u64 rax = R1_HC_DEVIRT;

	if (cpu_id >= g_r0_ctl.nr_cpus || !g_r0_ctl.cpu_virt[cpu_id])
		return;

	local_irq_save(flags);
	/* VMMCALL transitions into Ring -1 .Ldevirt_exit, which clears EFER.SVME and jumps
	 * right to endbr64 below (satisfying CONFIG_X86_KERNEL_IBT=y)! */
	asm volatile(
		"vmmcall\n\t"
		"endbr64\n\t"
		: "+a"(rax)
		:
		: "rcx", "rdx", "rsi", "rdi", "memory"
	);
	g_r0_ctl.cpu_virt[cpu_id] = false;
	local_irq_restore(flags);
}

static void virt_cpu_ipi(void *info)
{
	atomic_t *err = (atomic_t *)info;
	int rc = r1_virtualize_cpu_local(smp_processor_id());
	if (rc != 0)
		atomic_cmpxchg(err, 0, rc);
}

static void devirt_cpu_ipi(void *info)
{
	(void)info;
	r1_devirtualize_cpu_local(smp_processor_id());
}

int r1_virtualize_all_cpus(void)
{
	atomic_t err = ATOMIC_INIT(0);
	int rc;

	/* Before on_each_cpu, NPT is OFF on all CPUs so accessing g_r1 is safe */
	r1_svm_sync_host_pgt(g_r1);
	g_r1->active = 1;
	g_r0_ctl.nr_cpus = g_r1->nr_cpus;
	g_r0_ctl.mode = g_r1->policy.mode;

	on_each_cpu(virt_cpu_ipi, &err, 1);
	/* NOTE: Online CPUs are now in Guest Mode (NPT ON) — do NOT touch g_r1 directly! */
	rc = atomic_read(&err);
	if (rc != 0) {
		on_each_cpu(devirt_cpu_ipi, NULL, 1);
		g_r0_ctl.active = false;
		g_r1->active = 0;
		return rc;
	}
	g_r0_ctl.active = true;
	return 0;
}

void r1_devirtualize_all_cpus(void)
{
	on_each_cpu(devirt_cpu_ipi, NULL, 1);
	g_r0_ctl.active = false;
	if (g_r1)
		g_r1->active = 0;
}

/* ============================================================================
 * Ring 0 Hypercall & Status Query Helpers
 * ============================================================================ */
bool r1_cpuid_hypervisor_present(void)
{
	u32 a, b, c, d;
	r1_cpuid_raw(R1_CPUID_LEAF, 0, &a, &b, &c, &d);
	return (b == R1_CPUID_SIG_EBX && c == R1_CPUID_SIG_ECX && d == R1_CPUID_SIG_EDX);
}

u64 r1_vmmcall_4(u64 rax, u64 rbx, u64 rcx, u64 rdx,
		 u64 *out_rbx, u64 *out_rcx, u64 *out_rdx)
{
	asm volatile("vmmcall"
		     : "+a"(rax), "+b"(rbx), "+c"(rcx), "+d"(rdx)
		     :
		     : "memory");
	if (out_rbx) *out_rbx = rbx;
	if (out_rcx) *out_rcx = rcx;
	if (out_rdx) *out_rdx = rdx;
	return rax;
}

void r1_fill_status_uapi(struct r1_status_uapi *st)
{
	u32 i;

	memset(st, 0, sizeof(*st));
	st->abi_version = R1_ABI_VERSION;
	if (!g_r1)
		return;

	st->active = g_r1->active;
	st->mode = g_r1->policy.mode;
	st->hard_halt_on_danger = g_r1->policy.hard_halt_on_danger;
	st->online_cpus = num_online_cpus();
	st->max_cpus = g_r1->nr_cpus;
	st->fb_hud_enabled = g_r1->fb_hud_enabled;
	st->svm_features = g_r1->svm_features;
	st->npt_mapped_bytes = g_r1->npt.mapped_limit;
	st->npt_isolated_pages = g_r1->npt.isolated_pages;

	for (i = 0; i < g_r1->nr_cpus; i++) {
		struct r1_cpu *c = g_r1->cpus[i];
		if (!c)
			continue;
		if (c->virtualized)
			st->virtualized_cpus++;
		st->total_vmexits  += c->vmexit_total;
		st->vmexit_cpuid   += c->vmexit_cpuid;
		st->vmexit_msr     += c->vmexit_msr;
		st->vmexit_vmmcall += c->vmexit_vmmcall;
		st->vmexit_pf      += c->vmexit_pf;
		st->vmexit_de      += c->vmexit_de;
		st->vmexit_ud      += c->vmexit_ud;
		st->vmexit_df      += c->vmexit_df;
		st->vmexit_nmi     += c->vmexit_nmi;
		st->vmexit_npf     += c->vmexit_npf;
	}

	st->faults_intercepted = (u64)atomic64_read(&g_r1->faults_intercepted);
	st->faults_healed      = (u64)atomic64_read(&g_r1->faults_healed);
	st->faults_audited     = (u64)atomic64_read(&g_r1->faults_audited);
	st->faults_passed      = (u64)atomic64_read(&g_r1->faults_passed);
	st->faults_halted      = (u64)atomic64_read(&g_r1->faults_halted);
	st->npf_violations     = (u64)atomic64_read(&g_r1->npf_violations);
	st->total_rollbacks    = (u64)atomic64_read(&g_r1->total_rollbacks);

	for (i = 0; i < g_r1->patch_count && i < R1_MAX_PATCH_LEDGER; i++) {
		if (g_r1->patches[i].active)
			st->active_patches++;
	}

	if (g_r1->llm.ready && g_r1->llm.hdr) {
		st->llm_ready = 1;
		st->llm_dim = g_r1->llm.hdr->dim;
		st->llm_layers = g_r1->llm.hdr->n_layers;
		st->llm_vocab = g_r1->llm.hdr->vocab_size;
		st->llm_model_bytes = g_r1->llm_model_bytes;
		st->llm_arena_bytes = g_r1->llm_arena_bytes;
		strscpy(st->llm_path, g_r1->llm_path, sizeof(st->llm_path));
	}
}
