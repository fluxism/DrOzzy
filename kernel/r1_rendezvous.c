/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_rendezvous.c — Deadlock-free Ring -1 SMP NMI Rendezvous.
 * Quiesces all other online virtualized CPUs inside Ring -1 (via x2APIC MSR or
 * xAPIC MMIO using each CPU's exact hardware APIC ID — supporting non-contiguous
 * Strix Point APIC IDs 0..7 and 16..31) for SMP-safe live .text patching and
 * on-demand Tier 1 parallel AVX2/FMA LLM matmul.
 *
 * Compiled with -fno-stack-protector (Host Mode safe).
 */
#include <linux/kernel.h>
#include <linux/atomic.h>
#include <asm/barrier.h>

#include "r1_internal.h"

#define LAPIC_ICR_LO 0x300U
#define LAPIC_ICR_HI 0x310U
/* Delivery mode NMI (4 << 8 = 0x400), Level Assert (0x4000), Edge Trigger (0) */
#define ICR_NMI_CMD  0x00004400U

static notrace inline u64 r1_rdtsc(void)
{
	u32 lo, hi;
	asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((u64)hi << 32) | lo;
}

static notrace inline void r1_serialize_cpu(void)
{
	u32 a = 0, b, c, d;
	asm volatile("cpuid" : "+a"(a), "=b"(b), "=c"(c), "=d"(d) :: "memory");
}

static notrace void send_nmi_to_apic(struct r1_global *g, u32 apic_id)
{
	if (g->x2apic_enabled) {
		u64 icr = ((u64)apic_id << 32) | (u64)ICR_NMI_CMD;
		/* x2APIC ICR requires mfence/lfence ordering before WRMSR */
		asm volatile("mfence\n\tlfence\n\twrmsr"
			     :: "c"(R1_MSR_X2APIC_ICR),
				"a"((u32)icr),
				"d"((u32)(icr >> 32))
			     : "memory");
	} else if (g->lapic_mmio_va) {
		volatile u32 *icr_hi = (volatile u32 *)(g->lapic_mmio_va + LAPIC_ICR_HI);
		volatile u32 *icr_lo = (volatile u32 *)(g->lapic_mmio_va + LAPIC_ICR_LO);
		u64 t0 = r1_rdtsc();

		while ((*icr_lo & (1U << 12)) && (r1_rdtsc() - t0) < 5000000ULL)
			cpu_relax();
		*icr_hi = apic_id << 24;
		*icr_lo = ICR_NMI_CMD;
	}
}

/* Called by non-leader CPUs upon NMI -> VMMCALL(R1_HC_RZV_JOIN) or lock spin loop */
notrace void r1_rendezvous_worker_join(struct r1_global *g, struct r1_cpu *c)
{
	struct r1_rendezvous *rzv = &g->rzv;
	u64 epoch = READ_ONCE(rzv->epoch);
	int my_llm_gen = atomic_read(&rzv->llm_gen);
	int my_tid;
	bool fpu_saved_ok = false;
	struct r1_fpu_saved fpu_s;

	if (c->nmi_serviced_epoch >= epoch)
		return;
	c->nmi_serviced_epoch = epoch;
	atomic_set(&g_r0_ctl.rzv_nmi_pending[c->cpu_id], 0);

	/* Save full Zen 5 XCR0/AVX-512 state ONCE per LLM rendezvous (not per matmul!) */
	if (atomic_read(&rzv->mode) == R1_RZV_MODE_LLM) {
		r1_host_fpu_enter(c, &fpu_s);
		fpu_saved_ok = true;
	}

	my_tid = atomic_inc_return(&rzv->arrived);

	/* Spin cleanly in Ring -1 until leader releases rendezvous, servicing any
	 * on-demand Tier 1 parallel LLM matmul jobs dispatched during this window! */
	while (atomic_read(&rzv->release_flag) == 0) {
		int cur_gen = atomic_read(&rzv->llm_gen);
		if (cur_gen != my_llm_gen && READ_ONCE(rzv->llm_fn) != NULL) {
			r1_parallel_fn_t fn = READ_ONCE(rzv->llm_fn);
			void *ctx = READ_ONCE(rzv->llm_ctx);
			int nthreads = atomic_read(&rzv->llm_workers);
			my_llm_gen = cur_gen;
			if (fn && fpu_saved_ok && my_tid > 0 && my_tid < nthreads)
				r1_llm_worker_exec(g, c, fn, my_tid, nthreads, ctx);
			atomic_inc(&rzv->llm_done);
		}
		cpu_relax();
	}

	if (fpu_saved_ok)
		r1_host_fpu_exit(c, &fpu_s);

	/* Serialize instruction fetch pipeline and flush guest ASID TLB before VMRUN */
	r1_serialize_cpu();
	c->need_tlb_flush = 1;
	atomic_inc(&rzv->exited);
}

/* Acquire global Ring -1 surgeon lock without deadlocking on concurrent fault storms! */
notrace void r1_surgeon_lock_acquire(struct r1_global *g, struct r1_cpu *c)
{
	struct r1_rendezvous *rzv = &g->rzv;

	while (atomic_cmpxchg(&rzv->lock, 0, 1) != 0) {
		/* If the current lock holder initiated a rendezvous, participate immediately! */
		if (atomic_read(&rzv->active) && c->nmi_serviced_epoch < READ_ONCE(rzv->epoch))
			r1_rendezvous_worker_join(g, c);
		cpu_relax();
	}
}

notrace void r1_surgeon_lock_release(struct r1_global *g)
{
	smp_mb();
	atomic_set(&g->rzv.lock, 0);
}

/* Quiesce all other virtualized online CPUs inside Ring -1.
 * Must be called while holding r1_surgeon_lock_acquire().
 * Returns total participating CPUs (1 = leader only, >1 = leader + workers). */
notrace int r1_rendezvous_begin(struct r1_global *g, struct r1_cpu *leader, u32 mode)
{
	struct r1_rendezvous *rzv = &g->rzv;
	u32 i;
	int expected = 0;
	u64 t0;

	rzv->leader_cpu = leader->cpu_id;
	WRITE_ONCE(rzv->epoch, rzv->epoch + 1ULL);
	leader->nmi_serviced_epoch = rzv->epoch;
	atomic_set(&rzv->mode, (int)mode);
	atomic_set(&rzv->arrived, 0);
	atomic_set(&rzv->exited, 0);
	atomic_set(&rzv->release_flag, 0);
	WRITE_ONCE(rzv->llm_fn, NULL);
	WRITE_ONCE(rzv->llm_ctx, NULL);

	for (i = 0; i < g->nr_cpus; i++) {
		struct r1_cpu *other = g->cpus[i];
		if (!other || i == leader->cpu_id || !READ_ONCE(other->virtualized))
			continue;
		expected++;
	}

	atomic_set(&rzv->expected, expected);
	smp_mb();
	atomic_set(&g_r0_ctl.rzv_active, 1);
	atomic_set(&rzv->active, 1);
	smp_mb();

	if (expected == 0)
		return 1;

	/* Send NMI IPI to every other virtualized CPU (by hardware APIC ID!) */
	for (i = 0; i < g->nr_cpus; i++) {
		struct r1_cpu *other = g->cpus[i];
		if (!other || i == leader->cpu_id || !READ_ONCE(other->virtualized))
			continue;
		atomic_set(&g_r0_ctl.rzv_nmi_pending[i], 1);
		if (!READ_ONCE(other->in_ring1))
			send_nmi_to_apic(g, other->apic_id);
	}

	/* Wait for all other virtualized CPUs to arrive in Ring -1 (bounded ~80ms timeout),
	 * with a 1ms retry nudge in case any peer was exiting a fast-path VMEXIT. */
	t0 = r1_rdtsc();
	{
		bool nudged = false;
		while (atomic_read(&rzv->arrived) < expected) {
			u64 elapsed = r1_rdtsc() - t0;
			if (!nudged && elapsed > 3000000ULL) {
				nudged = true;
				for (i = 0; i < g->nr_cpus; i++) {
					struct r1_cpu *other = g->cpus[i];
					if (!other || i == leader->cpu_id || !READ_ONCE(other->virtualized))
						continue;
					if (READ_ONCE(other->nmi_serviced_epoch) < rzv->epoch) {
						atomic_set(&g_r0_ctl.rzv_nmi_pending[i], 1);
						send_nmi_to_apic(g, other->apic_id);
					}
				}
			}
			if (elapsed > 250000000ULL)
				break;
			cpu_relax();
		}
	}

	return 1 + atomic_read(&rzv->arrived);
}

/* Release all quiesced CPUs back to Guest Mode with serializing I-cache/TLB flush. */
notrace void r1_rendezvous_end(struct r1_global *g, struct r1_cpu *leader)
{
	struct r1_rendezvous *rzv = &g->rzv;
	int arrived = atomic_read(&rzv->arrived);
	u64 t0;

	/* Serialize leader's own pipeline & mark leader TLB flush */
	r1_serialize_cpu();
	leader->need_tlb_flush = 1;

	smp_mb();
	atomic_set(&rzv->release_flag, 1);
	smp_mb();

	t0 = r1_rdtsc();
	while (atomic_read(&rzv->exited) < arrived) {
		if ((r1_rdtsc() - t0) > 150000000ULL)
			break;
		cpu_relax();
	}

	atomic_set(&rzv->active, 0);
	atomic_set(&g_r0_ctl.rzv_active, 0);
	smp_mb();
}

/* Handle VMEXIT_NMI in Host Mode.
 * Returns true if this NMI belonged to DrOzzy's Ring -1 rendezvous (absorbed);
 * returns false if it is a normal Linux NMI (caller must re-inject into guest). */
notrace bool r1_rendezvous_handle_nmi(struct r1_global *g, struct r1_cpu *c)
{
	struct r1_rendezvous *rzv = &g->rzv;

	if (atomic_read(&rzv->active) && c->nmi_serviced_epoch < READ_ONCE(rzv->epoch)) {
		WRITE_ONCE(c->nmi_suppress, 0);
		r1_rendezvous_worker_join(g, c);
		return true;
	}

	if (READ_ONCE(c->nmi_suppress)) {
		WRITE_ONCE(c->nmi_suppress, 0);
		return true;
	}

	return false;
}
