/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_patcher.c — Ring -1 Two-Tier Surgeon Engine, Metadata Verifier,
 * SMP-Quiesced Live Patcher, Patch Ledger & Rollback, and Event/Policy API.
 *
 * Compiled with -fno-stack-protector (Host Mode safe).
 */
#include <linux/kernel.h>
#include <linux/bug.h>
#include <asm/extable.h>

#include "r1_internal.h"

/* Weak/default Tier 1 LLM stubs (overridden cleanly in M4 by r1_llm_linux.c) */
void __weak r1_llm_worker_exec(struct r1_global *g, struct r1_cpu *c,
			       r1_parallel_fn_t fn, int tid, int nthreads, void *ctx)
{
	(void)g; (void)c; (void)fn; (void)tid; (void)nthreads; (void)ctx;
}

bool __weak r1_llm_try_triage(struct r1_global *g, struct r1_cpu *c,
			      const r1_fault_info_t *info, r1_verdict_t *out)
{
	(void)g; (void)c; (void)info; (void)out;
	return false;
}

static notrace inline u64 r1_rdtsc_now(void)
{
	u32 lo, hi;
	asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
	return ((u64)hi << 32) | lo;
}

static notrace void copy_str_safe(char *dst, const char *src, size_t cap)
{
	size_t i = 0;

	if (!dst || cap == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}
	while (src[i] && i + 1 < cap) {
		dst[i] = src[i];
		i++;
	}
	dst[i] = '\0';
}

/* ============================================================================
 * Host-Mode Metadata Lookups (_ASM_EXTABLE, __bug_table, module name)
 * ============================================================================ */
static notrace bool search_extable_range(u64 start, u64 count, u64 rip)
{
	const struct exception_table_entry *base = (const struct exception_table_entry *)start;
	u64 lo = 0, hi = count;

	if (!start || count == 0)
		return false;

	/* Linux extables are sorted by instruction address; binary search O(log N) */
	while (lo < hi) {
		u64 mid = lo + ((hi - lo) >> 1);
		const struct exception_table_entry *e = &base[mid];
		u64 addr = (u64)&e->insn + (s64)e->insn;

		if (addr == rip)
			return true;
		if (addr < rip)
			lo = mid + 1;
		else
			hi = mid;
	}
	return false;
}

static notrace bool r1_is_in_extable(const struct r1_global *g, u64 rip)
{
	const struct r1_mod_snapshot *snap = g->mod_snap;
	u32 i;

	if (!snap)
		return false;

	if (snap->core_ex_start && snap->core_ex_stop > snap->core_ex_start) {
		u64 cnt = (snap->core_ex_stop - snap->core_ex_start) /
			  sizeof(struct exception_table_entry);
		if (search_extable_range(snap->core_ex_start, cnt, rip))
			return true;
	}

	for (i = 0; i < snap->count && i < R1_MAX_MOD_SNAPSHOT; i++) {
		const struct r1_mod_entry *m = &snap->mods[i];
		if (m->extable_start && m->num_exentries > 0) {
			if (search_extable_range(m->extable_start, m->num_exentries, rip))
				return true;
		}
	}
	return false;
}

static notrace int search_bug_range(u64 start, u64 count, u64 rip)
{
	const struct bug_entry *base = (const struct bug_entry *)start;
	u64 i;

	if (!start || count == 0)
		return 0;

	for (i = 0; i < count; i++) {
		const struct bug_entry *b = &base[i];
#ifdef CONFIG_GENERIC_BUG_RELATIVE_POINTERS
		u64 addr = (u64)&b->bug_addr_disp + (s64)b->bug_addr_disp;
#else
		u64 addr = (u64)b->bug_addr;
#endif
		if (addr == rip)
			return (b->flags & BUGFLAG_WARNING) ? 1 : 2; /* 1=WARN, 2=FATAL BUG */
	}
	return 0;
}

static notrace int r1_lookup_bug_table(const struct r1_global *g, u64 rip)
{
	const struct r1_mod_snapshot *snap = g->mod_snap;
	u32 i;
	int res;

	if (!snap)
		return 0;

	if (snap->core_bug_start && snap->core_bug_stop > snap->core_bug_start) {
		u64 cnt = (snap->core_bug_stop - snap->core_bug_start) /
			  sizeof(struct bug_entry);
		res = search_bug_range(snap->core_bug_start, cnt, rip);
		if (res)
			return res;
	}

	for (i = 0; i < snap->count && i < R1_MAX_MOD_SNAPSHOT; i++) {
		const struct r1_mod_entry *m = &snap->mods[i];
		if (m->bug_table_start && m->num_bugs > 0) {
			res = search_bug_range(m->bug_table_start, m->num_bugs, rip);
			if (res)
				return res;
		}
	}
	return 0;
}

static notrace void r1_lookup_module_name(const struct r1_global *g, u64 rip,
					  char *mod_out, size_t cap)
{
	const struct r1_mod_snapshot *snap = g->mod_snap;
	u32 i;

	if (!mod_out || cap == 0)
		return;
	mod_out[0] = '\0';
	if (!snap)
		return;

	for (i = 0; i < snap->count && i < R1_MAX_MOD_SNAPSHOT; i++) {
		const struct r1_mod_entry *m = &snap->mods[i];
		if ((rip >= m->text_start && rip < m->text_end) ||
		    (rip >= m->init_start && rip < m->init_end)) {
			copy_str_safe(mod_out, m->name, cap);
			return;
		}
	}
	copy_str_safe(mod_out, "vmlinux", cap);
}

/* ============================================================================
 * Patch Ledger Helpers (called under global Ring -1 surgeon lock)
 * ============================================================================ */
static notrace struct r1_patch_record *find_active_patch_at_rip(struct r1_global *g, u64 rip_gva)
{
	u32 i;

	for (i = 0; i < g->patch_count && i < R1_MAX_PATCH_LEDGER; i++) {
		if (g->patches[i].active && g->patches[i].rip_gva == rip_gva)
			return &g->patches[i];
	}
	return NULL;
}

static notrace u32 record_patch_ledger(struct r1_global *g, const r1_fault_info_t *info,
				       const r1_verdict_t *v, u64 cr3, u64 cr4, u64 ts)
{
	struct r1_patch_record *rec;
	u32 idx;

	if (g->patch_count < R1_MAX_PATCH_LEDGER) {
		idx = g->patch_count++;
	} else {
		/* Reuse oldest inactive slot, else overwrite ring slot 0 */
		idx = 0;
		for (u32 i = 0; i < R1_MAX_PATCH_LEDGER; i++) {
			if (!g->patches[i].active) {
				idx = i;
				break;
			}
		}
	}

	rec = &g->patches[idx];
	r1_memset(rec, 0, sizeof(*rec));
	rec->id = ++g->patch_next_id;
	rec->active = 1;
	rec->vector = info->vector;
	rec->len = v->patch_len;
	rec->timestamp_ns = ts;
	rec->rip_gva = info->rip_gva;
	rec->rip_gpa = info->rip_gpa;
	rec->guest_cr3 = cr3;
	rec->guest_cr4 = cr4;
	r1_memcpy(rec->orig_bytes, info->orig_bytes, v->patch_len);
	r1_memcpy(rec->patch_bytes, v->patch_bytes, v->patch_len);
	copy_str_safe(rec->symbol, info->symbol, sizeof(rec->symbol));
	copy_str_safe(rec->module, info->module, sizeof(rec->module));
	copy_str_safe(rec->reason, v->diagnosis, sizeof(rec->reason));
	return rec->id;
}

static notrace void log_fault_event(struct r1_global *g, struct r1_cpu *c,
				    const r1_fault_info_t *info, const r1_verdict_t *v,
				    u32 patch_id, u32 elapsed_us)
{
	struct r1_event_uapi ev;

	r1_memset(&ev, 0, sizeof(ev));
	ev.timestamp_ns = r1_rdtsc_now();
	ev.cpu = c->cpu_id;
	ev.apic_id = c->apic_id;
	ev.vector = info->vector;
	ev.source = info->source;
	ev.action = v->action;
	ev.tier = v->tier;
	ev.cpl = info->cpl;
	ev.patch_id = patch_id;
	ev.error_code = info->error_code;
	ev.cr2 = info->cr2;
	ev.rip_gva = info->rip_gva;
	ev.rip_gpa = info->rip_gpa;
	ev.ctx_flags = info->ctx_flags;
	ev.insn_len = info->orig_len;
	ev.patch_len = v->patch_len;
	ev.elapsed_us = elapsed_us;
	r1_memcpy(ev.orig_bytes, info->orig_bytes, min_t(size_t, info->orig_len, 16));
	r1_memcpy(ev.patch_bytes, v->patch_bytes, min_t(size_t, v->patch_len, 16));
	copy_str_safe(ev.symbol, info->symbol, sizeof(ev.symbol));
	copy_str_safe(ev.module, info->module, sizeof(ev.module));
	copy_str_safe(ev.diagnosis, v->diagnosis, sizeof(ev.diagnosis));
	r1_record_event(g, &ev);
	r1_fb_hud_on_event(g, &ev);
}

/* ============================================================================
 * Core Triage + SMP-Quiesced Patch Application (Shared by HW & Escalated Paths)
 * ============================================================================ */
static notrace u32 execute_surgeon_pipeline(struct r1_global *g, struct r1_cpu *c,
					    r1_fault_info_t *info, u64 cr3, u64 cr4,
					    r1_verdict_t *verdict_out)
{
	u64 t0 = r1_rdtsc_now();
	u32 patch_id = 0;
	u8 live_bytes[16];
	int ilen;
	struct r1_patch_record *existing;
	u32 elapsed_us;

	r1_memset(verdict_out, 0, sizeof(*verdict_out));
	atomic64_inc(&g->faults_intercepted);

	/* Serialize concurrent multi-core fault storms deadlock-freely! */
	r1_surgeon_lock_acquire(g, c);

	/* 1. Concurrent storm idempotency check: did another CPU just patch this exact RIP? */
	existing = find_active_patch_at_rip(g, info->rip_gva);
	if (existing && g->policy.mode != R1_MODE_AUDIT) {
		r1_memset(live_bytes, 0, sizeof(live_bytes));
		if (r1_guest_read_bytes(cr3, cr4, info->rip_gva, live_bytes, existing->len) &&
		    r1_memcmp(live_bytes, existing->patch_bytes, existing->len) == 0) {
			/* Already patched by peer core! Flush our local TLB/pipeline and resume. */
			c->need_tlb_flush = 1;
			verdict_out->action = R1_ACT_PATCH_BYTES;
			verdict_out->tier = R1_TIER_DETERMINISTIC;
			verdict_out->patch_len = (u8)existing->len;
			verdict_out->zero_rdx = (info->vector == 0);
			r1_memcpy(verdict_out->patch_bytes, existing->patch_bytes, existing->len);
			copy_str_safe(verdict_out->diagnosis,
				      "Concurrent fault already healed by peer CPU; synced TLB & resuming.",
				      sizeof(verdict_out->diagnosis));
			patch_id = existing->id;
			atomic64_inc(&g->faults_healed);
			elapsed_us = (u32)((r1_rdtsc_now() - t0) / 2500ULL);
			log_fault_event(g, c, info, verdict_out, patch_id, elapsed_us);
			r1_surgeon_lock_release(g);
			return patch_id;
		}
	}

	/* 2. Translate RIP & read exact live faulting machine bytes */
	if (r1_guest_gva_to_gpa(cr3, cr4, info->rip_gva, r1_host_phys_read_u64, g,
				&info->rip_gpa, NULL)) {
		r1_memset(live_bytes, 0, sizeof(live_bytes));
		if (r1_guest_read_bytes(cr3, cr4, info->rip_gva, live_bytes, 15) ||
		    r1_guest_read_bytes(cr3, cr4, info->rip_gva, live_bytes, 2)) {
			ilen = r1_x86_decode_len(live_bytes, 15);
			if (ilen > 0 && ilen <= 15) {
				r1_memcpy(info->orig_bytes, live_bytes, (size_t)ilen);
				info->orig_len = (u8)ilen;
				info->ctx_flags |= R1_CTX_OBS_COMPLETE;
			}
		}
	}

	/* 3. Independent Ring -1 verification of extable/bug_table/module/denylist */
	if (r1_is_in_extable(g, info->rip_gva))
		info->ctx_flags |= R1_CTX_EXTABLE;
	{
		int bt = r1_lookup_bug_table(g, info->rip_gva);
		if (bt == 1)
			info->ctx_flags |= R1_CTX_BUG_WARN;
		else if (bt == 2)
			info->ctx_flags |= R1_CTX_BUG_FATAL;
	}
	if (info->module[0] == '\0')
		r1_lookup_module_name(g, info->rip_gva, info->module, sizeof(info->module));
	if (r1_policy_is_denylisted(&g->policy, info->module, info->symbol))
		info->ctx_flags |= R1_CTX_DENYLISTED;
	if (r1_policy_is_allowlisted(&g->policy, info->module, info->symbol))
		info->ctx_flags |= R1_CTX_ALLOWLISTED;

	/* 4. Two-Tier Fault Triage:
	 *    - Tier 1 (Optional .r1m LLM) runs first if loaded & fault passes hard safety gate.
	 *    - Tier 0 (Deterministic Fast-Path Surgeon) runs whenever no LLM loaded OR as
	 *      safety-net fallback if an untuned Tier 1 LLM fails to emit a valid patch.
	 *    Both tiers enforce the IDENTICAL non-overridable Ring -1 hard safety policy! */
	if (r1_llm_try_triage(g, c, info, verdict_out)) {
		if (verdict_out->tier == R1_TIER_LLM &&
		    verdict_out->action != R1_ACT_PATCH_BYTES &&
		    verdict_out->action != R1_ACT_AUDIT_ONLY &&
		    verdict_out->action != R1_ACT_PASS_TO_LINUX) {
			r1_verdict_t t0_v;
			char llm_diag[96];

			copy_str_safe(llm_diag, verdict_out->diagnosis, sizeof(llm_diag));
			r1_tier0_triage(&g->policy, info, &t0_v);
			if (t0_v.action == R1_ACT_PATCH_BYTES || t0_v.action == R1_ACT_AUDIT_ONLY) {
				*verdict_out = t0_v;
				if (llm_diag[0]) {
					size_t p = 0;
					const char *pfx = "LLM: ";
					const char *mid = " | T0 fallback: ";
					char merged[160];
					while (*pfx && p + 1 < sizeof(merged)) merged[p++] = *pfx++;
					for (size_t k = 0; llm_diag[k] && p + 1 < sizeof(merged); k++)
						merged[p++] = llm_diag[k];
					while (*mid && p + 1 < sizeof(merged)) merged[p++] = *mid++;
					for (size_t k = 0; t0_v.diagnosis[k] && p + 1 < sizeof(merged); k++)
						merged[p++] = t0_v.diagnosis[k];
					merged[p] = '\0';
					copy_str_safe(verdict_out->diagnosis, merged, sizeof(verdict_out->diagnosis));
				}
			}
		}
	} else {
		r1_tier0_triage(&g->policy, info, verdict_out);
	}

	/* 5. If PATCH_BYTES approved, quiesce ALL CPUs via NMI Rendezvous & write patch safely */
	if (verdict_out->action == R1_ACT_PATCH_BYTES) {
		r1_rendezvous_begin(g, c, R1_RZV_MODE_QUIESCE);

		if (r1_guest_write_bytes_safe(g, cr3, cr4, info->rip_gva,
					      verdict_out->patch_bytes, verdict_out->patch_len)) {
			patch_id = record_patch_ledger(g, info, verdict_out, cr3, cr4, t0);
			atomic64_inc(&g->faults_healed);
		} else {
			verdict_out->action = R1_ACT_HALT_FOR_DUMP;
			verdict_out->patch_len = 0;
			copy_str_safe(verdict_out->diagnosis,
				      "Failed to write guest physical page; aborting patch safely.",
				      sizeof(verdict_out->diagnosis));
			atomic64_inc(&g->faults_halted);
		}

		r1_rendezvous_end(g, c);
	} else if (verdict_out->action == R1_ACT_AUDIT_ONLY) {
		atomic64_inc(&g->faults_audited);
	} else if (verdict_out->action == R1_ACT_PASS_TO_LINUX) {
		atomic64_inc(&g->faults_passed);
	} else {
		atomic64_inc(&g->faults_halted);
	}

	elapsed_us = (u32)((r1_rdtsc_now() - t0) / 2500ULL);
	log_fault_event(g, c, info, verdict_out, patch_id, elapsed_us);
	r1_surgeon_lock_release(g);
	return patch_id;
}

/* ============================================================================
 * Entrypoint 1: Hardware VMEXIT Fault (#DE, #UD, #DF, or strict-pf #PF)
 * Returns: 1 = healed in place (resume VMRUN without exception injection),
 *          0 = delegate/re-inject exception to Linux,
 *         -1 = hard-halt guest (only if hard_halt_on_danger=1).
 * ============================================================================ */
notrace int r1_surgeon_handle_hw_fault(struct r1_global *g, struct r1_cpu *c,
				       u32 vector, u64 err, u64 cr2, u32 source)
{
	r1_vmcb_t *v = c->guest_vmcb;
	r1_fault_info_t info;
	r1_verdict_t verdict;
	u64 raw_pc, rsp_gpa = 0;
	u32 pc;

	/* Fast path: CPL=3 userspace faults or non-NULL strict-pf faults delegate immediately */
	if (v->save.cpl != 0)
		return 0;
	if (vector == 14 && cr2 >= 0x10000ULL)
		return 0;

	/* Fast check for WARN_ON / _ASM_EXTABLE before taking global lock */
	if (r1_is_in_extable(g, v->save.rip)) {
		atomic64_inc(&g->faults_passed);
		return 0;
	}
	if (vector == 6 && r1_lookup_bug_table(g, v->save.rip) == 1) {
		atomic64_inc(&g->faults_passed);
		return 0;
	}

	r1_memset(&info, 0, sizeof(info));
	info.vector = vector;
	info.cpl = v->save.cpl;
	info.source = source;
	info.error_code = err;
	info.cr2 = cr2;
	info.rip_gva = v->save.rip;
	info.rsp = v->save.rsp;
	info.rflags = v->save.rflags;
	info.rax = v->save.rax;
	info.rdx = c->regs.rdx;

	/* Extract REAL live per-CPU preempt_count & IRQ/lock state from Ring -1! */
	if (c->preempt_cnt_gva) {
		raw_pc = *(const volatile unsigned long *)c->preempt_cnt_gva;
		pc = (u32)(raw_pc & 0x7FFFFFFFULL);
		if (pc & g->mask_nmi)
			info.ctx_flags |= R1_CTX_NMI_CTX;
		if (pc & (g->mask_hardirq | g->mask_softirq))
			info.ctx_flags |= R1_CTX_IRQ_CTX;
		if (pc & (g->mask_preempt | g->mask_softirq))
			info.ctx_flags |= R1_CTX_LOCK_HELD;
	}
	if (!(v->save.rflags & (1ULL << 9)))
		info.ctx_flags |= R1_CTX_IF_DISABLED | R1_CTX_LOCK_HELD;

	/* Verify canonical kernel stack with valid mapping (not a guard page!) */
	if (v->save.rsp >= 0xFFFF800000000000ULL &&
	    r1_guest_gva_to_gpa(v->save.cr3, v->save.cr4, v->save.rsp,
				r1_host_phys_read_u64, g, &rsp_gpa, NULL) &&
	    r1_guest_gva_to_gpa(v->save.cr3, v->save.cr4, v->save.rsp - 512ULL,
				r1_host_phys_read_u64, g, &rsp_gpa, NULL)) {
		info.ctx_flags |= R1_CTX_STACK_OK;
	}

	execute_surgeon_pipeline(g, c, &info, v->save.cr3, v->save.cr4, &verdict);

	if (verdict.action == R1_ACT_PATCH_BYTES) {
		if (verdict.zero_rdx)
			c->regs.rdx = 0;
		v->control.eventinj = 0;
		return 1;
	}

	if (verdict.action == R1_ACT_HALT_FOR_DUMP && g->policy.hard_halt_on_danger)
		return -1;

	return 0;
}

/* ============================================================================
 * Entrypoint 2: Zero-VMEXIT #PF Escalation from Ring 0 page_fault_oops()
 * ============================================================================ */
notrace void r1_surgeon_handle_escalated_fault(struct r1_global *g, struct r1_cpu *c,
					       struct r1_fault_packet *pkt)
{
	r1_vmcb_t *v = c->guest_vmcb;
	r1_fault_info_t info;
	r1_verdict_t verdict;
	u64 rsp_gpa = 0;
	u32 patch_id;

	if (!pkt || pkt->magic != R1_FAULT_PKT_MAGIC)
		return;

	r1_memset(&info, 0, sizeof(info));
	info.vector = pkt->vector;
	info.cpl = pkt->cpl;
	info.source = R1_SRC_OOPS_VMMCALL;
	info.error_code = pkt->error_code;
	info.cr2 = pkt->cr2;
	info.rip_gva = pkt->rip;
	info.rsp = pkt->rsp;
	info.rflags = pkt->rflags;
	info.rax = pkt->rax;
	info.rdx = pkt->rdx;
	info.ctx_flags = pkt->ctx_flags;
	copy_str_safe(info.symbol, pkt->symbol, sizeof(info.symbol));
	copy_str_safe(info.module, pkt->module, sizeof(info.module));
	copy_str_safe(info.log_tail, pkt->log_tail, sizeof(info.log_tail));

	/* Independent Ring -1 verification: Ring 0 can NEVER spoof away IF=0 or bad stack! */
	if (!(pkt->rflags & (1ULL << 9)))
		info.ctx_flags |= R1_CTX_IF_DISABLED | R1_CTX_LOCK_HELD;
	if (pkt->rsp < 0xFFFF800000000000ULL ||
	    !r1_guest_gva_to_gpa(v->save.cr3, v->save.cr4, pkt->rsp,
				 r1_host_phys_read_u64, g, &rsp_gpa, NULL)) {
		info.ctx_flags &= ~R1_CTX_STACK_OK;
	}

	patch_id = execute_surgeon_pipeline(g, c, &info, v->save.cr3, v->save.cr4, &verdict);

	pkt->out_action = verdict.action;
	pkt->out_zero_rdx = verdict.zero_rdx ? 1U : 0U;
	pkt->out_patch_id = patch_id;
}

/* ============================================================================
 * Patch Ledger Rollback (SMP-quiesced atomic restore of original .text bytes)
 * ============================================================================ */
notrace u32 r1_surgeon_rollback_patch(struct r1_global *g, struct r1_cpu *c, u32 patch_id)
{
	u32 i, count = 0;

	if (!g)
		return 0;

	if (c)
		r1_surgeon_lock_acquire(g, c);

	if (c && g->active)
		r1_rendezvous_begin(g, c, R1_RZV_MODE_QUIESCE);

	for (i = 0; i < g->patch_count && i < R1_MAX_PATCH_LEDGER; i++) {
		struct r1_patch_record *rec = &g->patches[i];
		if (!rec->active)
			continue;
		if (patch_id != 0 && rec->id != patch_id)
			continue;
		if (r1_guest_write_bytes_safe(g, rec->guest_cr3, rec->guest_cr4,
					      rec->rip_gva, rec->orig_bytes, rec->len)) {
			rec->active = 0;
			atomic64_inc(&g->total_rollbacks);
			count++;
		}
	}

	if (c && g->active)
		r1_rendezvous_end(g, c);

	if (c)
		r1_surgeon_lock_release(g);

	return count;
}

/* ============================================================================
 * Ring -1 Event Ring, Patch Ledger & Policy Accessors (Host Mode safe)
 * ============================================================================ */
notrace u32 r1_surgeon_read_events(struct r1_global *g, u64 after_seq,
				   struct r1_event_uapi *dst, u32 max_events)
{
	u64 total_seq, start_seq, seq;
	u32 copied = 0;

	if (!g || !dst || max_events == 0)
		return 0;

	total_seq = (u64)atomic64_read(&g->event_seq);
	if (total_seq == 0 || after_seq >= total_seq)
		return 0;

	start_seq = (total_seq > R1_EVENT_RING_CAP) ? (total_seq - R1_EVENT_RING_CAP + 1ULL) : 1ULL;
	if (after_seq + 1ULL > start_seq)
		start_seq = after_seq + 1ULL;

	for (seq = start_seq; seq <= total_seq && copied < max_events; seq++) {
		const struct r1_event_uapi *src = &g->events[(seq - 1ULL) % R1_EVENT_RING_CAP];
		if (src->seq == seq)
			dst[copied++] = *src;
	}
	return copied;
}

notrace u32 r1_surgeon_read_patches(struct r1_global *g,
				    struct r1_patch_entry_uapi *dst, u32 max_patches)
{
	u32 i, copied = 0;

	if (!g || !dst || max_patches == 0)
		return 0;

	for (i = 0; i < g->patch_count && i < R1_MAX_PATCH_LEDGER && copied < max_patches; i++) {
		const struct r1_patch_record *rec = &g->patches[i];
		struct r1_patch_entry_uapi *out = &dst[copied++];

		r1_memset(out, 0, sizeof(*out));
		out->id = rec->id;
		out->active = rec->active;
		out->vector = rec->vector;
		out->len = rec->len;
		out->timestamp_ns = rec->timestamp_ns;
		out->rip_gva = rec->rip_gva;
		out->rip_gpa = rec->rip_gpa;
		r1_memcpy(out->orig_bytes, rec->orig_bytes, min_t(size_t, rec->len, 16));
		r1_memcpy(out->patch_bytes, rec->patch_bytes, min_t(size_t, rec->len, 16));
		copy_str_safe(out->symbol, rec->symbol, sizeof(out->symbol));
		copy_str_safe(out->module, rec->module, sizeof(out->module));
		copy_str_safe(out->reason, rec->reason, sizeof(out->reason));
	}
	return copied;
}

notrace void r1_surgeon_set_policy(struct r1_global *g, const struct r1_policy_uapi *in)
{
	u32 i;

	if (!g || !in)
		return;
	if (in->mode <= R1_MODE_STRICT_PF)
		g->policy.mode = in->mode;
	g->policy.allowlist_only = in->allowlist_only ? 1U : 0U;
	g->policy.hard_halt_on_danger = in->hard_halt_on_danger ? 1U : 0U;
	g->fb_hud_auto = in->fb_hud_auto ? 1U : 0U;
	r1_fb_hud_refresh_state(g);
	g->policy.allow_count = min_t(u32, in->allow_count, R1_MAX_SUBSYS_RULES);
	g->policy.deny_count = min_t(u32, in->deny_count, R1_MAX_SUBSYS_RULES);
	for (i = 0; i < g->policy.allow_count; i++)
		copy_str_safe(g->policy.allowlist[i], in->allowlist[i], R1_SUBSYS_NAME_LEN);
	for (i = 0; i < g->policy.deny_count; i++)
		copy_str_safe(g->policy.denylist[i], in->denylist[i], R1_SUBSYS_NAME_LEN);

	for (i = 0; i < g->nr_cpus; i++) {
		if (g->cpus[i])
			g->cpus[i]->need_intercept_sync = 1;
	}
}

notrace void r1_surgeon_get_policy(struct r1_global *g, struct r1_policy_uapi *out)
{
	u32 i;

	if (!g || !out)
		return;
	r1_memset(out, 0, sizeof(*out));
	out->mode = g->policy.mode;
	out->allowlist_only = g->policy.allowlist_only;
	out->hard_halt_on_danger = g->policy.hard_halt_on_danger;
	out->fb_hud_auto = g->fb_hud_auto;
	out->allow_count = min_t(u32, g->policy.allow_count, R1_MAX_SUBSYS_RULES);
	out->deny_count = min_t(u32, g->policy.deny_count, R1_MAX_SUBSYS_RULES);
	for (i = 0; i < out->allow_count; i++)
		copy_str_safe(out->allowlist[i], g->policy.allowlist[i], R1_SUBSYS_NAME_LEN);
	for (i = 0; i < out->deny_count; i++)
		copy_str_safe(out->denylist[i], g->policy.denylist[i], R1_SUBSYS_NAME_LEN);
}
