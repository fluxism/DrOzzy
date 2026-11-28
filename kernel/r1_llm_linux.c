/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_llm_linux.c — Optional Tier 1 Bare-Metal .r1m LLM Integration.
 *
 * Features:
 *   - Dynamic loading from /var/lib/ring1-surgeon/<model>.r1m into NPT-isolated (Present=0) RAM
 *   - Strict header & tensor bounds verification via r1_llm_validate_header()
 *   - Full Zen 5 XCR0-aware XSAVE64/XRSTOR64 isolation (preserves AVX-512 ZMM0..31 & k0..7!)
 *   - On-demand SMP worker wakeup via Ring -1 NMI rendezvous for parallel AVX2+FMA matmul
 *   - Graceful fallback to Tier 0 when no model is loaded or LLM output fails static validation
 *
 * Compiled with -fno-stack-protector (Host Mode safe; ZERO SSE/AVX in this TU —
 * only common/r1_llm_engine.c uses AVX2/FMA/F16C, strictly inside FPU save/restore!).
 */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <asm/fpu/api.h>

#include "r1_internal.h"

#define R1_MAX_MODEL_BYTES (4ULL << 30) /* 4 GiB ceiling */

/* ============================================================================
 * Full Zen 5 XCR0-Aware Host-Mode FPU/SSE/AVX/AVX-512 State Save/Restore
 * ============================================================================ */
notrace void r1_host_fpu_enter(struct r1_cpu *c, struct r1_fpu_saved *s)
{
	u64 cr0, cr4, xcr0, target_xcr0;
	u32 default_mxcsr = 0x1F80U;

	asm volatile("mov %%cr0, %0" : "=r"(cr0));
	asm volatile("mov %%cr4, %0" : "=r"(cr4));
	s->cr0 = cr0;
	s->cr4 = cr4;

	/* Ensure CR0.EM=0, CR0.TS=0, CR0.MP=1 and CR4.OSFXSR|OSXMMEXCPT|OSXSAVE=1 */
	cr0 = (cr0 & ~(R1_CR0_EM | R1_CR0_TS)) | R1_CR0_MP;
	cr4 = cr4 | R1_CR4_OSFXSR | R1_CR4_OSXMMEXCPT | R1_CR4_OSXSAVE;
	if (cr0 != s->cr0)
		asm volatile("mov %0, %%cr0" :: "r"(cr0) : "memory");
	if (cr4 != s->cr4)
		asm volatile("mov %0, %%cr4" :: "r"(cr4) : "memory");

	xcr0 = r1_xgetbv0();
	s->xcr0 = xcr0;
	target_xcr0 = xcr0 | 7ULL; /* x87 | SSE | AVX; preserve all Zen 5 AVX-512 bits! */
	if (target_xcr0 != xcr0)
		r1_xsetbv0(target_xcr0);

	/* Clear XSAVE header (bytes 512..575) and save ALL live XCR0 components */
	r1_memset((u8 *)c->xsave_area + 512, 0, 64);
	r1_xsave_full(c->xsave_area, target_xcr0);

	/* Mask all FP/SIMD exceptions while Ring -1 runs quantized inference */
	asm volatile("ldmxcsr %0" :: "m"(default_mxcsr));
}

notrace void r1_host_fpu_exit(struct r1_cpu *c, const struct r1_fpu_saved *s)
{
	u64 target_xcr0 = s->xcr0 | 7ULL;

	/* Restore ALL live XCR0 components (x87, SSE, AVX, AVX-512 ZMM/opmask, MXCSR) */
	r1_xrstor_full(c->xsave_area, target_xcr0);
	if (target_xcr0 != s->xcr0)
		r1_xsetbv0(s->xcr0);
	if (s->cr4 != 0)
		asm volatile("mov %0, %%cr4" :: "r"(s->cr4) : "memory");
	if (s->cr0 != 0)
		asm volatile("mov %0, %%cr0" :: "r"(s->cr0) : "memory");
}

/* ============================================================================
 * On-Demand SMP Matmul Dispatch Inside Ring -1 Rendezvous
 * ============================================================================ */
static notrace void r1_llm_smp_dispatch(r1_parallel_fn_t fn, void *ctx)
{
	struct r1_global *g = g_r1;
	struct r1_rendezvous *rzv = &g->rzv;
	int n_workers = atomic_read(&rzv->llm_workers);

	if (n_workers <= 1) {
		fn(0, 1, ctx);
		return;
	}

	WRITE_ONCE(rzv->llm_fn, fn);
	WRITE_ONCE(rzv->llm_ctx, ctx);
	atomic_set(&rzv->llm_done, 0);
	smp_mb();
	atomic_inc(&rzv->llm_gen);
	smp_mb();

	/* Leader executes slice 0 in parallel with quiesced AP workers 1..n_workers-1 */
	fn(0, n_workers, ctx);

	while (atomic_read(&rzv->llm_done) < (n_workers - 1))
		cpu_relax();
}

notrace void r1_llm_worker_exec(struct r1_global *g, struct r1_cpu *c,
				r1_parallel_fn_t fn, int tid, int nthreads, void *ctx)
{
	(void)c;
	atomic64_inc(&g->llm_worker_jobs);
	fn(tid, nthreads, ctx);
}

/* ============================================================================
 * Freestanding Prompt Formatter & Tier 1 Triage Entrypoint (Host Mode)
 * ============================================================================ */
static notrace void append_str(char *dst, size_t cap, size_t *pos, const char *s)
{
	while (s && *s && *pos + 1 < cap)
		dst[(*pos)++] = *s++;
	if (cap > 0)
		dst[*pos] = '\0';
}

static notrace void append_hex64(char *dst, size_t cap, size_t *pos, u64 v)
{
	static const char hex[] = "0123456789abcdef";
	char tmp[18];
	int n = 0;

	if (v == 0) {
		append_str(dst, cap, pos, "0x0");
		return;
	}
	while (v && n < 16) {
		tmp[n++] = hex[v & 0xFULL];
		v >>= 4;
	}
	append_str(dst, cap, pos, "0x");
	while (n > 0 && *pos + 1 < cap)
		dst[(*pos)++] = tmp[--n];
	if (cap > 0)
		dst[*pos] = '\0';
}

static notrace void append_hex_bytes(char *dst, size_t cap, size_t *pos, const u8 *b, u32 len)
{
	static const char hex[] = "0123456789abcdef";
	u32 i;

	for (i = 0; i < len && i < 16; i++) {
		if (i > 0)
			append_str(dst, cap, pos, " ");
		if (*pos + 2 < cap) {
			dst[(*pos)++] = hex[(b[i] >> 4) & 0xFU];
			dst[(*pos)++] = hex[b[i] & 0xFU];
			dst[*pos] = '\0';
		}
	}
}

static notrace void format_llm_prompt(const r1_fault_info_t *info, const r1_x86_insn_t *insn,
				      char *out, size_t cap)
{
	size_t p = 0;
	char disasm[64];

	out[0] = '\0';
	r1_x86_format_mnemonic(info->orig_bytes, info->orig_len, insn, disasm, sizeof(disasm));

	append_str(out, cap, &p, "[RING-1 TELEMETRY]\nEXC: ");
	if (info->vector == 14)
		append_str(out, cap, &p, "#PF (vec=14)\n");
	else if (info->vector == 0)
		append_str(out, cap, &p, "#DE (vec=0)\n");
	else if (info->vector == 6)
		append_str(out, cap, &p, "#UD (vec=6)\n");
	else
		append_str(out, cap, &p, "#EX\n");

	append_str(out, cap, &p, "CR2: ");
	append_hex64(out, cap, &p, info->cr2);
	append_str(out, cap, &p, "\nRIP: ");
	append_str(out, cap, &p, info->symbol[0] ? info->symbol : info->module);
	append_str(out, cap, &p, "\nBYTES: ");
	append_hex_bytes(out, cap, &p, info->orig_bytes, info->orig_len);
	append_str(out, cap, &p, "\nDISASM: ");
	append_str(out, cap, &p, disasm);
	append_str(out, cap, &p, "\nREGS: RAX=");
	append_hex64(out, cap, &p, info->rax);
	append_str(out, cap, &p, " RDX=");
	append_hex64(out, cap, &p, info->rdx);
	append_str(out, cap, &p, " RSP=");
	append_hex64(out, cap, &p, info->rsp);
	append_str(out, cap, &p, "\nCTX: lock=0 irq=0 extable=0 stack_ok=1 obs=1\n");
	append_str(out, cap, &p, "Reply ONLY 3 lines: DIAGNOSIS, ACTION (PATCH_BYTES or HALT_FOR_DUMP), PATCH (hex bytes or NONE).");
}

/* Override weak stub in r1_patcher.c! */
notrace bool r1_llm_try_triage(struct r1_global *g, struct r1_cpu *c,
			       const r1_fault_info_t *info, r1_verdict_t *out)
{
	r1_x86_insn_t insn;
	int ilen;
	char prompt[768];
	char llm_out[384];
	int ptok = 0, gtok = 0, n_cpus;
	struct r1_fpu_saved fpu_saved;
	bool accepted;

	if (!g || !c || !info || !out || !g->llm.ready)
		return false;

	/* Hard safety gate ALWAYS runs first — LLM can NEVER bypass it or run on hazards! */
	ilen = r1_x86_decode(info->orig_bytes, info->orig_len, &insn);
	if (ilen <= 0)
		r1_memset(&insn, 0, sizeof(insn));
	if (r1_policy_hard_gate(&g->policy, info, (ilen > 0) ? &insn : NULL, out))
		return true;

	format_llm_prompt(info, &insn, prompt, sizeof(prompt));
	r1_memset(llm_out, 0, sizeof(llm_out));

	/* Wake all online CPUs into Ring -1 for parallel AVX2+FMA+F16C matmul */
	n_cpus = r1_rendezvous_begin(g, c, R1_RZV_MODE_LLM);
	atomic_set(&g->rzv.llm_workers, n_cpus);

	/* Full Zen 5 XCR0-aware XSAVE/XRSTOR around Ring -1 AVX2 inference */
	r1_host_fpu_enter(c, &fpu_saved);
	r1_llm_generate(&g->llm,
			"Ring -1 Kernel Surgeon. Reply ONLY 3 lines:\n"
			"DIAGNOSIS: <short>\nACTION: PATCH_BYTES\nPATCH: <exact-len hex>\n"
			"Examples: ud2->90 90; div ecx->31 c0; NULL store->90s.",
			prompt, llm_out, sizeof(llm_out), 40, &ptok, &gtok, NULL, NULL);
	r1_host_fpu_exit(c, &fpu_saved);

	/* Immediately release all AP workers back to Linux via VMRUN */
	r1_rendezvous_end(g, c);

	atomic64_inc(&g->llm_inferences);
	accepted = r1_apply_llm_proposal(&g->policy, info, llm_out, out);
	if (!accepted && llm_out[0]) {
		/* Preserve LLM diagnosis even if proposal falls back to Tier 0 */
		r1_verdict_t t0_v;
		r1_tier0_triage(&g->policy, info, &t0_v);
		if (t0_v.action == R1_ACT_PATCH_BYTES || t0_v.action == R1_ACT_AUDIT_ONLY) {
			const char *d = llm_out;
			size_t pos = 0;
			*out = t0_v;
			/* Extract first line / DIAGNOSIS text */
			for (size_t i = 0; llm_out[i]; i++) {
				if (r1_strncmp(llm_out + i, "DIAGNOSIS:", 10) == 0) {
					d = llm_out + i + 10;
					while (*d == ' ') d++;
					break;
				}
			}
			out->diagnosis[0] = '\0';
			append_str(out->diagnosis, sizeof(out->diagnosis), &pos, "MiniCPM5: ");
			while (*d && *d != '\n' && *d != '\r' && pos + 32 < sizeof(out->diagnosis))
				out->diagnosis[pos++] = *d++;
			out->diagnosis[pos] = '\0';
			append_str(out->diagnosis, sizeof(out->diagnosis), &pos, " | T0 patch");
			return true;
		}
	}
	return accepted;
}

/* ============================================================================
 * Dynamic .r1m Model Load / Unload (Ring 0 ioctl, NPT-Isolated RAM)
 * ============================================================================ */
int r1_llm_load_file(const char *path)
{
	struct file *f;
	loff_t fsize, pos = 0;
	void *model_va = NULL, *arena_va = NULL;
	u64 model_alloc_bytes, arena_bytes = 0;
	bool was_active;
	int rc;

	if (!g_r1 || !path || !path[0])
		return -EINVAL;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return PTR_ERR(f);

	fsize = i_size_read(file_inode(f));
	if (fsize < 4096 || (u64)fsize > R1_MAX_MODEL_BYTES) {
		filp_close(f, NULL);
		return -EINVAL;
	}

	model_alloc_bytes = PAGE_ALIGN((u64)fsize);
	model_va = vmalloc(model_alloc_bytes);
	if (!model_va) {
		filp_close(f, NULL);
		return -ENOMEM;
	}

	while (pos < fsize) {
		size_t chunk = min_t(size_t, (size_t)(fsize - pos), 4U << 20);
		ssize_t rd = kernel_read(f, (u8 *)model_va + pos, chunk, &pos);
		if (rd <= 0) {
			vfree(model_va);
			filp_close(f, NULL);
			return (rd < 0) ? (int)rd : -EIO;
		}
	}
	filp_close(f, NULL);

	if (!r1_llm_validate_header(model_va, (u64)fsize, &arena_bytes)) {
		pr_err("ring1_surgeon: invalid .r1m header/bounds in %s\n", path);
		vfree(model_va);
		return -EINVAL;
	}

	arena_va = vzalloc(PAGE_ALIGN(arena_bytes));
	if (!arena_va) {
		vfree(model_va);
		return -ENOMEM;
	}

	/* Pause Ring -1 briefly so NPT page-splitting + self-isolation + Host CR3 sync are 100% atomic */
	was_active = g_r0_ctl.active;
	if (was_active)
		r1_devirtualize_all_cpus();

	/* Unload any previous model cleanly first */
	if (g_r1->llm_model_va) {
		r1_npt_remap_vmalloc(g_r1, g_r1->llm_model_va, PAGE_ALIGN(g_r1->llm_model_bytes));
		vfree(g_r1->llm_model_va);
		g_r1->llm_model_va = NULL;
		g_r1->llm_model_bytes = 0;
	}
	if (g_r1->llm_arena_va) {
		r1_npt_remap_vmalloc(g_r1, g_r1->llm_arena_va, PAGE_ALIGN(g_r1->llm_arena_bytes));
		vfree(g_r1->llm_arena_va);
		g_r1->llm_arena_va = NULL;
		g_r1->llm_arena_bytes = 0;
	}
	g_r1->llm.ready = false;

	/* Initialize freestanding LLM engine (precomputes RoPE tables using AVX2/SSE) */
	kernel_fpu_begin();
	{
		bool ok = r1_llm_init(&g_r1->llm, model_va, (u64)fsize,
				      arena_va, PAGE_ALIGN(arena_bytes),
				      r1_llm_smp_dispatch);
		rc = ok ? 0 : -EINVAL;
	}
	kernel_fpu_end();

	if (rc != 0) {
		vfree(arena_va);
		vfree(model_va);
		if (was_active)
			r1_virtualize_all_cpus();
		return rc;
	}

	g_r1->llm_model_va = model_va;
	g_r1->llm_model_bytes = (u64)fsize;
	g_r1->llm_arena_va = arena_va;
	g_r1->llm_arena_bytes = PAGE_ALIGN(arena_bytes);
	strscpy(g_r1->llm_path, path, sizeof(g_r1->llm_path));
	g_r1->llm_model_sample_gpa = page_to_phys(vmalloc_to_page(model_va));

	/* Mark EVERY 4 KiB page of the .r1m model and KV arena Present=0 in AMD NPT! */
	if (r1_npt_isolate_vmalloc(g_r1, model_va, model_alloc_bytes) != 0 ||
	    r1_npt_isolate_vmalloc(g_r1, arena_va, PAGE_ALIGN(arena_bytes)) != 0 ||
	    r1_npt_isolate_priv_pages(g_r1) != 0) {
		pr_err("ring1_surgeon: failed to NPT-isolate .r1m model pages\n");
		g_r1->llm.ready = false;
		r1_npt_remap_vmalloc(g_r1, model_va, model_alloc_bytes);
		r1_npt_remap_vmalloc(g_r1, arena_va, PAGE_ALIGN(arena_bytes));
		vfree(arena_va);
		vfree(model_va);
		g_r1->llm_model_va = NULL;
		g_r1->llm_arena_va = NULL;
		if (was_active)
			r1_virtualize_all_cpus();
		return -ENOMEM;
	}

	pr_info("ring1_surgeon: Tier 1 .r1m LLM loaded & NPT-isolated (%s: dim=%u layers=%u vocab=%u model=%lluB arena=%lluB sample_gpa=0x%llx)\n",
		path, g_r1->llm.hdr->dim, g_r1->llm.hdr->n_layers, g_r1->llm.hdr->vocab_size,
		(unsigned long long)g_r1->llm_model_bytes,
		(unsigned long long)g_r1->llm_arena_bytes,
		(unsigned long long)g_r1->llm_model_sample_gpa);

	if (was_active)
		rc = r1_virtualize_all_cpus();
	return rc;
}

void r1_llm_unload_model(bool revirtualize)
{
	bool was_active;

	if (!g_r1)
		return;
	was_active = g_r0_ctl.active;
	if (was_active)
		r1_devirtualize_all_cpus();

	g_r1->llm.ready = false;
	if (g_r1->llm_model_va) {
		r1_npt_remap_vmalloc(g_r1, g_r1->llm_model_va, PAGE_ALIGN(g_r1->llm_model_bytes));
		vfree(g_r1->llm_model_va);
		g_r1->llm_model_va = NULL;
		g_r1->llm_model_bytes = 0;
	}
	if (g_r1->llm_arena_va) {
		r1_npt_remap_vmalloc(g_r1, g_r1->llm_arena_va, PAGE_ALIGN(g_r1->llm_arena_bytes));
		vfree(g_r1->llm_arena_va);
		g_r1->llm_arena_va = NULL;
		g_r1->llm_arena_bytes = 0;
	}
	g_r1->llm_path[0] = '\0';
	g_r1->llm_model_sample_gpa = 0;

	if (was_active && revirtualize)
		r1_virtualize_all_cpus();
}
