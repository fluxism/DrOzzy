/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_npt_linux.c — Linux physical allocator backend for 4-level AMD NPT,
 * dynamic >4 GiB / >128 GiB physical range discovery (RAM + PCIe/iGPU MMIO),
 * self-isolation of Ring -1 pages, and CET/RWX-safe writable alias PTE patching.
 */
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/ioport.h>
#include <linux/io.h>
#include <asm/pgtable.h>
#include <asm/tlbflush.h>

#include "r1_internal.h"

#define R1_NPT_TRACK_MAX 8192U

struct r1_npt_linux_ctx {
	u64 *tracked_pas;
	u32  tracked_cnt;
	u32  tracked_cap;
};

static struct r1_npt_linux_ctx g_npt_ctx;

static void *npt_linux_alloc_page(void *ctx, u64 *pa_out)
{
	struct r1_npt_linux_ctx *c = (struct r1_npt_linux_ctx *)ctx;
	struct page *pg = alloc_page(GFP_KERNEL | __GFP_ZERO);
	void *va;
	u64 pa;

	if (!pg)
		return NULL;
	va = page_address(pg);
	pa = page_to_phys(pg);
	if (pa_out)
		*pa_out = pa;

	if (c && c->tracked_pas && c->tracked_cnt < c->tracked_cap)
		c->tracked_pas[c->tracked_cnt++] = pa;
	return va;
}

static void npt_linux_free_page(void *ctx, void *va, u64 pa)
{
	(void)ctx;
	(void)pa;
	if (va)
		free_page((unsigned long)va);
}

static void *npt_linux_pa_to_va(void *ctx, u64 pa)
{
	(void)ctx;
	return phys_to_virt(pa);
}

/* Walk top-level iomem_resource to cover all RAM + >4 GiB PCIe/iGPU MMIO BARs */
static u64 detect_max_phys_addr(void)
{
	u64 limit = 512ULL << 30;
	struct resource *r;

	for (r = iomem_resource.child; r != NULL; r = r->sibling) {
		u64 end = (u64)r->end + 1ULL;
		if (end > limit && end < (1ULL << 46))
			limit = end;
	}
	/* Round up to 512 GiB boundary */
	return (limit + R1_PAGE_SIZE_512G - 1ULL) & ~(R1_PAGE_SIZE_512G - 1ULL);
}

int r1_npt_linux_init(struct r1_global *g)
{
	r1_npt_alloc_t alloc = {
		.alloc_page = npt_linux_alloc_page,
		.free_page  = npt_linux_free_page,
		.pa_to_va   = npt_linux_pa_to_va,
		.ctx        = &g_npt_ctx,
	};
	bool use_1g = (g->svm_features & R1_FEAT_PDPE1GB) != 0;
	u64 phys_limit = detect_max_phys_addr();
	int rc;

	g_npt_ctx.tracked_pas = kvcalloc(R1_NPT_TRACK_MAX, sizeof(u64), GFP_KERNEL);
	if (!g_npt_ctx.tracked_pas)
		return -ENOMEM;
	g_npt_ctx.tracked_cnt = 0;
	g_npt_ctx.tracked_cap = R1_NPT_TRACK_MAX;

	rc = r1_npt_init(&g->npt, &alloc, phys_limit, use_1g);
	if (rc != 0) {
		kvfree(g_npt_ctx.tracked_pas);
		g_npt_ctx.tracked_pas = NULL;
		return -ENOMEM;
	}

	pr_info("ring1_surgeon: NPT initialized (%s pages, limit=0x%llx, initial_tables=%llu)\n",
		use_1g ? "1GiB PDPE1GB" : "2MiB",
		(unsigned long long)g->npt.mapped_limit,
		(unsigned long long)g->npt.table_pages_used);
	return 0;
}

void r1_npt_linux_destroy(struct r1_global *g)
{
	r1_npt_destroy(&g->npt);
	if (g_npt_ctx.tracked_pas) {
		kvfree(g_npt_ctx.tracked_pas);
		g_npt_ctx.tracked_pas = NULL;
		g_npt_ctx.tracked_cnt = 0;
	}
}

int r1_npt_isolate_vmalloc(struct r1_global *g, void *va, u64 bytes)
{
	u64 off;

	if (!va || bytes == 0)
		return 0;
	for (off = 0; off < bytes; off += PAGE_SIZE) {
		struct page *pg = vmalloc_to_page((u8 *)va + off);
		u64 pa;

		if (!pg)
			return -EFAULT;
		pa = page_to_phys(pg);
		if (r1_npt_unmap_4k(&g->npt, pa) != 0)
			return -ENOMEM;
	}
	return 0;
}

void r1_npt_remap_vmalloc(struct r1_global *g, void *va, u64 bytes)
{
	u64 off;

	if (!va || bytes == 0)
		return;
	for (off = 0; off < bytes; off += PAGE_SIZE) {
		struct page *pg = vmalloc_to_page((u8 *)va + off);
		if (pg)
			r1_npt_remap_4k(&g->npt, page_to_phys(pg));
	}
}

static int isolate_phys_pages(struct r1_global *g, u64 pa, u64 bytes)
{
	return r1_npt_unmap_range(&g->npt, pa, bytes);
}

/* Mark ALL Ring -1 private data, stacks, VMCB, HSAVE, MSRPM, .r1.text, and NPT table pages Present=0 */
int r1_npt_isolate_priv_pages(struct r1_global *g)
{
	u32 i, pass, prev_cnt;
	unsigned long va;
	int rc;

	/* 1. Global Ring -1 allocations */
	rc = isolate_phys_pages(g, g->msrpm_pa, PAGE_SIZE << R1_MSRPM_ORDER);
	if (rc)
		return -ENOMEM;
	rc = isolate_phys_pages(g, g->host_cr3, PAGE_SIZE);
	if (rc)
		return -ENOMEM;
	rc = isolate_phys_pages(g, g->canary_gpa, PAGE_SIZE);
	if (rc)
		return -ENOMEM;

	/* Isolate g_r1 itself (allocated via vmalloc so page-exclusive!) */
	rc = r1_npt_isolate_vmalloc(g, g, PAGE_ALIGN(sizeof(*g)));
	if (rc)
		return -ENOMEM;

	if (g->mod_snap) {
		rc = r1_npt_isolate_vmalloc(g, g->mod_snap, PAGE_ALIGN(sizeof(*g->mod_snap)));
		if (rc)
			return -ENOMEM;
	}

	/* 2. Per-CPU Ring -1 private pages */
	for (i = 0; i < g->nr_cpus; i++) {
		struct r1_cpu *c = g->cpus[i];
		if (!c)
			continue;
		if (isolate_phys_pages(g, virt_to_phys(c), PAGE_SIZE) ||
		    isolate_phys_pages(g, c->guest_vmcb_pa, PAGE_SIZE) ||
		    isolate_phys_pages(g, c->host_vmcb_pa, PAGE_SIZE) ||
		    isolate_phys_pages(g, c->hsave_pa, PAGE_SIZE) ||
		    isolate_phys_pages(g, virt_to_phys(c->host_stack), R1_HOST_STACK_SIZE) ||
		    isolate_phys_pages(g, virt_to_phys(c->xsave_area), PAGE_ALIGN(c->xsave_size)))
			return -ENOMEM;
	}

	/* 3. NPT-isolated Ring -1 private assembly code (.r1.text, strictly 4 KiB bounded) */
	for (va = (unsigned long)r1_priv_code_start;
	     va < (unsigned long)r1_priv_code_end;
	     va += PAGE_SIZE) {
		struct page *pg = vmalloc_to_page((void *)va);
		if (pg) {
			if (r1_npt_unmap_4k(&g->npt, page_to_phys(pg)) != 0)
				return -ENOMEM;
		}
	}

	/* 4. Fixed-point self-isolation of ALL NPT page-table pages themselves */
	for (pass = 0; pass < 16; pass++) {
		prev_cnt = g_npt_ctx.tracked_cnt;
		for (i = 0; i < prev_cnt; i++) {
			if (r1_npt_unmap_4k(&g->npt, g_npt_ctx.tracked_pas[i]) != 0)
				return -ENOMEM;
		}
		if (g_npt_ctx.tracked_cnt == prev_cnt)
			break;
	}

	pr_info("ring1_surgeon: NPT isolated %llu Ring -1 private 4 KiB pages (%llu table pages, canary GPA=0x%llx)\n",
		(unsigned long long)g->npt.isolated_pages,
		(unsigned long long)g->npt.table_pages_used,
		(unsigned long long)g->canary_gpa);
	return 0;
}

/* ============================================================================
 * CET & STRICT_KERNEL_RWX-safe Writable Alias Page for Live .text Patching
 * ============================================================================ */
static pte_t *walk_host_pte(unsigned long va)
{
	pgd_t *pgd;
	p4d_t *p4d;
	pud_t *pud;
	pmd_t *pmd;
	u64 cr3_pa;

	asm volatile("mov %%cr3, %0" : "=r"(cr3_pa));
	pgd = (pgd_t *)phys_to_virt(cr3_pa & R1_PT_ADDR_MASK) + pgd_index(va);
	if (pgd_none(*pgd) || !pgd_present(*pgd))
		return NULL;
	p4d = p4d_offset(pgd, va);
	if (p4d_none(*p4d) || !p4d_present(*p4d))
		return NULL;
	pud = pud_offset(p4d, va);
	if (pud_none(*pud) || !pud_present(*pud) || pud_leaf(*pud))
		return NULL;
	pmd = pmd_offset(pud, va);
	if (pmd_none(*pmd) || !pmd_present(*pmd) || pmd_leaf(*pmd))
		return NULL;
	return pte_offset_kernel(pmd, va);
}

int r1_patch_alias_init(struct r1_global *g)
{
	/* Allocate a dedicated 4 KiB vmalloc page so it ALWAYS has a 4 KiB PTE */
	g->patch_alias_va = vmalloc(PAGE_SIZE);
	if (!g->patch_alias_va)
		return -ENOMEM;
	memset(g->patch_alias_va, 0, PAGE_SIZE);
	g->patch_alias_pte = walk_host_pte((unsigned long)g->patch_alias_va);
	if (!g->patch_alias_pte) {
		vfree(g->patch_alias_va);
		g->patch_alias_va = NULL;
		return -EFAULT;
	}
	return 0;
}

void r1_patch_alias_destroy(struct r1_global *g)
{
	if (g->patch_alias_va) {
		vfree(g->patch_alias_va);
		g->patch_alias_va = NULL;
		g->patch_alias_pte = NULL;
	}
}

/* Host-mode physical memory read callback (supports full >4 GiB / >128 GiB RAM!) */
notrace bool r1_host_phys_read_u64(void *ctx, u64 pa, u64 *val_out)
{
	struct r1_global *g = (struct r1_global *)ctx;
	u64 va;

	if (!g || !val_out || pa >= g->npt.mapped_limit)
		return false;
	va = g->page_offset_base + pa;
	*val_out = *(const volatile u64 *)va;
	return true;
}

notrace bool r1_guest_read_bytes(u64 cr3, u64 cr4, u64 gva, void *dst, size_t len)
{
	u8 *out = (u8 *)dst;
	size_t i;

	if (!g_r1 || !dst)
		return false;
	for (i = 0; i < len; i++) {
		u64 gpa = 0;
		if (!r1_guest_gva_to_gpa(cr3, cr4, gva + i, r1_host_phys_read_u64, g_r1, &gpa, NULL))
			return false;
		if (gpa >= g_r1->npt.mapped_limit)
			return false;
		out[i] = *(const volatile u8 *)(g_r1->page_offset_base + gpa);
	}
	return true;
}

/* Write guest physical .text bytes through our pre-allocated writable alias PTE
 * without ever clearing CR0.WP (100% Zen 5 CET & CONFIG_STRICT_KERNEL_RWX safe!). */
notrace bool r1_guest_write_bytes_safe(struct r1_global *g, u64 cr3, u64 cr4, u64 gva,
				       const void *src, size_t len)
{
	const u8 *in = (const u8 *)src;
	pte_t saved_pte;
	unsigned long alias_va;
	u64 cur_page_pa = ~0ULL;
	size_t i;

	if (!g || !g->patch_alias_va || !g->patch_alias_pte || !src || len == 0 || len > 16)
		return false;

	alias_va = (unsigned long)g->patch_alias_va;
	saved_pte = *g->patch_alias_pte;

	/* First validate EVERY target byte translates cleanly before mutating anything */
	for (i = 0; i < len; i++) {
		u64 gpa = 0;
		if (!r1_guest_gva_to_gpa(cr3, cr4, gva + i, r1_host_phys_read_u64, g, &gpa, NULL))
			return false;
		if (gpa >= g->npt.mapped_limit)
			return false;
	}

	/* Write byte-by-byte through writable alias PTE (handles 4 KiB page crossings!) */
	for (i = 0; i < len; i++) {
		u64 gpa = 0, page_pa, page_off;

		r1_guest_gva_to_gpa(cr3, cr4, gva + i, r1_host_phys_read_u64, g, &gpa, NULL);
		page_pa = gpa & R1_PT_ADDR_MASK;
		page_off = gpa & 0xFFFULL;

		if (page_pa != cur_page_pa) {
			pte_t new_pte = __pte(page_pa | R1_PT_P | R1_PT_W | R1_PT_NX);
			*g->patch_alias_pte = new_pte;
			asm volatile("invlpg (%0)" :: "r"(alias_va) : "memory");
			cur_page_pa = page_pa;
		}
		*(volatile u8 *)(alias_va + page_off) = in[i];
	}

	/* Restore original alias PTE and flush TLB */
	*g->patch_alias_pte = saved_pte;
	asm volatile("invlpg (%0)\n\tmfence" :: "r"(alias_va) : "memory");
	return true;
}
