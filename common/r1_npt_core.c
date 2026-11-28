/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * common/r1_npt_core.c — Dynamic 4-level AMD NPT (1 GiB / 2 MiB / 4 KiB splitting)
 * and >4 GiB 4-level/5-level (LA57) guest page-table walker.
 */
#include "r1_npt.h"
#include "r1_svm.h"

/* Pre-set Accessed+Dirty on NPT leaf entries (and Accessed on directories) to avoid initial A/D assists */
#define R1_NPT_DIR     (R1_PT_P | R1_PT_W | R1_PT_U | R1_PT_A)
#define R1_NPT_RWU     (R1_PT_P | R1_PT_W | R1_PT_U | R1_PT_A | R1_PT_D)
#define R1_NPT_HUGE    (R1_PT_P | R1_PT_W | R1_PT_U | R1_PT_A | R1_PT_D | R1_PT_PS)

static u64 *alloc_zero_table(r1_npt_t *npt, u64 *pa_out)
{
	u64 pa = 0;
	u64 *va = (u64 *)npt->alloc.alloc_page(npt->alloc.ctx, &pa);

	if (!va)
		return NULL;
	r1_memset(va, 0, R1_PAGE_SIZE_4K);
	npt->table_pages_used++;
	if (pa_out)
		*pa_out = pa;
	return va;
}

static int ensure_pdpt_mapped(r1_npt_t *npt, u64 pml4_idx)
{
	u64 pdpt_pa = 0;
	u64 *pdpt_va;
	u64 base_512g = pml4_idx << 39;
	u64 i;

	if (pml4_idx >= 512)
		return -1;
	if (npt->pml4_va[pml4_idx] & R1_PT_P)
		return 0;

	pdpt_va = alloc_zero_table(npt, &pdpt_pa);
	if (!pdpt_va)
		return -1;

	if (npt->use_1g_pages) {
		for (i = 0; i < 512; i++)
			pdpt_va[i] = (base_512g + (i << 30)) | R1_NPT_HUGE;
	} else {
		/* Fallback when PDPE1GB unavailable: populate 2 MiB pages lazily per 1 GiB slot */
		for (i = 0; i < 512; i++) {
			u64 pd_pa = 0;
			u64 *pd_va = alloc_zero_table(npt, &pd_pa);
			u64 j, base_1g = base_512g + (i << 30);

			if (!pd_va)
				return -1;
			for (j = 0; j < 512; j++)
				pd_va[j] = (base_1g + (j << 21)) | R1_NPT_HUGE;
			pdpt_va[i] = pd_pa | R1_NPT_DIR;
		}
	}

	npt->pml4_va[pml4_idx] = pdpt_pa | R1_NPT_DIR;
	if (base_512g + R1_PAGE_SIZE_512G > npt->mapped_limit)
		npt->mapped_limit = base_512g + R1_PAGE_SIZE_512G;
	return 0;
}

int r1_npt_init(r1_npt_t *npt, const r1_npt_alloc_t *alloc, u64 phys_limit, bool use_1g)
{
	u64 pml4_slots, i;

	if (!npt || !alloc || !alloc->alloc_page || !alloc->free_page || !alloc->pa_to_va)
		return -1;

	r1_memset(npt, 0, sizeof(*npt));
	npt->alloc = *alloc;
	npt->use_1g_pages = use_1g;

	/* Minimum 512 GiB identity mapping (just 2 pages with PDPE1GB!) */
	if (phys_limit < R1_PAGE_SIZE_512G)
		phys_limit = R1_PAGE_SIZE_512G;

	npt->pml4_va = alloc_zero_table(npt, &npt->pml4_pa);
	if (!npt->pml4_va)
		return -1;

	if (!use_1g && phys_limit > (64ULL << 30)) {
		/* Avoid allocating thousands of 2M tables upfront if PDPE1GB absent;
		 * callers can extend with r1_npt_map_range() for high MMIO BARs */
		pml4_slots = 1;
	} else {
		pml4_slots = (phys_limit + R1_PAGE_SIZE_512G - 1ULL) / R1_PAGE_SIZE_512G;
		if (pml4_slots > 512)
			pml4_slots = 512;
	}

	for (i = 0; i < pml4_slots; i++) {
		if (ensure_pdpt_mapped(npt, i) != 0) {
			r1_npt_destroy(npt);
			return -1;
		}
	}

	return 0;
}

int r1_npt_map_range(r1_npt_t *npt, u64 base, u64 size)
{
	u64 cur, end;

	if (!npt || !npt->pml4_va || size == 0)
		return -1;
	if (base + size < base)
		return -1;

	cur = base & ~(R1_PAGE_SIZE_512G - 1ULL);
	end = base + size;
	while (cur < end) {
		u64 idx = (cur >> 39) & 0x1FFULL;
		if (ensure_pdpt_mapped(npt, idx) != 0)
			return -1;
		cur += R1_PAGE_SIZE_512G;
	}
	return 0;
}

static int split_1g_to_2m(r1_npt_t *npt, u64 *pdpte_ptr)
{
	u64 old = *pdpte_ptr;
	u64 base_1g = old & R1_PT_1G_ADDR_MASK;
	u64 pd_pa = 0;
	u64 *pd_va;
	u64 i;

	if (!(old & R1_PT_P) || !(old & R1_PT_PS))
		return 0;

	pd_va = alloc_zero_table(npt, &pd_pa);
	if (!pd_va)
		return -1;

	for (i = 0; i < 512; i++)
		pd_va[i] = (base_1g + (i << 21)) | R1_NPT_HUGE;

	*pdpte_ptr = pd_pa | R1_NPT_DIR;
	return 0;
}

static int split_2m_to_4k(r1_npt_t *npt, u64 *pde_ptr)
{
	u64 old = *pde_ptr;
	u64 base_2m = old & R1_PT_2M_ADDR_MASK;
	u64 pt_pa = 0;
	u64 *pt_va;
	u64 i;

	if (!(old & R1_PT_P) || !(old & R1_PT_PS))
		return 0;

	pt_va = alloc_zero_table(npt, &pt_pa);
	if (!pt_va)
		return -1;

	for (i = 0; i < 512; i++)
		pt_va[i] = (base_2m + (i << 12)) | R1_NPT_RWU;

	*pde_ptr = pt_pa | R1_NPT_DIR;
	return 0;
}

static u64 *npt_get_pte_for_4k(r1_npt_t *npt, u64 gpa)
{
	u64 i4 = (gpa >> 39) & 0x1FFULL;
	u64 i3 = (gpa >> 30) & 0x1FFULL;
	u64 i2 = (gpa >> 21) & 0x1FFULL;
	u64 i1 = (gpa >> 12) & 0x1FFULL;
	u64 *pdpt, *pd, *pt;

	if (!npt || !npt->pml4_va)
		return NULL;

	if (!(npt->pml4_va[i4] & R1_PT_P)) {
		if (ensure_pdpt_mapped(npt, i4) != 0)
			return NULL;
	}

	pdpt = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, npt->pml4_va[i4] & R1_PT_ADDR_MASK);
	if (!pdpt || !(pdpt[i3] & R1_PT_P))
		return NULL;

	if (pdpt[i3] & R1_PT_PS) {
		if (split_1g_to_2m(npt, &pdpt[i3]) != 0)
			return NULL;
	}

	pd = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pdpt[i3] & R1_PT_ADDR_MASK);
	if (!pd || !(pd[i2] & R1_PT_P))
		return NULL;

	if (pd[i2] & R1_PT_PS) {
		if (split_2m_to_4k(npt, &pd[i2]) != 0)
			return NULL;
	}

	pt = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pd[i2] & R1_PT_ADDR_MASK);
	if (!pt)
		return NULL;

	return &pt[i1];
}

int r1_npt_unmap_4k(r1_npt_t *npt, u64 gpa)
{
	u64 *pte = npt_get_pte_for_4k(npt, gpa & R1_PT_ADDR_MASK);

	if (!pte)
		return -1;
	if (*pte & R1_PT_P) {
		*pte = 0;
		npt->isolated_pages++;
	}
	return 0;
}

int r1_npt_remap_4k(r1_npt_t *npt, u64 gpa)
{
	u64 pa = gpa & R1_PT_ADDR_MASK;
	u64 *pte = npt_get_pte_for_4k(npt, pa);

	if (!pte)
		return -1;
	if (!(*pte & R1_PT_P)) {
		*pte = pa | R1_NPT_RWU;
		if (npt->isolated_pages > 0)
			npt->isolated_pages--;
	}
	return 0;
}

int r1_npt_unmap_range(r1_npt_t *npt, u64 base, u64 size)
{
	u64 cur = base & R1_PT_ADDR_MASK;
	u64 end = (base + size + R1_PAGE_SIZE_4K - 1ULL) & R1_PT_ADDR_MASK;

	if (end < cur)
		return -1;
	while (cur < end) {
		if (r1_npt_unmap_4k(npt, cur) != 0)
			return -1;
		cur += R1_PAGE_SIZE_4K;
	}
	return 0;
}

bool r1_npt_lookup(const r1_npt_t *npt, u64 gpa, int *level_out, u64 *entry_out)
{
	u64 i4 = (gpa >> 39) & 0x1FFULL;
	u64 i3 = (gpa >> 30) & 0x1FFULL;
	u64 i2 = (gpa >> 21) & 0x1FFULL;
	u64 i1 = (gpa >> 12) & 0x1FFULL;
	u64 *pdpt, *pd, *pt;

	if (!npt || !npt->pml4_va)
		return false;

	if (!(npt->pml4_va[i4] & R1_PT_P))
		return false;

	pdpt = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, npt->pml4_va[i4] & R1_PT_ADDR_MASK);
	if (!pdpt || !(pdpt[i3] & R1_PT_P))
		return false;
	if (pdpt[i3] & R1_PT_PS) {
		if (level_out)
			*level_out = 3;
		if (entry_out)
			*entry_out = pdpt[i3];
		return true;
	}

	pd = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pdpt[i3] & R1_PT_ADDR_MASK);
	if (!pd || !(pd[i2] & R1_PT_P))
		return false;
	if (pd[i2] & R1_PT_PS) {
		if (level_out)
			*level_out = 2;
		if (entry_out)
			*entry_out = pd[i2];
		return true;
	}

	pt = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pd[i2] & R1_PT_ADDR_MASK);
	if (!pt || !(pt[i1] & R1_PT_P))
		return false;
	if (level_out)
		*level_out = 1;
	if (entry_out)
		*entry_out = pt[i1];
	return true;
}

void r1_npt_destroy(r1_npt_t *npt)
{
	u64 i4, i3, i2;

	if (!npt || !npt->pml4_va)
		return;

	for (i4 = 0; i4 < 512; i4++) {
		u64 pdpt_pa;
		u64 *pdpt;

		if (!(npt->pml4_va[i4] & R1_PT_P))
			continue;
		pdpt_pa = npt->pml4_va[i4] & R1_PT_ADDR_MASK;
		pdpt = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pdpt_pa);
		if (!pdpt)
			continue;

		for (i3 = 0; i3 < 512; i3++) {
			u64 pd_pa;
			u64 *pd;

			if (!(pdpt[i3] & R1_PT_P) || (pdpt[i3] & R1_PT_PS))
				continue;
			pd_pa = pdpt[i3] & R1_PT_ADDR_MASK;
			pd = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pd_pa);
			if (!pd)
				continue;

			for (i2 = 0; i2 < 512; i2++) {
				u64 pt_pa;
				u64 *pt;

				if (!(pd[i2] & R1_PT_P) || (pd[i2] & R1_PT_PS))
					continue;
				pt_pa = pd[i2] & R1_PT_ADDR_MASK;
				pt = (u64 *)npt->alloc.pa_to_va(npt->alloc.ctx, pt_pa);
				if (pt)
					npt->alloc.free_page(npt->alloc.ctx, pt, pt_pa);
			}
			npt->alloc.free_page(npt->alloc.ctx, pd, pd_pa);
		}
		npt->alloc.free_page(npt->alloc.ctx, pdpt, pdpt_pa);
	}

	npt->alloc.free_page(npt->alloc.ctx, npt->pml4_va, npt->pml4_pa);
	npt->pml4_va = NULL;
	npt->pml4_pa = 0;
	npt->isolated_pages = 0;
	npt->table_pages_used = 0;
}

bool r1_guest_gva_to_gpa(u64 guest_cr3, u64 guest_cr4, u64 gva,
			 r1_phys_read_u64_fn phys_read, void *ctx,
			 u64 *gpa_out, u64 *leaf_pte_out)
{
	u64 table_pa = guest_cr3 & R1_PT_ADDR_MASK;
	u64 entry = 0;
	u64 i4, i3, i2, i1;

	if (!phys_read || !gpa_out || table_pa == 0)
		return false;

	/* Optional 5-level paging (CR4.LA57, bit 12) */
	if (guest_cr4 & R1_CR4_LA57) {
		u64 i5 = (gva >> 48) & 0x1FFULL;

		if (!phys_read(ctx, table_pa + i5 * 8ULL, &entry))
			return false;
		if (!(entry & R1_PT_P))
			return false;
		table_pa = entry & R1_PT_ADDR_MASK;
	}

	/* PML4 */
	i4 = (gva >> 39) & 0x1FFULL;
	if (!phys_read(ctx, table_pa + i4 * 8ULL, &entry))
		return false;
	if (!(entry & R1_PT_P))
		return false;
	table_pa = entry & R1_PT_ADDR_MASK;

	/* PDPT */
	i3 = (gva >> 30) & 0x1FFULL;
	if (!phys_read(ctx, table_pa + i3 * 8ULL, &entry))
		return false;
	if (!(entry & R1_PT_P))
		return false;
	if (entry & R1_PT_PS) {
		*gpa_out = (entry & R1_PT_1G_ADDR_MASK) | (gva & 0x3FFFFFFFULL);
		if (leaf_pte_out)
			*leaf_pte_out = entry;
		return true;
	}
	table_pa = entry & R1_PT_ADDR_MASK;

	/* PD */
	i2 = (gva >> 21) & 0x1FFULL;
	if (!phys_read(ctx, table_pa + i2 * 8ULL, &entry))
		return false;
	if (!(entry & R1_PT_P))
		return false;
	if (entry & R1_PT_PS) {
		*gpa_out = (entry & R1_PT_2M_ADDR_MASK) | (gva & 0x1FFFFFULL);
		if (leaf_pte_out)
			*leaf_pte_out = entry;
		return true;
	}
	table_pa = entry & R1_PT_ADDR_MASK;

	/* PT */
	i1 = (gva >> 12) & 0x1FFULL;
	if (!phys_read(ctx, table_pa + i1 * 8ULL, &entry))
		return false;
	if (!(entry & R1_PT_P))
		return false;

	*gpa_out = (entry & R1_PT_ADDR_MASK) | (gva & 0xFFFULL);
	if (leaf_pte_out)
		*leaf_pte_out = entry;
	return true;
}
