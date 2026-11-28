/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_NPT_H
#define R1_NPT_H

#include "r1_compat.h"

#define R1_PT_P     (1ULL << 0)
#define R1_PT_W     (1ULL << 1)
#define R1_PT_U     (1ULL << 2)
#define R1_PT_PWT   (1ULL << 3)
#define R1_PT_PCD   (1ULL << 4)
#define R1_PT_A     (1ULL << 5)
#define R1_PT_D     (1ULL << 6)
#define R1_PT_PS    (1ULL << 7)
#define R1_PT_NX    (1ULL << 63)

#define R1_PT_ADDR_MASK     0x000FFFFFFFFFF000ULL
#define R1_PT_1G_ADDR_MASK  0x000FFFFFC0000000ULL
#define R1_PT_2M_ADDR_MASK  0x000FFFFFFFE00000ULL

#define R1_PAGE_SIZE_4K     0x1000ULL
#define R1_PAGE_SIZE_2M     0x200000ULL
#define R1_PAGE_SIZE_1G     0x40000000ULL
#define R1_PAGE_SIZE_512G   0x8000000000ULL

/* Abstract page-table allocator so NPT core runs identically in Linux kernel & host unit tests */
typedef struct {
	void *(*alloc_page)(void *ctx, u64 *pa_out);
	void  (*free_page)(void *ctx, void *va, u64 pa);
	void *(*pa_to_va)(void *ctx, u64 pa);
	void *ctx;
} r1_npt_alloc_t;

typedef struct {
	u64            *pml4_va;
	u64             pml4_pa;
	bool            use_1g_pages;
	u64             mapped_limit;     /* highest identity-mapped physical address */
	u64             isolated_pages;   /* count of 4 KiB pages marked Present=0 */
	u64             table_pages_used; /* count of 4 KiB NPT structure pages allocated */
	r1_npt_alloc_t  alloc;
} r1_npt_t;

/* Initialize 4-level identity-mapped NPT covering [0, phys_limit) using 1 GiB (or 2 MiB) pages. */
int  r1_npt_init(r1_npt_t *npt, const r1_npt_alloc_t *alloc, u64 phys_limit, bool use_1g);
void r1_npt_destroy(r1_npt_t *npt);

/* Ensure physical range [base, base + size) is identity-mapped (for >512 GiB MMIO BARs). */
int  r1_npt_map_range(r1_npt_t *npt, u64 base, u64 size);

/* Split 1 GiB -> 2 MiB -> 4 KiB as needed and mark 4 KiB GPA page Present=0 (isolated). */
int  r1_npt_unmap_4k(r1_npt_t *npt, u64 gpa);

/* Re-map a previously isolated 4 KiB GPA page Present=1|W|U (used on dynamic model unload). */
int  r1_npt_remap_4k(r1_npt_t *npt, u64 gpa);

/* Unmap a contiguous physical range of 4 KiB pages. */
int  r1_npt_unmap_range(r1_npt_t *npt, u64 base, u64 size);

/* Query NPT translation for gpa. Returns true if Present, writing leaf level (1=4K, 2=2M, 3=1G) and raw entry. */
bool r1_npt_lookup(const r1_npt_t *npt, u64 gpa, int *level_out, u64 *entry_out);

/* Guest virtual-to-physical page table walk supporting 4-level and 5-level (LA57) paging,
 * 1 GiB / 2 MiB / 4 KiB pages, and full >4 GiB physical addresses via phys_read callback. */
typedef bool (*r1_phys_read_u64_fn)(void *ctx, u64 pa, u64 *val_out);

bool r1_guest_gva_to_gpa(u64 guest_cr3, u64 guest_cr4, u64 gva,
			 r1_phys_read_u64_fn phys_read, void *ctx,
			 u64 *gpa_out, u64 *leaf_pte_out);

#endif /* R1_NPT_H */
