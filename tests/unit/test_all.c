/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tests/unit/test_all.c — Host unit test suite covering:
 *   1. Complete x86-64 decoder (legacy, REX, VEX2/3, EVEX, SIB, RIP-rel, groups)
 *   2. Strict static patch validator (valid patches + adversarial/illegal opcodes)
 *   3. Hard safety policy & Tier 0 deterministic surgeon (all fault classes & hazards)
 *   4. Dynamic 4-level AMD NPT (1G -> 2M -> 4K splitting, isolation, >128 GiB, LA57 PT walk)
 *   5. Hardened freestanding .r1m LLM engine (header fuzzing + AVX2 Q4_K/Q6_K SMP inference)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <pthread.h>
#include <stdatomic.h>

#include "r1_svm.h"
#include "r1_x86_decode.h"
#include "r1_policy.h"
#include "r1_npt.h"
#include "r1_llm_engine.h"

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
	if (cond) { \
		g_pass++; \
	} else { \
		fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, (msg)); \
		g_fail++; \
	} \
} while (0)

/* ============================================================================
 * 1. x86-64 Decoder Tests (Legacy / REX / SIB / RIP-rel / VEX / EVEX)
 * ============================================================================ */
static void test_decoder(void)
{
	struct {
		const char *name;
		u8          bytes[16];
		int         len;
		u32         expect_flags;
		s8          expect_dest;
	} cases[] = {
		/* Basic & fault instructions */
		{ "nop", {0x90}, 1, R1_INSN_F_NOP | R1_INSN_F_PURE_REG_SET, -1 },
		{ "ud2", {0x0F, 0x0B}, 2, R1_INSN_F_UD | R1_INSN_F_PRIVILEGED, -1 },
		{ "ud1 eax, eax", {0x0F, 0xB9, 0xC0}, 3, R1_INSN_F_UD, -1 },
		{ "ud0 eax, eax", {0x0F, 0xFF, 0xC0}, 3, R1_INSN_F_UD, -1 },
		{ "div ecx", {0xF7, 0xF1}, 2, R1_INSN_F_DIV, -1 },
		{ "div rcx (REX.W)", {0x48, 0xF7, 0xF1}, 3, R1_INSN_F_DIV, -1 },
		{ "idiv byte [rax]", {0xF6, 0x38}, 2, R1_INSN_F_DIV | R1_INSN_F_MEM_READ, -1 },
		{ "mov dword [0x0], 0xdeadbeef (SIB+disp32+imm32)",
		  {0xC7, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE}, 11,
		  R1_INSN_F_MEM_WRITE, -1 },
		{ "mov qword [rax], rdx", {0x48, 0x89, 0x10}, 3, R1_INSN_F_MEM_WRITE, -1 },
		{ "mov eax, [rbx+0x10]", {0x8B, 0x43, 0x10}, 3, R1_INSN_F_MEM_READ, 0 },
		{ "mov r12, [rip+0x1234] (RIP-relative)",
		  {0x4C, 0x8B, 0x25, 0x34, 0x12, 0x00, 0x00}, 7,
		  R1_INSN_F_MEM_READ | R1_INSN_F_RIP_REL, 12 },
		{ "movabs rax, imm64",
		  {0x48, 0xB8, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88}, 10,
		  R1_INSN_F_PURE_REG_SET, 0 },
		{ "movzx r9d, byte [rsi+rcx*4+0x8]",
		  {0x44, 0x0F, 0xB6, 0x4C, 0x8E, 0x08}, 6,
		  R1_INSN_F_MEM_READ, 9 },
		{ "lock cmpxchg [rdi], esi",
		  {0xF0, 0x0F, 0xB1, 0x37}, 4,
		  R1_INSN_F_LOCK | R1_INSN_F_MEM_READ | R1_INSN_F_MEM_WRITE, -1 },
		{ "5-byte multi-byte nop (0F 1F 44 00 00)",
		  {0x0F, 0x1F, 0x44, 0x00, 0x00}, 5,
		  R1_INSN_F_NOP | R1_INSN_F_PURE_REG_SET, -1 },
		/* VEX2 & VEX3 (AVX / AVX2 / FMA) */
		{ "VEX2 vzeroupper", {0xC5, 0xF8, 0x77}, 3, 0, -1 },
		{ "VEX2 vaddps ymm0, ymm1, ymm2", {0xC5, 0xF4, 0x58, 0xC2}, 4, 0, -1 },
		{ "VEX2 vmovups ymm0, [rdi+0x20]", {0xC5, 0xFC, 0x10, 0x47, 0x20}, 5, R1_INSN_F_MEM_READ, -1 },
		{ "VEX3 vfmadd231ps ymm0, ymm1, [rax+rcx*4]",
		  {0xC4, 0xE2, 0x75, 0xB8, 0x04, 0x88}, 6, R1_INSN_F_MEM_READ, -1 },
		{ "VEX3 vperm2f128 ymm0, ymm1, ymm2, 0x01 (0F 3A imm8)",
		  {0xC4, 0xE3, 0x75, 0x06, 0xC2, 0x01}, 6, 0, -1 },
		/* EVEX (AVX-512 on Zen 5 / Strix Point) */
		{ "EVEX vaddps zmm0, zmm1, zmm2",
		  {0x62, 0xF1, 0x74, 0x48, 0x58, 0xC2}, 6, 0, -1 },
		{ "EVEX vmovdqu64 zmm16, [rax+0x40]",
		  {0x62, 0xE1, 0xFE, 0x48, 0x6F, 0x40, 0x01}, 7, R1_INSN_F_MEM_READ, -1 },
		{ "EVEX vshuff32x4 zmm0, zmm1, zmm2, 0x03 (map 0F 3A imm8)",
		  {0x62, 0xF3, 0x75, 0x48, 0x23, 0xC2, 0x03}, 7, 0, -1 },
		{ "EVEX vfmadd231ps zmm0, zmm1, [rip+0x40]",
		  {0x62, 0xF2, 0x75, 0x48, 0xB8, 0x05, 0x40, 0x00, 0x00, 0x00}, 10,
		  R1_INSN_F_MEM_READ | R1_INSN_F_RIP_REL, -1 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		r1_x86_insn_t insn;
		int len = r1_x86_decode(cases[i].bytes, 15, &insn);
		CHECK(len == cases[i].len, cases[i].name);
		CHECK((insn.flags & cases[i].expect_flags) == cases[i].expect_flags, cases[i].name);
		if (cases[i].expect_dest >= 0)
			CHECK(insn.dest_reg == cases[i].expect_dest, cases[i].name);
	}

	/* Truncated / invalid instructions must fail cleanly */
	u8 bad_evex[] = {0x62, 0xF1, 0x70, 0x48, 0x58, 0xC2}; /* P1 bit 2 == 0 -> invalid EVEX */
	u8 bad_legacy64[] = {0x60}; /* PUSHAD invalid in 64-bit */
	u8 trunc_modrm[] = {0x48, 0x8B}; /* missing ModRM */
	CHECK(r1_x86_decode_len(bad_evex, sizeof(bad_evex)) == -1, "reject invalid EVEX");
	CHECK(r1_x86_decode_len(bad_legacy64, sizeof(bad_legacy64)) == -1, "reject 32-bit PUSHAD");
	CHECK(r1_x86_decode_len(trunc_modrm, sizeof(trunc_modrm)) == -1, "reject truncated ModRM");
}

/* ============================================================================
 * 2. Strict Static Patch Validator Tests (Valid + Adversarial)
 * ============================================================================ */
static void test_validator(void)
{
	const char *reason = NULL;

	/* Valid patches */
	u8 nop2[] = {0x90, 0x90};
	u8 xor_eax[] = {0x31, 0xC0};
	u8 xor_eax_nop[] = {0x31, 0xC0, 0x90};
	u8 mov_eax_0[] = {0xB8, 0x00, 0x00, 0x00, 0x00};
	u8 mb_nop5[] = {0x0F, 0x1F, 0x44, 0x00, 0x00};
	u8 xor_r12[] = {0x45, 0x31, 0xE4, 0x90, 0x90, 0x90, 0x90};
	CHECK(r1_validate_patch_bytes(nop2, 2, 2, &reason), "valid 2B nop");
	CHECK(r1_validate_patch_bytes(xor_eax, 2, 2, &reason), "valid xor eax,eax");
	CHECK(r1_validate_patch_bytes(xor_eax_nop, 3, 3, &reason), "valid xor eax,eax; nop");
	CHECK(r1_validate_patch_bytes(mov_eax_0, 5, 5, &reason), "valid mov eax, 0");
	CHECK(r1_validate_patch_bytes(mb_nop5, 5, 5, &reason), "valid 5B multi-byte nop");
	CHECK(r1_validate_patch_bytes(xor_r12, 7, 7, &reason), "valid xor r12d, r12d + nops");

	/* Adversarial / forbidden patches MUST ALL be rejected */
	struct {
		const char *name;
		u8 bytes[12];
		int len;
	} bad[] = {
		{ "jmp rel8", {0xEB, 0x00}, 2 },
		{ "jmp rel32", {0xE9, 0x00, 0x00, 0x00, 0x00}, 5 },
		{ "call rel32", {0xE8, 0x00, 0x00, 0x00, 0x00}, 5 },
		{ "ret", {0xC3}, 1 },
		{ "jnz rel8", {0x75, 0x02}, 2 },
		{ "cli", {0xFA}, 1 },
		{ "sti", {0xFB}, 1 },
		{ "hlt", {0xF4}, 1 },
		{ "int3", {0xCC}, 1 },
		{ "int 0x80", {0xCD, 0x80}, 2 },
		{ "syscall", {0x0F, 0x05}, 2 },
		{ "wrmsr", {0x0F, 0x30}, 2 },
		{ "ud2", {0x0F, 0x0B}, 2 },
		{ "vmrun", {0x0F, 0x01, 0xD8}, 3 },
		{ "swapgs", {0x0F, 0x01, 0xF8}, 3 },
		{ "push rax", {0x50}, 1 },
		{ "pop rax", {0x58}, 1 },
		{ "xor esp, esp (RSP mutation!)", {0x31, 0xE4}, 2 },
		{ "mov esp, 0 (RSP mutation!)", {0xBC, 0x00, 0x00, 0x00, 0x00}, 5 },
		{ "mov [rax], edx (memory write!)", {0x89, 0x10}, 2 },
		{ "mov eax, [rax] (memory read!)", {0x8B, 0x00}, 2 },
		{ "lock nop", {0xF0, 0x90}, 2 },
		{ "indirect jmp [rax]", {0xFF, 0x20}, 2 },
		{ "xbegin", {0xC7, 0xF8, 0x00, 0x00, 0x00, 0x00}, 6 },
		{ "truncated mov", {0xB8, 0x00, 0x00}, 3 },
	};

	for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
		bool ok = r1_validate_patch_bytes(bad[i].bytes, bad[i].len, bad[i].len, &reason);
		CHECK(!ok && reason != NULL, bad[i].name);
	}
	CHECK(!r1_validate_patch_bytes(nop2, 2, 3, &reason), "reject length mismatch");
}

/* ============================================================================
 * 3. Hard Safety Policy & Tier 0 Surgeon Tests
 * ============================================================================ */
static void test_policy_and_tier0(void)
{
	r1_policy_cfg_t cfg;
	r1_fault_info_t f;
	r1_verdict_t v;

	r1_policy_init_defaults(&cfg);
	CHECK(cfg.mode == R1_MODE_AUDIT, "default mode is AUDIT");

	/* Enforce mode tests */
	cfg.mode = R1_MODE_ENFORCE;

	/* 3a. #PF NULL store in non-critical driver -> PATCH_BYTES (11x 0x90) */
	memset(&f, 0, sizeof(f));
	f.vector = 14; f.cpl = 0; f.cr2 = 0; f.error_code = 2;
	f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE;
	u8 pf_store[] = {0xC7, 0x04, 0x25, 0x00, 0x00, 0x00, 0x00, 0xEF, 0xBE, 0xAD, 0xDE};
	memcpy(f.orig_bytes, pf_store, 11); f.orig_len = 11;
	strcpy(f.module, "test_drv"); strcpy(f.symbol, "test_drv_write+0x10");
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_PATCH_BYTES && v.patch_len == 11 && v.patch_bytes[0] == 0x90,
	      "Tier 0 #PF NULL store -> 11B NOP");

	/* 3b. Same fault in AUDIT mode -> AUDIT_ONLY (never mutates .text) */
	cfg.mode = R1_MODE_AUDIT;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_AUDIT_ONLY && v.patch_len == 11, "Audit mode returns AUDIT_ONLY");
	cfg.mode = R1_MODE_ENFORCE;

	/* 3c. #PF NULL store inside btrfs -> HALT_FOR_DUMP (denylisted!) */
	strcpy(f.module, "btrfs"); strcpy(f.symbol, "btrfs_commit_transaction+0x40");
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_HALT_FOR_DUMP, "btrfs fault rejected by hard denylist");

	/* 3d. Even an LLM proposing PATCH_BYTES cannot override btrfs / lock_held / irq_ctx! */
	const char *llm_try = "DIAGNOSIS: Skip store.\nACTION: PATCH_BYTES\nPATCH: 90 90 90 90 90 90 90 90 90 90 90\n";
	CHECK(r1_apply_llm_proposal(&cfg, &f, llm_try, &v), "LLM proposal evaluated");
	CHECK(v.action == R1_ACT_HALT_FOR_DUMP, "LLM CANNOT override btrfs denylist");

	/* 3e. Spinlock held -> HALT_FOR_DUMP */
	strcpy(f.module, "test_drv"); strcpy(f.symbol, "test_drv_write+0x10");
	f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE | R1_CTX_LOCK_HELD;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_HALT_FOR_DUMP, "lock_held -> HALT_FOR_DUMP");

	/* 3f. IRQ context -> HALT_FOR_DUMP */
	f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE | R1_CTX_IRQ_CTX;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_HALT_FOR_DUMP, "irq_ctx -> HALT_FOR_DUMP");

	/* 3g. _ASM_EXTABLE -> PASS_TO_LINUX */
	f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE | R1_CTX_EXTABLE;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_PASS_TO_LINUX, "extable -> PASS_TO_LINUX");

	/* 3h. WARN_ON -> PASS_TO_LINUX */
	f.vector = 6;
	f.orig_bytes[0] = 0x0F; f.orig_bytes[1] = 0x0B; f.orig_len = 2;
	f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE | R1_CTX_BUG_WARN;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_PASS_TO_LINUX, "WARN_ON -> PASS_TO_LINUX");

	/* 3i. Non-BUG #UD -> 2B NOP */
	f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_PATCH_BYTES && v.patch_len == 2 &&
	      v.patch_bytes[0] == 0x90 && v.patch_bytes[1] == 0x90, "non-BUG #UD -> 2B NOP");

	/* 3j. #DE div ecx -> xor eax, eax + zero_rdx */
	f.vector = 0;
	f.orig_bytes[0] = 0xF7; f.orig_bytes[1] = 0xF1; f.orig_len = 2;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_PATCH_BYTES && v.patch_len == 2 &&
	      v.patch_bytes[0] == 0x31 && v.patch_bytes[1] == 0xC0 && v.zero_rdx,
	      "#DE div ecx -> xor eax, eax");

	/* 3k. #PF NULL load mov eax, [rbx+0x10] -> xor eax, eax; nop */
	f.vector = 14; f.cr2 = 0x10; f.error_code = 0;
	f.orig_bytes[0] = 0x8B; f.orig_bytes[1] = 0x43; f.orig_bytes[2] = 0x10; f.orig_len = 3;
	r1_tier0_triage(&cfg, &f, &v);
	CHECK(v.action == R1_ACT_PATCH_BYTES && v.patch_len == 3 &&
	      v.patch_bytes[0] == 0x31 && v.patch_bytes[1] == 0xC0 && v.patch_bytes[2] == 0x90,
	      "#PF NULL load -> xor eax, eax; nop");

	/* 3l. Adversarial LLM patch (trying to inject jmp) must be rejected */
	const char *bad_llm = "DIAGNOSIS: Hack.\nACTION: PATCH_BYTES\nPATCH: eb 00 90\n";
	CHECK(!r1_apply_llm_proposal(&cfg, &f, bad_llm, &v), "reject adversarial LLM jmp patch");

	/* 3m. Immutable Ring -1 core denylist cannot be disabled even when cfg.deny_count == 0 */
	{
		r1_policy_cfg_t empty_cfg = cfg;
		const char *critical_mods[] = { "btrfs", "nvme", "ext4", "mm", "sched", "ring1_surgeon" };
		empty_cfg.deny_count = 0;
		for (size_t i = 0; i < sizeof(critical_mods) / sizeof(critical_mods[0]); i++) {
			r1_fault_info_t cf = f;
			snprintf(cf.module, sizeof(cf.module), "%s", critical_mods[i]);
			r1_tier0_triage(&empty_cfg, &cf, &v);
			CHECK(v.action == R1_ACT_HALT_FOR_DUMP, "immutable core denylist blocks critical subsystem");
		}
	}
}

/* ============================================================================
 * 4. NPT Page-Splitting, >128 GiB Mapping, Isolation & LA57 Guest PT Walk
 * ============================================================================ */
typedef struct {
	u8  *pages[256];
	u64  pas[256];
	int  count;
	int  freed;
} mock_npt_pool_t;

static void *mock_alloc(void *ctx, u64 *pa_out)
{
	mock_npt_pool_t *p = (mock_npt_pool_t *)ctx;
	void *mem = NULL;
	if (p->count >= 256)
		return NULL;
	if (posix_memalign(&mem, 4096, 4096) != 0)
		return NULL;
	memset(mem, 0, 4096);
	/* Use synthetic >4 GiB physical addresses to prove zero 4 GiB assumption! */
	u64 pa = 0x2000000000ULL + (u64)p->count * 4096ULL;
	p->pages[p->count] = (u8 *)mem;
	p->pas[p->count] = pa;
	p->count++;
	*pa_out = pa;
	return mem;
}

static void mock_free(void *ctx, void *va, u64 pa)
{
	mock_npt_pool_t *p = (mock_npt_pool_t *)ctx;
	(void)pa;
	free(va);
	p->freed++;
}

static void *mock_pa_to_va(void *ctx, u64 pa)
{
	mock_npt_pool_t *p = (mock_npt_pool_t *)ctx;
	for (int i = 0; i < p->count; i++) {
		if (p->pas[i] == pa)
			return p->pages[i];
	}
	return NULL;
}

static bool mock_guest_phys_read(void *ctx, u64 pa, u64 *val_out)
{
	mock_npt_pool_t *p = (mock_npt_pool_t *)ctx;
	u64 base = pa & ~0xFFFULL;
	u64 off  = pa & 0xFFFULL;
	u8 *va = (u8 *)mock_pa_to_va(p, base);
	if (!va || off + 8 > 4096)
		return false;
	memcpy(val_out, va + off, 8);
	return true;
}

static void test_npt_and_ptwalk(void)
{
	mock_npt_pool_t pool;
	r1_npt_alloc_t alloc = { mock_alloc, mock_free, mock_pa_to_va, &pool };
	r1_npt_t npt;
	int lvl = 0;
	u64 ent = 0;

	memset(&pool, 0, sizeof(pool));
	/* Initialize NPT covering 512 GiB with 1 GiB pages (costs only 2 pages!) */
	CHECK(r1_npt_init(&npt, &alloc, 0x20A0200000ULL, true) == 0, "NPT init 128GiB+ MMIO");
	CHECK(npt.table_pages_used == 2, "512 GiB 1G NPT uses exactly 2 pages initially");

	/* High Strix Point Radeon 890M MMIO BAR @ 0x20_A01F_F000 must be 1G mapped */
	CHECK(r1_npt_lookup(&npt, 0x20A01FF000ULL, &lvl, &ent) && lvl == 3,
	      "0x20_a01f_f000 mapped via 1G huge page");

	/* Isolate a 4 KiB Ring -1 private page at >128 GiB (0x20_1234_5000) */
	CHECK(r1_npt_unmap_4k(&npt, 0x2012345000ULL) == 0, "split & unmap 4K page at 128+ GiB");
	CHECK(!r1_npt_lookup(&npt, 0x2012345000ULL, &lvl, &ent), "isolated 4K page is Present=0");
	/* Adjacent 4 KiB page remains mapped at 4K level */
	CHECK(r1_npt_lookup(&npt, 0x2012346000ULL, &lvl, &ent) && lvl == 1 &&
	      (ent & R1_PT_ADDR_MASK) == 0x2012346000ULL, "adjacent 4K page still identity-mapped");
	/* Neighboring 2 MiB region remains 2M huge page */
	CHECK(r1_npt_lookup(&npt, 0x2012600000ULL, &lvl, &ent) && lvl == 2,
	      "neighboring 2M region remains 2M huge page");
	/* Neighboring 1 GiB region remains 1G huge page */
	CHECK(r1_npt_lookup(&npt, 0x2080000000ULL, &lvl, &ent) && lvl == 3,
	      "neighboring 1G region remains 1G huge page");

	/* Remap isolated page (dynamic model unload path) */
	CHECK(r1_npt_remap_4k(&npt, 0x2012345000ULL) == 0, "remap previously isolated 4K page");
	CHECK(r1_npt_lookup(&npt, 0x2012345000ULL, &lvl, &ent) && lvl == 1 && npt.isolated_pages == 0,
	      "remapped 4K page Present=1 again");

	/* Extend NPT above 512 GiB (e.g., 1 TiB USB4 PCIe BAR) */
	CHECK(r1_npt_map_range(&npt, 0x10000000000ULL, 0x10000000ULL) == 0, "map range at 1 TiB");
	CHECK(r1_npt_lookup(&npt, 0x10000001000ULL, &lvl, &ent) && lvl == 3, "1 TiB BAR mapped");

	r1_npt_destroy(&npt);
	CHECK(pool.freed == pool.count, "r1_npt_destroy frees every allocated NPT page (zero leaks)");

	/* Test guest_gva_to_gpa in BOTH 4-level and 5-level (LA57) modes with >128 GiB page tables */
	memset(&pool, 0, sizeof(pool));
	u64 pml5_pa, pml4_pa, pdpt_pa, pd_pa, pt_pa;
	u64 *pml5 = (u64 *)mock_alloc(&pool, &pml5_pa);
	u64 *pml4 = (u64 *)mock_alloc(&pool, &pml4_pa);
	u64 *pdpt = (u64 *)mock_alloc(&pool, &pdpt_pa);
	u64 *pd   = (u64 *)mock_alloc(&pool, &pd_pa);
	u64 *pt   = (u64 *)mock_alloc(&pool, &pt_pa);
	u64 gva = 0xFFFFFFFFC0123456ULL;
	u64 target_gpa = 0x2055AA0000ULL;

	pml5[(gva >> 48) & 0x1FF] = pml4_pa | R1_PT_P | R1_PT_W;
	pml4[(gva >> 39) & 0x1FF] = pdpt_pa | R1_PT_P | R1_PT_W;
	pdpt[(gva >> 30) & 0x1FF] = pd_pa   | R1_PT_P | R1_PT_W;
	pd[(gva >> 21) & 0x1FF]   = pt_pa   | R1_PT_P | R1_PT_W;
	pt[(gva >> 12) & 0x1FF]   = target_gpa | R1_PT_P | R1_PT_W;

	u64 out_gpa = 0;
	CHECK(r1_guest_gva_to_gpa(pml4_pa, 0, gva, mock_guest_phys_read, &pool, &out_gpa, NULL) &&
	      out_gpa == (target_gpa | 0x456ULL), "4-level guest PT walk >128 GiB");
	CHECK(r1_guest_gva_to_gpa(pml5_pa, R1_CR4_LA57, gva, mock_guest_phys_read, &pool, &out_gpa, NULL) &&
	      out_gpa == (target_gpa | 0x456ULL), "5-level (LA57) guest PT walk >128 GiB");

	for (int i = 0; i < pool.count; i++)
		free(pool.pages[i]);
}

/* ============================================================================
 * 5. Hardened .r1m LLM Engine Test (Validation + AVX2 Q4_K/Q6_K SMP Inference)
 * ============================================================================ */
#define TEST_THREADS 4
static _Atomic int g_mt_workers_ran = 0;

typedef struct {
	r1_parallel_fn_t fn;
	void *ctx;
	int tid;
} mt_arg_t;

static void *mt_tramp(void *p)
{
	mt_arg_t *a = (mt_arg_t *)p;
	atomic_fetch_add(&g_mt_workers_ran, 1);
	a->fn(a->tid, TEST_THREADS, a->ctx);
	return NULL;
}

static void host_mt_dispatch(r1_parallel_fn_t fn, void *ctx)
{
	pthread_t th[TEST_THREADS];
	mt_arg_t args[TEST_THREADS];

	for (int i = 1; i < TEST_THREADS; i++) {
		args[i].fn = fn;
		args[i].ctx = ctx;
		args[i].tid = i;
		pthread_create(&th[i], NULL, mt_tramp, &args[i]);
	}
	fn(0, TEST_THREADS, ctx);
	for (int i = 1; i < TEST_THREADS; i++)
		pthread_join(th[i], NULL);
}

static void test_llm_engine(const char *r1m_path)
{
	int fd = open(r1m_path, O_RDONLY);
	CHECK(fd >= 0, "open synthetic tiny_test.r1m");
	if (fd < 0)
		return;

	struct stat st;
	fstat(fd, &st);
	u8 *buf = (u8 *)malloc((size_t)st.st_size);
	ssize_t rd = read(fd, buf, (size_t)st.st_size);
	close(fd);
	CHECK(rd == st.st_size, "read tiny_test.r1m");

	u64 arena_need = 0;
	CHECK(r1_llm_validate_header(buf, (u64)st.st_size, &arena_need), "validate valid .r1m header");
	CHECK(arena_need > 0 && arena_need < (16ULL << 20), "reasonable dynamic arena size");

	/* Negative header validation tests (must reject corrupted models safely!) */
	CHECK(!r1_llm_validate_header(buf, 1024, NULL), "reject truncated <4K .r1m");
	u8 *corrupt = (u8 *)malloc((size_t)st.st_size);
	memcpy(corrupt, buf, (size_t)st.st_size);
	corrupt[0] = 'X';
	CHECK(!r1_llm_validate_header(corrupt, (u64)st.st_size, NULL), "reject bad magic");
	memcpy(corrupt, buf, (size_t)st.st_size);
	((r1m_header_t *)corrupt)->total_used = (u64)st.st_size + 4096ULL;
	CHECK(!r1_llm_validate_header(corrupt, (u64)st.st_size, NULL), "reject total_used > file_size");
	memcpy(corrupt, buf, (size_t)st.st_size);
	((r1m_header_t *)corrupt)->merge_ht_cap = 33; /* non-power-of-2 */
	CHECK(!r1_llm_validate_header(corrupt, (u64)st.st_size, NULL), "reject non-pow2 merge_ht_cap");
	free(corrupt);

	void *arena = NULL;
	CHECK(posix_memalign(&arena, 64, (size_t)arena_need) == 0, "alloc LLM arena");

	r1_llm_state_t llm;
	CHECK(r1_llm_init(&llm, buf, (u64)st.st_size, arena, arena_need, host_mt_dispatch),
	      "r1_llm_init succeeds");

	char out[256] = {0};
	int ptok = 0, gtok = 0;
	int n = r1_llm_generate(&llm, "Ring -1 Surgeon", "EXC: #UD (vec=6) BYTES: 0f 0b",
				out, sizeof(out), 8, &ptok, &gtok, NULL, NULL);
	CHECK(n > 0 && ptok > 10 && gtok >= 1, "r1_llm_generate produces tokens");
	CHECK(strstr(out, "ACTION: PATCH_BYTES") != NULL && strstr(out, "PATCH: 90 90") != NULL,
	      "tiny .r1m AVX2 Q4_K/Q6_K inference outputs expected 3-line verdict");
	CHECK(atomic_load(&g_mt_workers_ran) > 0, "parallel SMP matmul workers participated");

	/* Feed LLM output into policy verifier */
	r1_policy_cfg_t cfg;
	r1_fault_info_t f;
	r1_verdict_t v;
	r1_policy_init_defaults(&cfg);
	cfg.mode = R1_MODE_ENFORCE;
	memset(&f, 0, sizeof(f));
	f.vector = 6; f.cpl = 0; f.ctx_flags = R1_CTX_STACK_OK | R1_CTX_OBS_COMPLETE;
	f.orig_bytes[0] = 0x0F; f.orig_bytes[1] = 0x0B; f.orig_len = 2;
	strcpy(f.module, "test_drv"); strcpy(f.symbol, "test_ud+0x4");
	CHECK(r1_apply_llm_proposal(&cfg, &f, out, &v) && v.action == R1_ACT_PATCH_BYTES &&
	      v.tier == R1_TIER_LLM && v.patch_len == 2,
	      "LLM verdict verified end-to-end by Ring -1 policy & validator");

	free(arena);
	free(buf);
}

int main(int argc, char **argv)
{
	const char *r1m_path = (argc > 1) ? argv[1] : "build/tiny_test.r1m";

	test_decoder();
	test_validator();
	test_policy_and_tier0();
	test_npt_and_ptwalk();
	test_llm_engine(r1m_path);

	printf("[UNIT TESTS] PASSED=%d FAILED=%d\n", g_pass, g_fail);
	return (g_fail == 0) ? 0 : 1;
}
