/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * common/r1_policy.c — Non-overridable Ring -1 Hard Safety Policy & Tier 0 Surgeon.
 */
#include "r1_policy.h"

static void r1_strscpy_local(char *dst, const char *src, size_t cap)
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

static bool r1_str_eq_or_prefix(const char *hay, const char *rule)
{
	size_t rlen;

	if (!hay || !rule || !hay[0] || !rule[0])
		return false;
	rlen = r1_strlen(rule);
	if (r1_strncmp(hay, rule, rlen) == 0) {
		char next = hay[rlen];
		/* Exact module match, or symbol prefix like btrfs_ / nvme_ / ext4_ */
		if (next == '\0' || next == '_' || next == '+' || next == '.' || next == '/')
			return true;
	}
	return false;
}

static const char *const g_default_denylist[] = {
	"btrfs",
	"nvme",
	"nvme_core",
	"ext4",
	"jbd2",
	"xfs",
	"dm_mod",
	"dm_crypt",
	"md_mod",
	"mm",
	"sched",
	"__schedule",
	"try_to_wake_up",
	"alloc_pages",
	"kmem_cache",
	"__kmalloc",
	"vfree",
	"vmalloc",
	"rcu",
	"spin",
	"mutex",
	"rwsem",
	"ring1_surgeon",
};

void r1_policy_init_defaults(r1_policy_cfg_t *cfg)
{
	size_t i;

	if (!cfg)
		return;
	r1_memset(cfg, 0, sizeof(*cfg));
	cfg->mode = R1_MODE_AUDIT; /* Safe default on first install */
	cfg->allowlist_only = 0;
	cfg->hard_halt_on_danger = 0; /* Hand off cleanly to Linux oops/kdump by default */
	cfg->allow_count = 0;
	cfg->deny_count = 0;

	for (i = 0; i < ARRAY_SIZE(g_default_denylist) && cfg->deny_count < R1_MAX_SUBSYS_RULES; i++) {
		r1_strscpy_local(cfg->denylist[cfg->deny_count], g_default_denylist[i],
				 R1_SUBSYS_NAME_LEN);
		cfg->deny_count++;
	}
}

/* Non-removable core protection list enforced unconditionally inside Ring -1.
 * Even if userspace clears or misconfigures /etc/ring1-surgeon.conf, Ring -1
 * refuses live instruction patching in critical storage, MM, scheduler, RCU, or
 * hypervisor self-code to prevent silent filesystem/memory corruption. */
static const char *const g_immutable_core_denylist[] = {
	"btrfs",
	"nvme",
	"nvme_core",
	"ext4",
	"jbd2",
	"xfs",
	"dm_mod",
	"dm_crypt",
	"md_mod",
	"mm",
	"sched",
	"__schedule",
	"rcu",
	"ring1_surgeon",
};

bool r1_policy_is_denylisted(const r1_policy_cfg_t *cfg, const char *module, const char *symbol)
{
	size_t k;
	u32 i;

	if (!cfg)
		return true;
	for (k = 0; k < ARRAY_SIZE(g_immutable_core_denylist); k++) {
		if (r1_str_eq_or_prefix(module, g_immutable_core_denylist[k]) ||
		    r1_str_eq_or_prefix(symbol, g_immutable_core_denylist[k]))
			return true;
	}
	for (i = 0; i < cfg->deny_count && i < R1_MAX_SUBSYS_RULES; i++) {
		if (r1_str_eq_or_prefix(module, cfg->denylist[i]) ||
		    r1_str_eq_or_prefix(symbol, cfg->denylist[i]))
			return true;
	}
	return false;
}

bool r1_policy_is_allowlisted(const r1_policy_cfg_t *cfg, const char *module, const char *symbol)
{
	u32 i;

	if (!cfg)
		return false;
	for (i = 0; i < cfg->allow_count && i < R1_MAX_SUBSYS_RULES; i++) {
		if (r1_str_eq_or_prefix(module, cfg->allowlist[i]) ||
		    r1_str_eq_or_prefix(symbol, cfg->allowlist[i]))
			return true;
	}
	return false;
}

static bool is_benign_early_probe(const r1_fault_info_t *info)
{
	/* Linux early-boot futex_detect_cmpxchg() probe on NULL */
	if (info->vector == 14 && info->cr2 == 0 && info->orig_len >= 3 &&
	    (info->orig_bytes[0] == 0x3E || info->orig_bytes[0] == 0xF0) &&
	    info->orig_bytes[1] == 0x0F && info->orig_bytes[2] == 0xB1)
		return true;
	return false;
}

bool r1_policy_hard_gate(const r1_policy_cfg_t *cfg, const r1_fault_info_t *info,
			 const r1_x86_insn_t *insn, r1_verdict_t *out)
{
	if (!cfg || !info || !out)
		return true;

	/* 1. Mandatory PASS_TO_LINUX rules */
	if (info->cpl != 0) {
		out->action = R1_ACT_PASS_TO_LINUX;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Userspace (CPL=3) fault delegated to Linux.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & R1_CTX_EXTABLE) {
		out->action = R1_ACT_PASS_TO_LINUX;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Covered by Linux _ASM_EXTABLE fixup; delegating.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & R1_CTX_BUG_WARN) {
		out->action = R1_ACT_PASS_TO_LINUX;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Linux WARN_ON (__bug_table warning); delegating.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (is_benign_early_probe(info)) {
		out->action = R1_ACT_PASS_TO_LINUX;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Benign kernel cmpxchg probe; delegating.",
				 sizeof(out->diagnosis));
		return true;
	}

	/* 2. Mandatory HALT_FOR_DUMP (safe reject / handoff to Linux oops) rules */
	if (info->vector == 8) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Double Fault (#DF) cannot be safely live-patched.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & R1_CTX_BUG_FATAL) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Kernel BUG() assertion failure; refusing blind skip.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & R1_CTX_NMI_CTX) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Fault in NMI context; unsafe to patch.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & R1_CTX_IRQ_CTX) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Fault in IRQ/softirq context; unsafe to patch.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & (R1_CTX_LOCK_HELD | R1_CTX_IF_DISABLED)) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Lock held or IRQs disabled; refusing patch to prevent corruption.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (!(info->ctx_flags & R1_CTX_STACK_OK)) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Kernel stack invalid or guard-page fault; unsafe to patch.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (!(info->ctx_flags & R1_CTX_OBS_COMPLETE) || !insn || insn->len == 0) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Incomplete fault observation or undecodable instruction.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (info->ctx_flags & R1_CTX_SIDE_EFFECT) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Irreversible side-effect hazard flagged; refusing patch.",
				 sizeof(out->diagnosis));
		return true;
	}

	if ((info->ctx_flags & R1_CTX_DENYLISTED) ||
	    r1_policy_is_denylisted(cfg, info->module, info->symbol)) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Critical/denylisted subsystem (storage/MM/sched); refusing patch.",
				 sizeof(out->diagnosis));
		return true;
	}

	if (cfg->allowlist_only &&
	    !(info->ctx_flags & R1_CTX_ALLOWLISTED) &&
	    !r1_policy_is_allowlisted(cfg, info->module, info->symbol)) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		r1_strscpy_local(out->diagnosis, "Subsystem not in allowlist; refusing patch.",
				 sizeof(out->diagnosis));
		return true;
	}

	return false;
}

static bool emit_zero_reg_patch(s8 reg, int ilen, u8 *buf)
{
	int pos = 0;

	if (reg < 0 || reg > 15 || reg == 4 || ilen <= 0 || ilen > R1_X86_MAX_INSN_LEN)
		return false;

	if (ilen >= 5 && reg < 8) {
		/* mov r32, 0 (5 bytes, preserves RFLAGS, zero-extends to 64-bit) */
		buf[pos++] = (u8)(0xB8 + reg);
		buf[pos++] = 0x00;
		buf[pos++] = 0x00;
		buf[pos++] = 0x00;
		buf[pos++] = 0x00;
	} else if (ilen >= 6 && reg >= 8) {
		/* REX.B + mov r32, 0 (6 bytes, preserves RFLAGS, zero-extends to 64-bit) */
		buf[pos++] = 0x41;
		buf[pos++] = (u8)(0xB8 + (reg & 7));
		buf[pos++] = 0x00;
		buf[pos++] = 0x00;
		buf[pos++] = 0x00;
		buf[pos++] = 0x00;
	} else if (reg < 8 && ilen >= 2) {
		/* xor r32, r32 (2 bytes) */
		buf[pos++] = 0x31;
		buf[pos++] = (u8)(0xC0 | ((u8)reg << 3) | (u8)reg);
	} else if (reg >= 8 && ilen >= 3) {
		/* REX.RB + xor r32, r32 (3 bytes) */
		buf[pos++] = 0x45;
		buf[pos++] = 0x31;
		buf[pos++] = (u8)(0xC0 | ((u8)(reg & 7) << 3) | (u8)(reg & 7));
	} else {
		return false;
	}

	while (pos < ilen)
		buf[pos++] = 0x90;
	return true;
}

void r1_tier0_triage(const r1_policy_cfg_t *cfg, const r1_fault_info_t *info,
		     r1_verdict_t *out)
{
	r1_x86_insn_t insn;
	int ilen;
	const char *reject = NULL;
	u8 patch[16];
	bool synthesized = false;
	bool zero_rdx = false;

	if (!out)
		return;
	r1_memset(out, 0, sizeof(*out));

	if (!cfg || !info) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_POLICY;
		return;
	}

	ilen = r1_x86_decode(info->orig_bytes, info->orig_len, &insn);
	if (ilen <= 0)
		r1_memset(&insn, 0, sizeof(insn));

	if (r1_policy_hard_gate(cfg, info, (ilen > 0) ? &insn : NULL, out))
		return;

	/* Tier 0 deterministic patch synthesis */
	r1_memset(patch, 0x90, sizeof(patch));

	if (info->vector == 0) {
		/* #DE Divide Error: verify DIV/IDIV and emit zero-quotient sequence */
		if (insn.flags & R1_INSN_F_DIV) {
			if (insn.op_size == 1 && ilen >= 2) {
				patch[0] = 0x30; /* xor al, al */
				patch[1] = 0xC0;
				synthesized = true;
			} else if (ilen >= 2) {
				patch[0] = 0x31; /* xor eax, eax (zeroes full RAX) */
				patch[1] = 0xC0;
				synthesized = true;
				zero_rdx = true;
			}
			r1_strscpy_local(out->diagnosis,
					 "Tier 0: Ring 0 #DE divide-by-zero; zeroing quotient (RAX=0, RDX=0).",
					 sizeof(out->diagnosis));
		}
	} else if (info->vector == 6) {
		/* #UD Invalid Opcode (already verified NOT in __bug_table) */
		if (insn.flags & R1_INSN_F_UD) {
			/* Exact-length NOP sled */
			synthesized = true;
			r1_strscpy_local(out->diagnosis,
					 "Tier 0: Non-BUG Ring 0 #UD trap; replacing with NOP sled.",
					 sizeof(out->diagnosis));
		}
	} else if (info->vector == 14) {
		/* #PF Unhandled Ring 0 Page Fault: conservative NULL/low-address recovery */
		if (info->cr2 < 0x10000ULL &&
		    !(insn.flags & (R1_INSN_F_CONTROL_FLOW | R1_INSN_F_STACK_OP |
				    R1_INSN_F_LOCK | R1_INSN_F_PRIVILEGED |
				    R1_INSN_F_STRING_OP))) {
			if ((insn.flags & R1_INSN_F_MEM_WRITE) &&
			    !(insn.flags & R1_INSN_F_MEM_READ)) {
				/* Pure NULL/low-addr store -> exact-length NOP sled */
				synthesized = true;
				r1_strscpy_local(out->diagnosis,
						 "Tier 0: Ring 0 NULL/low-addr store (#PF); skipping store with NOP sled.",
						 sizeof(out->diagnosis));
			} else if ((insn.flags & R1_INSN_F_MEM_READ) &&
				   !(insn.flags & R1_INSN_F_MEM_WRITE) &&
				   insn.dest_reg >= 0 && insn.dest_reg != 4) {
				/* Pure NULL/low-addr load into GP reg -> zero destination register */
				if (emit_zero_reg_patch(insn.dest_reg, ilen, patch)) {
					synthesized = true;
					r1_strscpy_local(out->diagnosis,
							 "Tier 0: Ring 0 NULL/low-addr load (#PF); zeroing destination register.",
							 sizeof(out->diagnosis));
				}
			}
		}
	}

	if (!synthesized) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_DETERMINISTIC;
		r1_strscpy_local(out->diagnosis,
				 "Tier 0: Complex/non-NULL fault has no provably safe deterministic patch.",
				 sizeof(out->diagnosis));
		return;
	}

	if (!r1_validate_patch_bytes(patch, ilen, ilen, &reject)) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_DETERMINISTIC;
		r1_strscpy_local(out->diagnosis,
				 reject ? reject : "Tier 0 patch failed static validator.",
				 sizeof(out->diagnosis));
		return;
	}

	r1_memcpy(out->patch_bytes, patch, (size_t)ilen);
	out->patch_len = (u8)ilen;
	out->zero_rdx = zero_rdx;
	out->tier = R1_TIER_DETERMINISTIC;

	if (cfg->mode == R1_MODE_AUDIT)
		out->action = R1_ACT_AUDIT_ONLY;
	else
		out->action = R1_ACT_PATCH_BYTES;
}

static int hex_nibble(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return 10 + (c - 'a');
	if (c >= 'A' && c <= 'F')
		return 10 + (c - 'A');
	return -1;
}

static const char *find_tag(const char *hay, const char *needle)
{
	size_t nlen = r1_strlen(needle);
	size_t i;

	if (nlen == 0)
		return hay;
	for (i = 0; hay[i]; i++) {
		if (r1_strncmp(hay + i, needle, nlen) == 0)
			return hay + i;
	}
	return NULL;
}

static void copy_line_value(const char *p, char *dst, size_t cap)
{
	size_t i = 0;

	while (*p == ' ' || *p == '\t')
		p++;
	while (*p && *p != '\n' && *p != '\r' && i + 1 < cap)
		dst[i++] = *p++;
	dst[i] = '\0';
}

bool r1_apply_llm_proposal(const r1_policy_cfg_t *cfg, const r1_fault_info_t *info,
			   const char *llm_text, r1_verdict_t *out)
{
	r1_x86_insn_t insn;
	int ilen;
	const char *p_diag, *p_act, *p_pat;
	char diag[160], act[32], pat_s[128];

	if (!cfg || !info || !llm_text || !out)
		return false;
	r1_memset(out, 0, sizeof(*out));

	ilen = r1_x86_decode(info->orig_bytes, info->orig_len, &insn);
	if (ilen <= 0)
		r1_memset(&insn, 0, sizeof(insn));

	/* Hard safety policy ALWAYS runs first and CANNOT be overridden by the LLM */
	if (r1_policy_hard_gate(cfg, info, (ilen > 0) ? &insn : NULL, out))
		return true;

	r1_strscpy_local(diag, "Tier 1 LLM diagnosis", sizeof(diag));
	act[0] = '\0';
	pat_s[0] = '\0';

	p_diag = find_tag(llm_text, "DIAGNOSIS:");
	if (p_diag)
		copy_line_value(p_diag + 10, diag, sizeof(diag));
	p_act = find_tag(llm_text, "ACTION:");
	if (p_act)
		copy_line_value(p_act + 7, act, sizeof(act));
	p_pat = find_tag(llm_text, "PATCH:");
	if (p_pat)
		copy_line_value(p_pat + 6, pat_s, sizeof(pat_s));

	if (r1_strncmp(act, "PATCH_BYTES", 11) == 0) {
		u8 patch[16];
		int plen = 0;
		const char *q = pat_s;
		const char *reject = NULL;

		while (*q && plen < 16) {
			int hi, lo;

			while (*q == ' ' || *q == ',' || *q == '\t')
				q++;
			if (!*q)
				break;
			if (q[0] == '0' && (q[1] == 'x' || q[1] == 'X'))
				q += 2;
			hi = hex_nibble(q[0]);
			lo = q[1] ? hex_nibble(q[1]) : -1;
			if (hi < 0 || lo < 0)
				return false;
			patch[plen++] = (u8)((hi << 4) | lo);
			q += 2;
		}

		if (!r1_validate_patch_bytes(patch, plen, ilen, &reject))
			return false;

		r1_memcpy(out->patch_bytes, patch, (size_t)plen);
		out->patch_len = (u8)plen;
		out->zero_rdx = (info->vector == 0);
		out->tier = R1_TIER_LLM;
		r1_strscpy_local(out->diagnosis, diag, sizeof(out->diagnosis));
		out->action = (cfg->mode == R1_MODE_AUDIT) ? R1_ACT_AUDIT_ONLY : R1_ACT_PATCH_BYTES;
		return true;
	}

	if (r1_strncmp(act, "PASS_TO_LINUX", 13) == 0) {
		/* PASS_TO_LINUX is only valid when Linux can actually handle the fault
		 * (CPL=3, _ASM_EXTABLE, or WARN_ON). For unhandled Ring 0 faults, reject
		 * LLM PASS_TO_LINUX so Tier 0 deterministic surgeon can safely recover! */
		if (info->cpl == 0 && !(info->ctx_flags & (R1_CTX_EXTABLE | R1_CTX_BUG_WARN)))
			return false;
		out->action = R1_ACT_PASS_TO_LINUX;
		out->tier = R1_TIER_LLM;
		r1_strscpy_local(out->diagnosis, diag, sizeof(out->diagnosis));
		return true;
	}

	if (r1_strncmp(act, "HALT_FOR_DUMP", 13) == 0) {
		out->action = R1_ACT_HALT_FOR_DUMP;
		out->tier = R1_TIER_LLM;
		r1_strscpy_local(out->diagnosis, diag, sizeof(out->diagnosis));
		return true;
	}

	return false;
}
