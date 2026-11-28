/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_POLICY_H
#define R1_POLICY_H

#include "r1_compat.h"
#include "r1_uapi.h"
#include "r1_x86_decode.h"

typedef struct {
	u32 vector;
	u32 cpl;
	u32 source;          /* R1_SRC_* */
	u64 error_code;
	u64 cr2;
	u64 rip_gva;
	u64 rip_gpa;
	u64 rsp;
	u64 rflags;
	u64 rax;
	u64 rdx;
	u32 ctx_flags;       /* R1_CTX_* */
	u8  orig_bytes[16];
	u8  orig_len;
	char symbol[64];
	char module[32];
	char log_tail[128];
} r1_fault_info_t;

typedef struct {
	u32  action;         /* R1_ACT_* */
	u32  tier;           /* R1_TIER_* */
	u8   patch_bytes[16];
	u8   patch_len;
	bool zero_rdx;       /* set RDX=0 for #DE remainder determinism */
	char diagnosis[160];
} r1_verdict_t;

typedef struct {
	u32  mode;               /* R1_MODE_* */
	u32  allowlist_only;
	u32  hard_halt_on_danger;
	u32  allow_count;
	u32  deny_count;
	char allowlist[R1_MAX_SUBSYS_RULES][R1_SUBSYS_NAME_LEN];
	char denylist[R1_MAX_SUBSYS_RULES][R1_SUBSYS_NAME_LEN];
} r1_policy_cfg_t;

void r1_policy_init_defaults(r1_policy_cfg_t *cfg);
bool r1_policy_is_denylisted(const r1_policy_cfg_t *cfg, const char *module, const char *symbol);
bool r1_policy_is_allowlisted(const r1_policy_cfg_t *cfg, const char *module, const char *symbol);

/* Evaluate hard Ring -1 safety gates.
 * Returns true if a mandatory hard policy action (PASS_TO_LINUX or HALT_FOR_DUMP) was decided
 * and MUST NOT be overridden by Tier 0 or Tier 1 LLM.
 * Returns false if the fault is eligible for patch synthesis (Tier 0 / Tier 1).
 */
bool r1_policy_hard_gate(const r1_policy_cfg_t *cfg, const r1_fault_info_t *info,
			 const r1_x86_insn_t *insn, r1_verdict_t *out);

/* Tier 0 deterministic fast-path surgeon (<1 ms). Always enforces hard gates & static validator. */
void r1_tier0_triage(const r1_policy_cfg_t *cfg, const r1_fault_info_t *info,
		     r1_verdict_t *out);

/* Parse & strictly verify a 3-line Tier 1 LLM response (DIAGNOSIS / ACTION / PATCH),
 * enforcing the non-overridable hard policy gates and static x86-64 validator.
 */
bool r1_apply_llm_proposal(const r1_policy_cfg_t *cfg, const r1_fault_info_t *info,
			   const char *llm_text, r1_verdict_t *out);

#endif /* R1_POLICY_H */
