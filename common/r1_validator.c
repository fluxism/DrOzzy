/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * common/r1_validator.c — Strict static safety verifier for Ring -1 live patches.
 * Enforces an allowlist-of-safe-semantics policy on top of full x86-64 decoding so
 * neither heuristics nor an LLM can ever emit control-flow hijacks, privileged ops,
 * stack imbalances, LOCK prefixes, or memory writes.
 */
#include "r1_x86_decode.h"

bool r1_validate_patch_bytes(const u8 *patch, int patch_len, int expected_len,
			     const char **reject_reason)
{
	int pos = 0;

	if (reject_reason)
		*reject_reason = NULL;

	if (!patch || expected_len <= 0 || expected_len > R1_X86_MAX_INSN_LEN) {
		if (reject_reason)
			*reject_reason = "invalid expected instruction length";
		return false;
	}

	if (patch_len != expected_len) {
		if (reject_reason)
			*reject_reason = "patch byte length mismatch";
		return false;
	}

	while (pos < patch_len) {
		r1_x86_insn_t insn;
		int step = r1_x86_decode(patch + pos, patch_len - pos, &insn);

		if (step <= 0 || pos + step > patch_len) {
			if (reject_reason)
				*reject_reason = "patch contains undecodable or truncated instruction";
			return false;
		}

		if (insn.flags & R1_INSN_F_CONTROL_FLOW) {
			if (reject_reason)
				*reject_reason = "control-flow transfer forbidden in patch";
			return false;
		}

		if (insn.flags & R1_INSN_F_PRIVILEGED) {
			if (reject_reason)
				*reject_reason = "privileged/system instruction forbidden in patch";
			return false;
		}

		if (insn.flags & R1_INSN_F_UD) {
			if (reject_reason)
				*reject_reason = "trap/UD instruction forbidden in patch";
			return false;
		}

		if (insn.flags & R1_INSN_F_STACK_OP) {
			if (reject_reason)
				*reject_reason = "stack/RSP mutation forbidden in patch";
			return false;
		}

		if (insn.flags & R1_INSN_F_LOCK) {
			if (reject_reason)
				*reject_reason = "LOCK prefix forbidden in patch";
			return false;
		}

		if (insn.flags & (R1_INSN_F_MEM_WRITE | R1_INSN_F_MEM_READ | R1_INSN_F_STRING_OP)) {
			if (reject_reason)
				*reject_reason = "memory/string access forbidden in patch";
			return false;
		}

		if (insn.flags & R1_INSN_F_DIV) {
			if (reject_reason)
				*reject_reason = "DIV/IDIV instruction forbidden in patch";
			return false;
		}

		if (insn.dest_reg == 4) {
			if (reject_reason)
				*reject_reason = "RSP register write forbidden in patch";
			return false;
		}

		/* Strict allowlist: ONLY NOPs and pure register-safe zero/mov instructions */
		if (!(insn.flags & (R1_INSN_F_NOP | R1_INSN_F_PURE_REG_SET))) {
			if (reject_reason)
				*reject_reason = "opcode outside strict safe-patch allowlist";
			return false;
		}

		pos += step;
	}

	return (pos == patch_len);
}
