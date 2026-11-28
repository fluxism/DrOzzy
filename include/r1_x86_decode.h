/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_X86_DECODE_H
#define R1_X86_DECODE_H

#include "r1_compat.h"

#define R1_X86_MAX_INSN_LEN 15

/* Opcode maps */
#define R1_MAP_1BYTE  0U
#define R1_MAP_0F     1U
#define R1_MAP_0F38   2U
#define R1_MAP_0F3A   3U

/* Prefix / encoding kinds */
#define R1_ENC_LEGACY 0U
#define R1_ENC_VEX2   1U
#define R1_ENC_VEX3   2U
#define R1_ENC_EVEX   3U
#define R1_ENC_XOP    4U

/* Instruction classification flags */
#define R1_INSN_F_CONTROL_FLOW (1U << 0)  /* JMP/Jcc/CALL/RET/IRET/LOOP/SYSCALL/INT */
#define R1_INSN_F_PRIVILEGED   (1U << 1)  /* CLI/STI/HLT/WRMSR/RDMSR/IN/OUT/CR/DR/SVM/VMX */
#define R1_INSN_F_STACK_OP     (1U << 2)  /* PUSH/POP/ENTER/LEAVE/CALL/RET/modifies RSP */
#define R1_INSN_F_LOCK         (1U << 3)  /* LOCK prefix (0xF0) */
#define R1_INSN_F_MEM_READ     (1U << 4)  /* reads memory operand */
#define R1_INSN_F_MEM_WRITE    (1U << 5)  /* writes memory operand */
#define R1_INSN_F_RIP_REL      (1U << 6)  /* RIP-relative addressing */
#define R1_INSN_F_DIV          (1U << 7)  /* DIV / IDIV */
#define R1_INSN_F_UD           (1U << 8)  /* UD0 / UD1 / UD2 */
#define R1_INSN_F_NOP          (1U << 9)  /* NOP / multi-byte NOP */
#define R1_INSN_F_PURE_REG_SET (1U << 10) /* safe register-zero/mov/nop for patches */
#define R1_INSN_F_STRING_OP    (1U << 11) /* MOVS/STOS/LODS/CMPS/SCAS */
#define R1_INSN_F_REP          (1U << 12) /* REP/REPE/REPNE prefix */

typedef struct {
	u8   len;
	u8   encoding;      /* R1_ENC_* */
	u8   map;           /* R1_MAP_* */
	u8   opcode;
	u8   rex;
	u8   modrm;
	u8   sib;
	u8   has_modrm;
	u8   has_sib;
	u8   has_66;
	u8   has_67;
	u8   has_f2;
	u8   has_f3;
	u8   disp_size;
	u8   imm_size;
	u8   op_size;       /* 1, 2, 4, or 8 bytes for GP ops */
	s8   dest_reg;      /* 0..15 if GP register destination, -1 otherwise */
	u32  flags;         /* R1_INSN_F_* */
} r1_x86_insn_t;

/* Decode a single 64-bit x86-64 instruction. Returns length (1..15) or -1 on invalid/truncated. */
int  r1_x86_decode(const u8 *code, int max_len, r1_x86_insn_t *out);
int  r1_x86_decode_len(const u8 *code, int max_len);

/* Format a concise disassembly/mnemonic string for telemetry. */
void r1_x86_format_mnemonic(const u8 *code, int len, const r1_x86_insn_t *insn,
			    char *out, size_t cap);

/* Strict static validator for Ring -1 live-patch byte sequences.
 * Returns true iff patch is exact length, decodes cleanly to instruction boundaries,
 * and contains zero forbidden opcodes (control-flow, privileged, stack-mutating,
 * LOCK, memory writes, traps, or RSP writes).
 */
bool r1_validate_patch_bytes(const u8 *patch, int patch_len, int expected_len,
			     const char **reject_reason);

#endif /* R1_X86_DECODE_H */
