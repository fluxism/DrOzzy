/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * common/r1_x86_decode.c — Complete 64-bit x86-64 instruction decoder.
 * Supports legacy prefixes, REX, VEX2/VEX3, XOP, EVEX (AVX-512), 1/2/3-byte
 * opcodes, ModRM, SIB, RIP-relative addressing, displacements, immediates,
 * and semantic safety classification for Ring -1 static verification.
 */
#include "r1_x86_decode.h"

static int decode_modrm(const u8 *code, int pos, int max_len, bool addr32,
			r1_x86_insn_t *out)
{
	u8 modrm, mod, rm;
	int disp = 0;

	if (pos >= max_len)
		return -1;
	modrm = code[pos++];
	out->has_modrm = 1;
	out->modrm = modrm;

	mod = (modrm >> 6) & 3U;
	rm  = modrm & 7U;

	if (mod == 3U)
		return pos;

	/* Memory operand present */
	if (rm == 4U) {
		u8 sib, base;

		if (pos >= max_len)
			return -1;
		sib = code[pos++];
		out->has_sib = 1;
		out->sib = sib;
		base = sib & 7U;

		if (mod == 0U && base == 5U)
			disp = 4;
		else if (mod == 1U)
			disp = 1;
		else if (mod == 2U)
			disp = 4;
	} else {
		if (mod == 0U) {
			if (rm == 5U) {
				disp = 4;
				if (!addr32)
					out->flags |= R1_INSN_F_RIP_REL;
			}
		} else if (mod == 1U) {
			disp = 1;
		} else if (mod == 2U) {
			disp = 4;
		}
	}

	if (pos + disp > max_len)
		return -1;
	out->disp_size = (u8)disp;
	return pos + disp;
}

static bool is_invalid_64bit_opcode(u8 op)
{
	switch (op) {
	case 0x06: case 0x07: case 0x0E:
	case 0x16: case 0x17: case 0x1E: case 0x1F:
	case 0x27: case 0x2F: case 0x37: case 0x3F:
	case 0x60: case 0x61:
	case 0x82: case 0x9A:
	case 0xCE: case 0xD4: case 0xD5: case 0xD6:
	case 0xEA:
		return true;
	default:
		return false;
	}
}

int r1_x86_decode(const u8 *code, int max_len, r1_x86_insn_t *out)
{
	int pos = 0;
	bool pfx_66 = false, pfx_67 = false, pfx_f2 = false, pfx_f3 = false;
	bool pfx_lock = false;
	u8 rex = 0;
	bool rex_w = false, rex_r = false, rex_b = false;
	bool has_modrm = false;
	int imm_size = 0;
	int op_imm_word;
	u8 op;

	if (!code || !out || max_len <= 0)
		return -1;
	if (max_len > R1_X86_MAX_INSN_LEN)
		max_len = R1_X86_MAX_INSN_LEN;

	r1_memset(out, 0, sizeof(*out));
	out->dest_reg = -1;
	out->op_size = 4;

	/* 1. Legacy prefixes */
	while (pos < max_len) {
		u8 b = code[pos];

		if (b == 0x66) {
			pfx_66 = true;
			pos++;
		} else if (b == 0x67) {
			pfx_67 = true;
			pos++;
		} else if (b == 0xF0) {
			pfx_lock = true;
			pos++;
		} else if (b == 0xF2) {
			pfx_f2 = true;
			pos++;
		} else if (b == 0xF3) {
			pfx_f3 = true;
			pos++;
		} else if (b == 0x26 || b == 0x2E || b == 0x36 ||
			   b == 0x3E || b == 0x64 || b == 0x65) {
			pos++;
		} else {
			break;
		}
	}

	out->has_66 = pfx_66 ? 1 : 0;
	out->has_67 = pfx_67 ? 1 : 0;
	out->has_f2 = pfx_f2 ? 1 : 0;
	out->has_f3 = pfx_f3 ? 1 : 0;
	if (pfx_lock)
		out->flags |= R1_INSN_F_LOCK;
	if (pfx_f2 || pfx_f3)
		out->flags |= R1_INSN_F_REP;

	if (pos >= max_len)
		return -1;

	/* 2. Check VEX2 (C5), VEX3 (C4), EVEX (62), or XOP (8F with map >= 8) */
	if (code[pos] == 0xC5 || code[pos] == 0xC4 || code[pos] == 0x62 ||
	    (code[pos] == 0x8F && pos + 1 < max_len && (code[pos + 1] & 0x1FU) >= 8U)) {
		u8 lead = code[pos++];
		u8 map = R1_MAP_0F;

		/* VEX/EVEX/XOP forbid 66/F2/F3/LOCK/REX before prefix */
		if (pfx_66 || pfx_f2 || pfx_f3 || pfx_lock)
			return -1;

		if (lead == 0xC5) {
			/* VEX2: C5 [R vvvv L pp] opcode */
			if (pos + 1 >= max_len)
				return -1;
			pos++; /* VEX2 payload */
			out->encoding = R1_ENC_VEX2;
			map = R1_MAP_0F;
		} else if (lead == 0xC4 || lead == 0x8F) {
			/* VEX3 / XOP: lead [R X B mmmmm] [W vvvv L pp] opcode */
			u8 p0;

			if (pos + 2 >= max_len)
				return -1;
			p0 = code[pos++];
			pos++; /* p1 */
			if (lead == 0xC4) {
				u8 m = p0 & 0x1FU;

				out->encoding = R1_ENC_VEX3;
				if (m == 1U)
					map = R1_MAP_0F;
				else if (m == 2U)
					map = R1_MAP_0F38;
				else if (m == 3U)
					map = R1_MAP_0F3A;
				else
					return -1;
			} else {
				u8 m = p0 & 0x1FU;

				out->encoding = R1_ENC_XOP;
				if (m == 8U)
					map = R1_MAP_0F3A; /* XOP map 8 has imm8 */
				else if (m == 9U)
					map = R1_MAP_0F38; /* XOP map 9 has no imm */
				else if (m == 10U)
					map = R1_MAP_0F;   /* XOP map 10 has imm32 */
				else
					return -1;
			}
		} else {
			/* EVEX: 62 P0 P1 P2 opcode */
			u8 p0, p1;
			u8 m;

			if (pos + 3 >= max_len)
				return -1;
			p0 = code[pos++];
			p1 = code[pos++];
			pos++; /* p2 */
			/* P1 bit 2 must be 1 in valid EVEX */
			if ((p1 & 0x04U) == 0)
				return -1;
			out->encoding = R1_ENC_EVEX;
			m = p0 & 0x07U;
			if (m == 1U)
				map = R1_MAP_0F;
			else if (m == 2U)
				map = R1_MAP_0F38;
			else if (m == 3U)
				map = R1_MAP_0F3A;
			else if (m == 5U || m == 6U)
				map = R1_MAP_0F; /* AVX512-FP16 MAP5/MAP6 */
			else
				return -1;
		}

		if (pos >= max_len)
			return -1;
		op = code[pos++];
		out->map = map;
		out->opcode = op;

		if (out->encoding == R1_ENC_XOP && map == R1_MAP_0F) {
			has_modrm = true;
			imm_size = 4;
		} else if (map == R1_MAP_0F3A) {
			has_modrm = true;
			imm_size = 1;
		} else if (map == R1_MAP_0F38) {
			has_modrm = true;
			imm_size = 0;
		} else {
			/* VEX/EVEX map 0F */
			if (op == 0x77 || op == 0xAE) {
				/* VZEROUPPER / VZEROALL (77 has no ModRM; AE has ModRM) */
				has_modrm = (op == 0xAE);
			} else {
				has_modrm = true;
				if (op == 0x70 || op == 0x71 || op == 0x72 || op == 0x73 ||
				    op == 0xC2 || op == 0xC4 || op == 0xC5 || op == 0xC6)
					imm_size = 1;
			}
		}

		if (has_modrm) {
			pos = decode_modrm(code, pos, max_len, pfx_67, out);
			if (pos < 0)
				return -1;
			if (((out->modrm >> 6) & 3U) != 3U) {
				/* Conservative memory classification for vector loads/stores */
				out->flags |= R1_INSN_F_MEM_READ;
				if (op == 0x11 || op == 0x13 || op == 0x17 || op == 0x29 ||
				    op == 0x2B || op == 0x7E || op == 0x7F || op == 0xD6 ||
				    op == 0xE7)
					out->flags |= R1_INSN_F_MEM_WRITE;
			}
		}

		if (pos + imm_size > max_len)
			return -1;
		out->imm_size = (u8)imm_size;
		pos += imm_size;
		out->len = (u8)pos;
		return pos;
	}

	/* 3. REX prefix (0x40..0x4F) */
	if ((code[pos] & 0xF0U) == 0x40U) {
		rex = code[pos++];
		out->rex = rex;
		rex_w = (rex & 0x08U) != 0;
		rex_r = (rex & 0x04U) != 0;
		rex_b = (rex & 0x01U) != 0;
	}

	if (pos >= max_len)
		return -1;

	op_imm_word = pfx_66 ? 2 : 4;
	out->op_size = rex_w ? 8 : (pfx_66 ? 2 : 4);
	op = code[pos++];
	out->opcode = op;
	out->encoding = R1_ENC_LEGACY;

	/* 4. Two-byte (0F) and three-byte (0F 38 / 0F 3A) opcode maps */
	if (op == 0x0F) {
		u8 op2;

		if (pos >= max_len)
			return -1;
		op2 = code[pos++];
		out->map = R1_MAP_0F;
		out->opcode = op2;

		if (op2 == 0x38) {
			u8 op3;

			if (pos >= max_len)
				return -1;
			op3 = code[pos++];
			out->map = R1_MAP_0F38;
			out->opcode = op3;
			has_modrm = true;
			if (op3 == 0x80 || op3 == 0x81 || op3 == 0x82) /* INVEPT/INVVPID/INVPCID */
				out->flags |= R1_INSN_F_PRIVILEGED;
		} else if (op2 == 0x3A) {
			u8 op3;

			if (pos >= max_len)
				return -1;
			op3 = code[pos++];
			out->map = R1_MAP_0F3A;
			out->opcode = op3;
			has_modrm = true;
			imm_size = 1;
		} else if (op2 >= 0x80 && op2 <= 0x8F) {
			/* Jcc rel32 */
			imm_size = 4;
			out->flags |= R1_INSN_F_CONTROL_FLOW;
		} else if (op2 == 0x0B) {
			/* UD2 */
			has_modrm = false;
			out->flags |= R1_INSN_F_UD | R1_INSN_F_PRIVILEGED;
		} else if (op2 == 0xB9 || op2 == 0xFF) {
			/* UD1 / UD0 */
			has_modrm = true;
			out->flags |= R1_INSN_F_UD | R1_INSN_F_PRIVILEGED;
		} else if (op2 == 0x05 || op2 == 0x07 || op2 == 0x34 || op2 == 0x35) {
			/* SYSCALL / SYSRET / SYSENTER / SYSEXIT */
			has_modrm = false;
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_PRIVILEGED;
		} else if (op2 == 0x06 || op2 == 0x08 || op2 == 0x09 ||
			   op2 == 0x30 || op2 == 0x32 || op2 == 0xAA) {
			/* CLTS / INVD / WBINVD / WRMSR / RDMSR / RSM */
			has_modrm = false;
			out->flags |= R1_INSN_F_PRIVILEGED;
		} else if (op2 == 0x31 || op2 == 0x33 || op2 == 0xA2 ||
			   op2 == 0x77 || (op2 >= 0xC8 && op2 <= 0xCF)) {
			/* RDTSC / RDPMC / CPUID / EMMS / BSWAP */
			has_modrm = false;
			if (op2 >= 0xC8 && op2 <= 0xCF) {
				u8 dreg = (u8)((op2 - 0xC8) | (rex_b ? 8U : 0U));
				out->dest_reg = (s8)dreg;
				if (dreg == 4U)
					out->flags |= R1_INSN_F_STACK_OP;
			}
		} else if (op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA8 || op2 == 0xA9) {
			/* PUSH/POP FS/GS */
			has_modrm = false;
			out->flags |= R1_INSN_F_STACK_OP;
		} else if (op2 == 0x00 || op2 == 0x01 || op2 == 0x02 || op2 == 0x03 ||
			   (op2 >= 0x20 && op2 <= 0x23)) {
			/* Group 6/7 (SLDT/STR/LLDT/LTR/SGDT/SIDT/LGDT/LIDT/SWAPGS/SVM/VMX), LAR/LSL, MOV CR/DR */
			has_modrm = true;
			out->flags |= R1_INSN_F_PRIVILEGED;
		} else if (op2 == 0x1F) {
			/* Multi-byte NOP */
			has_modrm = true;
			out->flags |= R1_INSN_F_NOP | R1_INSN_F_PURE_REG_SET;
		} else if (op2 == 0x0F) {
			/* 3DNow!: 0F 0F ModRM imm8 */
			has_modrm = true;
			imm_size = 1;
		} else if (op2 == 0xBA || op2 == 0xA4 || op2 == 0xAC ||
			   op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 ||
			   op2 == 0xC2 || op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6) {
			has_modrm = true;
			imm_size = 1;
		} else {
			/* Standard 0F xx ModRM ops (MOVZX/MOVSX B6/B7/BE/BF, CMOVcc 40..4F,
			 * SETcc 90..9F, IMUL AF, BT/BTS/BTR/BTC, CMPXCHG B0/B1, XADD C0/C1, SSE, etc.) */
			has_modrm = true;
		}
	} else {
		/* 5. 1-byte opcodes */
		if (is_invalid_64bit_opcode(op))
			return -1;
		out->map = R1_MAP_1BYTE;

		switch (op) {
		case 0x00: case 0x01: case 0x02: case 0x03:
		case 0x08: case 0x09: case 0x0A: case 0x0B:
		case 0x10: case 0x11: case 0x12: case 0x13:
		case 0x18: case 0x19: case 0x1A: case 0x1B:
		case 0x20: case 0x21: case 0x22: case 0x23:
		case 0x28: case 0x29: case 0x2A: case 0x2B:
		case 0x30: case 0x31: case 0x32: case 0x33:
		case 0x38: case 0x39: case 0x3A: case 0x3B:
		case 0x63: /* MOVSXD */
		case 0x84: case 0x85: case 0x86: case 0x87: /* TEST / XCHG */
		case 0x88: case 0x89: case 0x8A: case 0x8B: /* MOV */
		case 0x8D: /* LEA */
		case 0xD0: case 0xD1: case 0xD2: case 0xD3: /* shifts by 1/CL */
			has_modrm = true;
			break;

		case 0x8C: case 0x8E: /* MOV seg */
			has_modrm = true;
			out->flags |= R1_INSN_F_PRIVILEGED;
			break;

		case 0x8F: /* POP r/m64 (non-XOP) */
			has_modrm = true;
			out->flags |= R1_INSN_F_STACK_OP;
			break;

		case 0xD8: case 0xD9: case 0xDA: case 0xDB:
		case 0xDC: case 0xDD: case 0xDE: case 0xDF: /* x87 FPU */
			has_modrm = true;
			break;

		case 0xFE: case 0xFF: /* Group 4 / Group 5 */
			has_modrm = true;
			if (pos < max_len) {
				u8 reg = (code[pos] >> 3) & 7U;
				if (op == 0xFF) {
					if (reg == 2U || reg == 3U)
						out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_STACK_OP;
					else if (reg == 4U || reg == 5U)
						out->flags |= R1_INSN_F_CONTROL_FLOW;
					else if (reg == 6U)
						out->flags |= R1_INSN_F_STACK_OP;
				}
			}
			break;

		case 0x04: case 0x0C: case 0x14: case 0x1C:
		case 0x24: case 0x2C: case 0x34: case 0x3C:
		case 0xA8:
			imm_size = 1;
			out->dest_reg = 0; /* AL */
			out->op_size = 1;
			break;

		case 0x05: case 0x0D: case 0x15: case 0x1D:
		case 0x25: case 0x2D: case 0x35: case 0x3D:
		case 0xA9:
			imm_size = op_imm_word;
			out->dest_reg = 0; /* RAX/EAX/AX */
			break;

		case 0x6A: /* PUSH imm8 */
			imm_size = 1;
			out->flags |= R1_INSN_F_STACK_OP;
			break;

		case 0x68: /* PUSH imm32/16 */
			imm_size = op_imm_word;
			out->flags |= R1_INSN_F_STACK_OP;
			break;

		case 0xCD: /* INT imm8 */
			imm_size = 1;
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_PRIVILEGED;
			break;

		case 0xE4: case 0xE5: case 0xE6: case 0xE7: /* IN/OUT imm8 */
			imm_size = 1;
			out->flags |= R1_INSN_F_PRIVILEGED;
			break;

		case 0xEB: case 0xE0: case 0xE1: case 0xE2: case 0xE3: /* JMP/LOOP/JRCXZ rel8 */
		case 0x70: case 0x71: case 0x72: case 0x73:
		case 0x74: case 0x75: case 0x76: case 0x77:
		case 0x78: case 0x79: case 0x7A: case 0x7B:
		case 0x7C: case 0x7D: case 0x7E: case 0x7F:
			imm_size = 1;
			out->flags |= R1_INSN_F_CONTROL_FLOW;
			break;

		case 0xE8: /* CALL rel32 */
			imm_size = 4;
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_STACK_OP;
			break;

		case 0xE9: /* JMP rel32 */
			imm_size = 4;
			out->flags |= R1_INSN_F_CONTROL_FLOW;
			break;

		case 0x69: /* IMUL r, r/m, imm32/16 */
			has_modrm = true;
			imm_size = op_imm_word;
			break;

		case 0x6B: /* IMUL r, r/m, imm8 */
		case 0x80: case 0x83: /* Group 1 r/m, imm8 */
		case 0xC0: case 0xC1: /* shifts by imm8 */
			has_modrm = true;
			imm_size = 1;
			break;

		case 0x81: /* Group 1 r/m, imm32/16 */
			has_modrm = true;
			imm_size = op_imm_word;
			break;

		case 0xC6: /* MOV r/m8, imm8 (or XABORT if modrm==F8) */
			has_modrm = true;
			imm_size = 1;
			out->op_size = 1;
			if (pos < max_len && code[pos] == 0xF8)
				out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_PRIVILEGED;
			break;

		case 0xC7: /* MOV r/m32/64, imm32 (or XBEGIN if modrm==F8) */
			has_modrm = true;
			imm_size = op_imm_word;
			if (pos < max_len && code[pos] == 0xF8)
				out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_PRIVILEGED;
			break;

		case 0xF6: /* Group 3 byte */
			has_modrm = true;
			out->op_size = 1;
			if (pos < max_len) {
				u8 reg = (code[pos] >> 3) & 7U;
				if (reg <= 1U)
					imm_size = 1;
				else if (reg == 6U || reg == 7U)
					out->flags |= R1_INSN_F_DIV;
			}
			break;

		case 0xF7: /* Group 3 word/dword/qword */
			has_modrm = true;
			if (pos < max_len) {
				u8 reg = (code[pos] >> 3) & 7U;
				if (reg <= 1U)
					imm_size = op_imm_word;
				else if (reg == 6U || reg == 7U)
					out->flags |= R1_INSN_F_DIV;
			}
			break;

		case 0xA0: case 0xA1: /* MOV AL/RAX, moffs */
			imm_size = pfx_67 ? 4 : 8;
			out->flags |= R1_INSN_F_MEM_READ;
			out->dest_reg = 0;
			if (op == 0xA0)
				out->op_size = 1;
			break;

		case 0xA2: case 0xA3: /* MOV moffs, AL/RAX */
			imm_size = pfx_67 ? 4 : 8;
			out->flags |= R1_INSN_F_MEM_WRITE;
			if (op == 0xA2)
				out->op_size = 1;
			break;

		case 0xB0: case 0xB1: case 0xB2: case 0xB3:
		case 0xB4: case 0xB5: case 0xB6: case 0xB7: {
			u8 dreg = (u8)((op - 0xB0) | (rex_b ? 8U : 0U));
			imm_size = 1;
			out->op_size = 1;
			out->dest_reg = (s8)dreg;
			if (dreg == 4U && rex != 0) /* SPL */
				out->flags |= R1_INSN_F_STACK_OP;
			else
				out->flags |= R1_INSN_F_PURE_REG_SET;
			break;
		}

		case 0xB8: case 0xB9: case 0xBA: case 0xBB:
		case 0xBC: case 0xBD: case 0xBE: case 0xBF: {
			u8 dreg = (u8)((op - 0xB8) | (rex_b ? 8U : 0U));
			imm_size = rex_w ? 8 : op_imm_word;
			out->dest_reg = (s8)dreg;
			if (dreg == 4U)
				out->flags |= R1_INSN_F_STACK_OP;
			else
				out->flags |= R1_INSN_F_PURE_REG_SET;
			break;
		}

		case 0xC2: case 0xCA: /* RET / RETF imm16 */
			imm_size = 2;
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_STACK_OP;
			break;

		case 0xC3: case 0xCB: /* RET / RETF */
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_STACK_OP;
			break;

		case 0xC8: /* ENTER imm16, imm8 */
			imm_size = 3;
			out->flags |= R1_INSN_F_STACK_OP;
			break;

		case 0xC9: /* LEAVE */
			out->flags |= R1_INSN_F_STACK_OP;
			break;

		case 0xCF: /* IRET */
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_STACK_OP | R1_INSN_F_PRIVILEGED;
			break;

		case 0xCC: case 0xF1: /* INT3 / ICEBP */
			out->flags |= R1_INSN_F_CONTROL_FLOW | R1_INSN_F_PRIVILEGED;
			break;

		case 0xEC: case 0xED: case 0xEE: case 0xEF: /* IN/OUT DX */
		case 0x6C: case 0x6D: case 0x6E: case 0x6F: /* INS/OUTS */
		case 0xF4: case 0xFA: case 0xFB:            /* HLT / CLI / STI */
			out->flags |= R1_INSN_F_PRIVILEGED;
			break;

		case 0x90: /* NOP (or XCHG r8d, eax if REX.B=1) */
			if (!rex_b)
				out->flags |= R1_INSN_F_NOP | R1_INSN_F_PURE_REG_SET;
			break;

		case 0x50: case 0x51: case 0x52: case 0x53:
		case 0x54: case 0x55: case 0x56: case 0x57:
		case 0x58: case 0x59: case 0x5A: case 0x5B:
		case 0x5C: case 0x5D: case 0x5E: case 0x5F:
		case 0x9C: case 0x9D: /* PUSH / POP / PUSHF / POPF */
			out->flags |= R1_INSN_F_STACK_OP;
			break;

		case 0x91: case 0x92: case 0x93: case 0x94:
		case 0x95: case 0x96: case 0x97: {
			u8 reg = (u8)((op - 0x90) | (rex_b ? 8U : 0U));
			if (reg == 4U)
				out->flags |= R1_INSN_F_STACK_OP;
			break;
		}

		case 0xA4: case 0xA5: case 0xAA: case 0xAB: /* MOVS / STOS */
			out->flags |= R1_INSN_F_STRING_OP | R1_INSN_F_MEM_WRITE;
			if (op == 0xA4 || op == 0xA5)
				out->flags |= R1_INSN_F_MEM_READ;
			break;

		case 0xA6: case 0xA7: case 0xAC: case 0xAD: case 0xAE: case 0xAF: /* CMPS/LODS/SCAS */
			out->flags |= R1_INSN_F_STRING_OP | R1_INSN_F_MEM_READ;
			break;

		default:
			/* 1-byte no-ModRM ops: 98/99 (CBW/CDQ), 9B (WAIT), 9E/9F (SAHF/LAHF),
			 * F5 (CMC), F8/F9 (CLC/STC), FC/FD (CLD/STD) */
			has_modrm = false;
			break;
		}
	}

	if (has_modrm) {
		pos = decode_modrm(code, pos, max_len, pfx_67, out);
		if (pos < 0)
			return -1;
	}

	if (pos + imm_size > max_len)
		return -1;
	out->imm_size = (u8)imm_size;
	pos += imm_size;
	out->len = (u8)pos;

	/* 6. Post-decode ModRM semantic classification (memory R/W, dest_reg, RSP check, safe patch ops) */
	if (out->has_modrm && out->encoding == R1_ENC_LEGACY) {
		u8 mod = (out->modrm >> 6) & 3U;
		u8 reg = (u8)(((out->modrm >> 3) & 7U) | (rex_r ? 8U : 0U));
		u8 rm  = (u8)((out->modrm & 7U) | (rex_b ? 8U : 0U));
		bool is_mem = (mod != 3U);

		if (out->map == R1_MAP_1BYTE) {
			switch (out->opcode) {
			/* r/m <- r (stores when memory, writes rm when reg) */
			case 0x00: case 0x01: case 0x08: case 0x09:
			case 0x10: case 0x11: case 0x18: case 0x19:
			case 0x20: case 0x21: case 0x28: case 0x29:
			case 0x30: case 0x31:
			case 0x88: case 0x89:
				if (is_mem) {
					out->flags |= R1_INSN_F_MEM_WRITE;
					if (out->opcode != 0x88 && out->opcode != 0x89)
						out->flags |= R1_INSN_F_MEM_READ;
				} else {
					out->dest_reg = (s8)rm;
					if (rm == 4U) {
						out->flags |= R1_INSN_F_STACK_OP;
					} else if ((out->opcode == 0x30 || out->opcode == 0x31 ||
						    out->opcode == 0x28 || out->opcode == 0x29) &&
						   rm == reg) {
						out->flags |= R1_INSN_F_PURE_REG_SET;
					} else if (out->opcode == 0x88 || out->opcode == 0x89) {
						out->flags |= R1_INSN_F_PURE_REG_SET;
					}
				}
				break;

			/* r <- r/m (loads when memory, writes reg) */
			case 0x02: case 0x03: case 0x0A: case 0x0B:
			case 0x12: case 0x13: case 0x1A: case 0x1B:
			case 0x22: case 0x23: case 0x2A: case 0x2B:
			case 0x32: case 0x33:
			case 0x63: case 0x8A: case 0x8B:
				if (is_mem)
					out->flags |= R1_INSN_F_MEM_READ;
				out->dest_reg = (s8)reg;
				if (reg == 4U) {
					out->flags |= R1_INSN_F_STACK_OP;
				} else if (!is_mem) {
					if ((out->opcode == 0x32 || out->opcode == 0x33 ||
					     out->opcode == 0x2A || out->opcode == 0x2B) &&
					    rm == reg)
						out->flags |= R1_INSN_F_PURE_REG_SET;
					else if (out->opcode == 0x8A || out->opcode == 0x8B)
						out->flags |= R1_INSN_F_PURE_REG_SET;
				}
				break;

			case 0x8D: /* LEA reg, [mem] (does NOT access memory!) */
				out->dest_reg = (s8)reg;
				if (reg == 4U)
					out->flags |= R1_INSN_F_STACK_OP;
				break;

			case 0x38: case 0x39: case 0x3A: case 0x3B:
			case 0x84: case 0x85: /* CMP / TEST */
				if (is_mem)
					out->flags |= R1_INSN_F_MEM_READ;
				break;

			case 0x86: case 0x87: /* XCHG */
				if (is_mem)
					out->flags |= R1_INSN_F_MEM_READ | R1_INSN_F_MEM_WRITE;
				else if (reg == 4U || rm == 4U)
					out->flags |= R1_INSN_F_STACK_OP;
				break;

			case 0xC6: case 0xC7: /* MOV r/m, imm */
				if ((out->modrm & 0x38U) == 0U) {
					if (is_mem) {
						out->flags |= R1_INSN_F_MEM_WRITE;
					} else {
						out->dest_reg = (s8)rm;
						if (rm == 4U)
							out->flags |= R1_INSN_F_STACK_OP;
						else
							out->flags |= R1_INSN_F_PURE_REG_SET;
					}
				}
				break;

			case 0x80: case 0x81: case 0x83: /* Group 1 */
			case 0xC0: case 0xC1: case 0xD0: case 0xD1: case 0xD2: case 0xD3:
			case 0xF6: case 0xF7: case 0xFE: case 0xFF: {
				u8 sub = (out->modrm >> 3) & 7U;
				bool readonly = ((out->opcode == 0x80 || out->opcode == 0x81 ||
						  out->opcode == 0x83) && sub == 7U) ||
						((out->opcode == 0xF6 || out->opcode == 0xF7) &&
						 (sub <= 1U || sub >= 4U));
				if (is_mem) {
					out->flags |= R1_INSN_F_MEM_READ;
					if (!readonly)
						out->flags |= R1_INSN_F_MEM_WRITE;
				} else if (!readonly) {
					out->dest_reg = (s8)rm;
					if (rm == 4U)
						out->flags |= R1_INSN_F_STACK_OP;
				}
				break;
			}
			default:
				break;
			}
		} else if (out->map == R1_MAP_0F) {
			/* MOVZX/MOVSX (B6/B7/BE/BF), CMOVcc (40..4F), IMUL (AF), BSR/BSF (BC/BD), POPCNT/TZCNT */
			if (out->opcode == 0xB6 || out->opcode == 0xB7 ||
			    out->opcode == 0xBE || out->opcode == 0xBF ||
			    (out->opcode >= 0x40 && out->opcode <= 0x4F) ||
			    out->opcode == 0xAF || out->opcode == 0xBC || out->opcode == 0xBD) {
				if (is_mem)
					out->flags |= R1_INSN_F_MEM_READ;
				out->dest_reg = (s8)reg;
				if (reg == 4U)
					out->flags |= R1_INSN_F_STACK_OP;
			} else if (out->opcode == 0xB0 || out->opcode == 0xB1 ||
				   out->opcode == 0xC0 || out->opcode == 0xC1 ||
				   (out->opcode >= 0x90 && out->opcode <= 0x9F) ||
				   out->opcode == 0xAB || out->opcode == 0xB3 ||
				   out->opcode == 0xBB) {
				/* CMPXCHG, XADD, SETcc, BTS/BTR/BTC */
				if (is_mem) {
					out->flags |= R1_INSN_F_MEM_WRITE;
					if (out->opcode < 0x90 || out->opcode > 0x9F)
						out->flags |= R1_INSN_F_MEM_READ;
				} else if (rm == 4U) {
					out->flags |= R1_INSN_F_STACK_OP;
				}
			} else if (out->opcode != 0x1F && is_mem) {
				out->flags |= R1_INSN_F_MEM_READ;
			}
		}
	}

	return pos;
}

int r1_x86_decode_len(const u8 *code, int max_len)
{
	r1_x86_insn_t insn;

	return r1_x86_decode(code, max_len, &insn);
}

static void r1_append_str(char *dst, size_t cap, size_t *pos, const char *s)
{
	while (*s && *pos + 1 < cap)
		dst[(*pos)++] = *s++;
	if (cap > 0)
		dst[*pos] = '\0';
}

static void r1_append_hex8(char *dst, size_t cap, size_t *pos, u8 v)
{
	static const char hex[] = "0123456789abcdef";

	if (*pos + 2 < cap) {
		dst[(*pos)++] = hex[(v >> 4) & 0xFU];
		dst[(*pos)++] = hex[v & 0xFU];
		dst[*pos] = '\0';
	}
}

void r1_x86_format_mnemonic(const u8 *code, int len, const r1_x86_insn_t *insn,
			    char *out, size_t cap)
{
	size_t p = 0;

	if (!out || cap == 0)
		return;
	out[0] = '\0';
	if (!code || !insn || len <= 0) {
		r1_append_str(out, cap, &p, "invalid");
		return;
	}

	if (insn->flags & R1_INSN_F_UD) {
		if (insn->opcode == 0x0B)
			r1_append_str(out, cap, &p, "ud2");
		else if (insn->opcode == 0xB9)
			r1_append_str(out, cap, &p, "ud1");
		else
			r1_append_str(out, cap, &p, "ud0");
		return;
	}

	if (insn->flags & R1_INSN_F_DIV) {
		u8 sub = (insn->modrm >> 3) & 7U;
		r1_append_str(out, cap, &p, (sub == 7U) ? "idiv " : "div ");
		r1_append_str(out, cap, &p, (insn->op_size == 8) ? "r/m64" :
					    (insn->op_size == 1) ? "r/m8" : "r/m32");
		return;
	}

	if (insn->flags & R1_INSN_F_NOP) {
		r1_append_str(out, cap, &p, "nop");
		return;
	}

	if (insn->map == R1_MAP_1BYTE && (insn->opcode == 0xC6 || insn->opcode == 0xC7) &&
	    (insn->flags & R1_INSN_F_MEM_WRITE)) {
		r1_append_str(out, cap, &p, "mov [mem], imm");
		return;
	}

	if (insn->map == R1_MAP_1BYTE && (insn->opcode == 0x88 || insn->opcode == 0x89) &&
	    (insn->flags & R1_INSN_F_MEM_WRITE)) {
		r1_append_str(out, cap, &p, "mov [mem], reg");
		return;
	}

	if ((insn->map == R1_MAP_1BYTE && (insn->opcode == 0x8A || insn->opcode == 0x8B)) ||
	    (insn->map == R1_MAP_0F && (insn->opcode == 0xB6 || insn->opcode == 0xB7 ||
					insn->opcode == 0xBE || insn->opcode == 0xBF))) {
		if (insn->flags & R1_INSN_F_MEM_READ) {
			r1_append_str(out, cap, &p, "mov reg, [mem]");
			return;
		}
	}

	if (insn->encoding == R1_ENC_EVEX)
		r1_append_str(out, cap, &p, "evex_");
	else if (insn->encoding == R1_ENC_VEX2 || insn->encoding == R1_ENC_VEX3)
		r1_append_str(out, cap, &p, "vex_");
	else
		r1_append_str(out, cap, &p, "op_");

	r1_append_hex8(out, cap, &p, code[0]);
	if (len > 1) {
		r1_append_str(out, cap, &p, "_");
		r1_append_hex8(out, cap, &p, code[1]);
	}
}
