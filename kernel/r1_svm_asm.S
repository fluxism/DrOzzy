/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kernel/r1_svm_asm.S — Per-CPU Late-Launch AMD SVM Trampoline, NPT-Isolated
 * Ring -1 VMRUN/VMEXIT Loop, Clean Devirtualization, and Full Zen 5 XCR0 XSAVE.
 */
#include <linux/linkage.h>
#include <linux/objtool.h>
#include <asm/nospec-branch.h>
#include <asm/ibt.h>

/* Must match struct r1_cpu layout in kernel/r1_internal.h */
#define R1_CPU_OFF_RBX            0x00
#define R1_CPU_OFF_RCX            0x08
#define R1_CPU_OFF_RDX            0x10
#define R1_CPU_OFF_RSI            0x18
#define R1_CPU_OFF_RDI            0x20
#define R1_CPU_OFF_RBP            0x28
#define R1_CPU_OFF_R8             0x30
#define R1_CPU_OFF_R9             0x38
#define R1_CPU_OFF_R10            0x40
#define R1_CPU_OFF_R11            0x48
#define R1_CPU_OFF_R12            0x50
#define R1_CPU_OFF_R13            0x58
#define R1_CPU_OFF_R14            0x60
#define R1_CPU_OFF_R15            0x68
#define R1_CPU_OFF_GUEST_VMCB_PA  0x70
#define R1_CPU_OFF_HOST_VMCB_PA   0x78
#define R1_CPU_OFF_HOST_STACK_TOP 0x80
#define R1_CPU_OFF_HOST_CR3       0x88
#define R1_CPU_OFF_GUEST_VMCB     0x90

/* VMCB save-area offsets */
#define VMCB_SAVE_EFER   0x4D0
#define VMCB_SAVE_CR4    0x548
#define VMCB_SAVE_CR3    0x550
#define VMCB_SAVE_CR0    0x558
#define VMCB_SAVE_RFLAGS 0x570
#define VMCB_SAVE_RIP    0x578
#define VMCB_SAVE_RSP    0x5D8
#define VMCB_SAVE_RAX    0x5F8
#define VMCB_SAVE_CR2    0x640

/* ============================================================================
 * Normal Ring 0 .text (NPT Present=1): Launch trampoline + guest resume point
 * ============================================================================ */
.text

/* int r1_svm_launch_cpu_asm(struct r1_cpu *cpu) */
SYM_FUNC_START(r1_svm_launch_cpu_asm)
	pushq %rbp
	pushq %rbx
	pushq %r12
	pushq %r13
	pushq %r14
	pushq %r15
	pushfq

	/* Populate guest_vmcb->save.{rsp, rflags, rip, rax} for Guest Mode resume */
	movq R1_CPU_OFF_GUEST_VMCB(%rdi), %rax
	movq %rsp, VMCB_SAVE_RSP(%rax)
	movq (%rsp), %rcx
	movq %rcx, VMCB_SAVE_RFLAGS(%rax)
	leaq .Lguest_launched(%rip), %rcx
	movq %rcx, VMCB_SAVE_RIP(%rax)
	movq $0, VMCB_SAVE_RAX(%rax)

	/* Seed cpu->regs so guest returns with exact callee-saved GPRs */
	movq %rbx, R1_CPU_OFF_RBX(%rdi)
	movq %rbp, R1_CPU_OFF_RBP(%rdi)
	movq %r12, R1_CPU_OFF_R12(%rdi)
	movq %r13, R1_CPU_OFF_R13(%rdi)
	movq %r14, R1_CPU_OFF_R14(%rdi)
	movq %r15, R1_CPU_OFF_R15(%rdi)

	/* Enter Ring -1 Host Mode loop (NPT is not active yet!) */
	jmp r1_svm_host_entry

.Lguest_launched:
	/* Executing transparently in Guest Mode (Ring 0) beneath Ring -1! */
	popfq
	popq %r15
	popq %r14
	popq %r13
	popq %r12
	popq %rbx
	popq %rbp
	RET
SYM_FUNC_END(r1_svm_launch_cpu_asm)
STACK_FRAME_NON_STANDARD(r1_svm_launch_cpu_asm)

/* ============================================================================
 * NPT-Isolated Ring -1 Private Code Section (.r1.text, Present=0 in NPT!)
 * Strictly 4 KiB page-bounded so zero Ring 0 code shares these physical pages.
 * ============================================================================ */
.section .r1.text, "ax", @progbits
.balign 4096
.globl r1_priv_code_start
r1_priv_code_start:
	ENDBR

SYM_FUNC_START_LOCAL(r1_svm_host_entry)
	/* Switch to per-CPU NPT-isolated Ring -1 Host Stack */
	movq R1_CPU_OFF_HOST_STACK_TOP(%rdi), %rsp
	subq $16, %rsp
	movq %rdi, (%rsp)

	clgi

	/* Switch Host CR3 to permanent kernel-only root page table */
	movq R1_CPU_OFF_HOST_CR3(%rdi), %rax
	movq %rax, %cr3

	/* Capture host hidden segment/MSR state for reference */
	movq R1_CPU_OFF_HOST_VMCB_PA(%rdi), %rax
	vmsave

.Lvmrun_loop:
	movq (%rsp), %rdi
	movq R1_CPU_OFF_GUEST_VMCB_PA(%rdi), %rax

	movq R1_CPU_OFF_RBX(%rdi), %rbx
	movq R1_CPU_OFF_RCX(%rdi), %rcx
	movq R1_CPU_OFF_RDX(%rdi), %rdx
	movq R1_CPU_OFF_RSI(%rdi), %rsi
	movq R1_CPU_OFF_RBP(%rdi), %rbp
	movq R1_CPU_OFF_R8(%rdi),  %r8
	movq R1_CPU_OFF_R9(%rdi),  %r9
	movq R1_CPU_OFF_R10(%rdi), %r10
	movq R1_CPU_OFF_R11(%rdi), %r11
	movq R1_CPU_OFF_R12(%rdi), %r12
	movq R1_CPU_OFF_R13(%rdi), %r13
	movq R1_CPU_OFF_R14(%rdi), %r14
	movq R1_CPU_OFF_R15(%rdi), %r15
	movq R1_CPU_OFF_RDI(%rdi), %rdi

	vmrun

	/* Returned on #VMEXIT in Host Mode (GIF=0, Host CR3, Host RSP) */
	pushq %rdi
	movq 8(%rsp), %rdi
	movq %rbx, R1_CPU_OFF_RBX(%rdi)
	movq %rcx, R1_CPU_OFF_RCX(%rdi)
	movq %rdx, R1_CPU_OFF_RDX(%rdi)
	movq %rsi, R1_CPU_OFF_RSI(%rdi)
	popq %rax
	movq %rax, R1_CPU_OFF_RDI(%rdi)
	movq %rbp, R1_CPU_OFF_RBP(%rdi)
	movq %r8,  R1_CPU_OFF_R8(%rdi)
	movq %r9,  R1_CPU_OFF_R9(%rdi)
	movq %r10, R1_CPU_OFF_R10(%rdi)
	movq %r11, R1_CPU_OFF_R11(%rdi)
	movq %r12, R1_CPU_OFF_R12(%rdi)
	movq %r13, R1_CPU_OFF_R13(%rdi)
	movq %r14, R1_CPU_OFF_R14(%rdi)
	movq %r15, R1_CPU_OFF_R15(%rdi)

	/* Dispatch VMEXIT in C: returns 0 to continue VMRUN, 1 to devirtualize */
	call r1_handle_vmexit
	testl %eax, %eax
	jz .Lvmrun_loop

/* === Clean Devirtualization Path === */
	movq (%rsp), %rdi
	movq R1_CPU_OFF_GUEST_VMCB(%rdi), %rsi

	/* Restore guest CR0, CR4, CR3, CR2 */
	movq VMCB_SAVE_CR0(%rsi), %rax
	movq %rax, %cr0
	movq VMCB_SAVE_CR4(%rsi), %rax
	movq %rax, %cr4
	movq VMCB_SAVE_CR3(%rsi), %rax
	movq %rax, %cr3
	movq VMCB_SAVE_CR2(%rsi), %rax
	movq %rax, %cr2

	/* Re-enable GIF BEFORE clearing EFER.SVME (IF=0 on devirt path) */
	stgi

	/* Clear MSR_VM_HSAVE_PA = 0 */
	movl $0xC0010117, %ecx
	xorl %eax, %eax
	xorl %edx, %edx
	wrmsr

	/* Clear EFER.SVME (restore guest EFER without bit 12) */
	movl $0xC0000080, %ecx
	movq VMCB_SAVE_EFER(%rsi), %rax
	andq $~(1 << 12), %rax
	movq %rax, %rdx
	shrq $32, %rdx
	wrmsr

	/* Restore guest RFLAGS (IF=0), target RIP in %rcx, return value in %rax, and guest RSP */
	movq VMCB_SAVE_RFLAGS(%rsi), %rax
	pushq %rax
	popfq

	movq VMCB_SAVE_RIP(%rsi), %rcx
	movq VMCB_SAVE_RAX(%rsi), %rax
	movq VMCB_SAVE_RSP(%rsi), %rsp

	movq R1_CPU_OFF_RBX(%rdi), %rbx
	movq R1_CPU_OFF_RDX(%rdi), %rdx
	movq R1_CPU_OFF_RSI(%rdi), %rsi
	movq R1_CPU_OFF_RBP(%rdi), %rbp
	movq R1_CPU_OFF_R8(%rdi),  %r8
	movq R1_CPU_OFF_R9(%rdi),  %r9
	movq R1_CPU_OFF_R10(%rdi), %r10
	movq R1_CPU_OFF_R11(%rdi), %r11
	movq R1_CPU_OFF_R12(%rdi), %r12
	movq R1_CPU_OFF_R13(%rdi), %r13
	movq R1_CPU_OFF_R14(%rdi), %r14
	movq R1_CPU_OFF_R15(%rdi), %r15
	movq R1_CPU_OFF_RDI(%rdi), %rdi

	ANNOTATE_RETPOLINE_SAFE
	jmp *%rcx
SYM_FUNC_END(r1_svm_host_entry)
STACK_FRAME_NON_STANDARD(r1_svm_host_entry)

/* Full XCR0-aware XSAVE/XRSTOR helpers for Zen 5 AVX-512 safety */
/* void r1_xsave_full(void *buf, u64 xcr0_mask) */
SYM_FUNC_START(r1_xsave_full)
	movl %esi, %eax
	movq %rsi, %rdx
	shrq $32, %rdx
	xsave64 (%rdi)
	RET
SYM_FUNC_END(r1_xsave_full)

/* void r1_xrstor_full(const void *buf, u64 xcr0_mask) */
SYM_FUNC_START(r1_xrstor_full)
	vzeroupper
	movl %esi, %eax
	movq %rsi, %rdx
	shrq $32, %rdx
	xrstor64 (%rdi)
	RET
SYM_FUNC_END(r1_xrstor_full)

/* u64 r1_xgetbv0(void) */
SYM_FUNC_START(r1_xgetbv0)
	xorl %ecx, %ecx
	xgetbv
	shlq $32, %rdx
	orq %rdx, %rax
	RET
SYM_FUNC_END(r1_xgetbv0)

/* void r1_xsetbv0(u64 val) */
SYM_FUNC_START(r1_xsetbv0)
	xorl %ecx, %ecx
	movl %edi, %eax
	movq %rdi, %rdx
	shrq $32, %rdx
	xsetbv
	RET
SYM_FUNC_END(r1_xsetbv0)

/* Pad unused page tail with INT3 (0xCC) so GNU as never emits a synthetic jmp over NOPs */
.balign 4096, 0xcc
.globl r1_priv_code_end
r1_priv_code_end:
