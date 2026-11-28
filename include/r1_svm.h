/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_SVM_H
#define R1_SVM_H

#include "r1_compat.h"

#define R1_MSR_EFER         0xC0000080U
#define R1_MSR_PAT          0x00000277U
#define R1_MSR_SPEC_CTRL    0x00000048U
#define R1_MSR_APIC_BASE    0x0000001BU
#define R1_MSR_X2APIC_ICR   0x00000830U
#define R1_MSR_VM_CR        0xC0010114U
#define R1_MSR_VM_HSAVE_PA  0xC0010117U

#define R1_EFER_SCE         (1ULL << 0)
#define R1_EFER_LME         (1ULL << 8)
#define R1_EFER_LMA         (1ULL << 10)
#define R1_EFER_NXE         (1ULL << 11)
#define R1_EFER_SVME        (1ULL << 12)

#define R1_VM_CR_SVMDIS     (1ULL << 4)
#define R1_APIC_BASE_EXTD   (1ULL << 10)
#define R1_APIC_BASE_EN     (1ULL << 11)

#define R1_CR0_MP           (1ULL << 1)
#define R1_CR0_EM           (1ULL << 2)
#define R1_CR0_TS           (1ULL << 3)
#define R1_CR0_WP           (1ULL << 16)

#define R1_CR4_OSFXSR       (1ULL << 9)
#define R1_CR4_OSXMMEXCPT   (1ULL << 10)
#define R1_CR4_LA57         (1ULL << 12)
#define R1_CR4_OSXSAVE      (1ULL << 18)

/* VMCB misc1 intercepts (offset 0x00C) */
#define R1_INTERCEPT_NMI       (1U << 1)
#define R1_INTERCEPT_CPUID     (1U << 18)
#define R1_INTERCEPT_HLT       (1U << 24)
#define R1_INTERCEPT_IOIO_PROT (1U << 27)
#define R1_INTERCEPT_MSR_PROT  (1U << 28)
#define R1_INTERCEPT_SHUTDOWN  (1U << 31)

/* VMCB misc2 intercepts (offset 0x010) */
#define R1_INTERCEPT_VMRUN     (1U << 0)
#define R1_INTERCEPT_VMMCALL   (1U << 1)
#define R1_INTERCEPT_VMLOAD    (1U << 2)
#define R1_INTERCEPT_VMSAVE    (1U << 3)
#define R1_INTERCEPT_STGI      (1U << 4)
#define R1_INTERCEPT_CLGI      (1U << 5)
#define R1_INTERCEPT_SKINIT    (1U << 6)

/* VMCB clean bits (offset 0x0C0) */
#define R1_VMCB_CLEAN_I        (1U << 0)  /* intercepts */
#define R1_VMCB_CLEAN_IOPM     (1U << 1)  /* IOPM / MSRPM */
#define R1_VMCB_CLEAN_ASID     (1U << 2)
#define R1_VMCB_CLEAN_TPR      (1U << 3)
#define R1_VMCB_CLEAN_NP       (1U << 4)  /* nested paging / n_cr3 / g_pat */
#define R1_VMCB_CLEAN_CRX      (1U << 5)  /* CR0, CR3, CR4, EFER */
#define R1_VMCB_CLEAN_DRX      (1U << 6)
#define R1_VMCB_CLEAN_DT       (1U << 7)  /* GDTR, IDTR */
#define R1_VMCB_CLEAN_SEG      (1U << 8)  /* CS, DS, ES, SS, CPL */
#define R1_VMCB_CLEAN_CR2      (1U << 9)
#define R1_VMCB_CLEAN_LBR      (1U << 10)
#define R1_VMCB_CLEAN_AVIC     (1U << 11)
#define R1_VMCB_CLEAN_CET      (1U << 12)
#define R1_VMCB_CLEAN_ALL      0x00001FFFU

/* VMCB TLB control (offset 0x05C) */
#define R1_TLB_CTL_NONE        0U
#define R1_TLB_CTL_FLUSH_ALL   1U
#define R1_TLB_CTL_FLUSH_ASID  3U

/* VMCB int_ctl bits (offset 0x060) */
#define R1_V_GIF_MASK          (1U << 9)
#define R1_V_GIF_ENABLE        (1U << 25)
#define R1_V_NMI_ENABLE        (1U << 26)

/* VMCB misc_ctl2 (lbr_virt_enable, offset 0x0B8) */
#define R1_MISC2_V_VMLOAD_VMSAVE (1ULL << 1)

/* VMEXIT codes */
#define R1_VMEXIT_EXCP_DE      0x040ULL
#define R1_VMEXIT_EXCP_UD      0x046ULL
#define R1_VMEXIT_EXCP_DF      0x048ULL
#define R1_VMEXIT_EXCP_GP      0x04DULL
#define R1_VMEXIT_EXCP_PF      0x04EULL
#define R1_VMEXIT_NMI          0x061ULL
#define R1_VMEXIT_CPUID        0x072ULL
#define R1_VMEXIT_HLT          0x078ULL
#define R1_VMEXIT_MSR          0x07CULL
#define R1_VMEXIT_SHUTDOWN     0x07FULL
#define R1_VMEXIT_VMRUN        0x080ULL
#define R1_VMEXIT_VMMCALL      0x081ULL
#define R1_VMEXIT_VMLOAD       0x082ULL
#define R1_VMEXIT_VMSAVE       0x083ULL
#define R1_VMEXIT_STGI         0x084ULL
#define R1_VMEXIT_CLGI         0x085ULL
#define R1_VMEXIT_SKINIT       0x086ULL
#define R1_VMEXIT_NPF          0x400ULL
#define R1_VMEXIT_INVALID      0xFFFFFFFFFFFFFFFFULL

/* Event injection types */
#define R1_EVTINJ_TYPE_INTR    (0ULL << 8)
#define R1_EVTINJ_TYPE_NMI     (2ULL << 8)
#define R1_EVTINJ_TYPE_EXCP    (3ULL << 8)
#define R1_EVTINJ_EV           (1ULL << 11)
#define R1_EVTINJ_VALID        (1ULL << 31)

typedef struct __attribute__((packed)) {
	u16 selector;
	u16 attrib;
	u32 limit;
	u64 base;
} r1_vmcb_seg_t;

typedef struct __attribute__((packed)) {
	u32 intercept_cr;          /* 0x000 */
	u32 intercept_dr;          /* 0x004 */
	u32 intercept_exceptions;  /* 0x008 */
	u32 intercept_misc1;       /* 0x00C */
	u32 intercept_misc2;       /* 0x010 */
	u32 intercept_misc3;       /* 0x014 */
	u8  rsvd_018[0x03C - 0x018];
	u16 pause_filter_thresh;   /* 0x03C */
	u16 pause_filter_count;    /* 0x03E */
	u64 iopm_base_pa;          /* 0x040 */
	u64 msrpm_base_pa;         /* 0x048 */
	u64 tsc_offset;            /* 0x050 */
	u32 guest_asid;            /* 0x058 */
	u8  tlb_control;           /* 0x05C */
	u8  rsvd_05d[3];           /* 0x05D */
	u32 int_ctl;               /* 0x060 */
	u32 int_vector;            /* 0x064 */
	u64 int_shadow;            /* 0x068 */
	u64 exitcode;              /* 0x070 */
	u64 exitinfo1;             /* 0x078 */
	u64 exitinfo2;             /* 0x080 */
	u64 exitintinfo;           /* 0x088 */
	u64 np_enable;             /* 0x090 */
	u64 avic_apic_bar;         /* 0x098 */
	u64 ghcb_gpa;              /* 0x0A0 */
	u64 eventinj;              /* 0x0A8 */
	u64 n_cr3;                 /* 0x0B0 */
	u64 misc_ctl2;             /* 0x0B8 (lbr_virt_enable / v_vmsave_vmload) */
	u32 clean;                 /* 0x0C0 */
	u32 rsvd_0c4;              /* 0x0C4 */
	u64 next_rip;              /* 0x0C8 */
	u8  num_bytes_fetched;     /* 0x0D0 */
	u8  guest_bytes[15];       /* 0x0D1 */
	u8  rsvd_0e0[0x400 - 0x0E0];
} r1_vmcb_control_t;

typedef struct __attribute__((packed)) {
	r1_vmcb_seg_t es;          /* 0x400 */
	r1_vmcb_seg_t cs;          /* 0x410 */
	r1_vmcb_seg_t ss;          /* 0x420 */
	r1_vmcb_seg_t ds;          /* 0x430 */
	r1_vmcb_seg_t fs;          /* 0x440 */
	r1_vmcb_seg_t gs;          /* 0x450 */
	r1_vmcb_seg_t gdtr;        /* 0x460 */
	r1_vmcb_seg_t ldtr;        /* 0x470 */
	r1_vmcb_seg_t idtr;        /* 0x480 */
	r1_vmcb_seg_t tr;          /* 0x490 */
	u8  rsvd_4a0[0x4CB - 0x4A0];
	u8  cpl;                   /* 0x4CB */
	u32 rsvd_4cc;              /* 0x4CC */
	u64 efer;                  /* 0x4D0 */
	u8  rsvd_4d8[0x548 - 0x4D8];
	u64 cr4;                   /* 0x548 */
	u64 cr3;                   /* 0x550 */
	u64 cr0;                   /* 0x558 */
	u64 dr7;                   /* 0x560 */
	u64 dr6;                   /* 0x568 */
	u64 rflags;                /* 0x570 */
	u64 rip;                   /* 0x578 */
	u8  rsvd_580[0x5D8 - 0x580];
	u64 rsp;                   /* 0x5D8 */
	u8  rsvd_5e0[0x5F8 - 0x5E0];
	u64 rax;                   /* 0x5F8 */
	u64 star;                  /* 0x600 */
	u64 lstar;                 /* 0x608 */
	u64 cstar;                 /* 0x610 */
	u64 sfmask;                /* 0x618 */
	u64 kernel_gs_base;        /* 0x620 */
	u64 sysenter_cs;           /* 0x628 */
	u64 sysenter_esp;          /* 0x630 */
	u64 sysenter_eip;          /* 0x638 */
	u64 cr2;                   /* 0x640 */
	u8  rsvd_648[0x668 - 0x648];
	u64 g_pat;                 /* 0x668 */
	u8  rsvd_670[0x6E0 - 0x670];
	u64 spec_ctrl;             /* 0x6E0 (AMD V_SPEC_CTRL) */
	u8  rsvd_6e8[0x1000 - 0x6E8];
} r1_vmcb_save_t;

typedef struct __attribute__((packed, aligned(4096))) {
	r1_vmcb_control_t control;
	r1_vmcb_save_t    save;
} r1_vmcb_t;

R1_STATIC_ASSERT(sizeof(r1_vmcb_t) == 4096, "r1_vmcb_t must be 4096 bytes");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, control.exitcode) == 0x070, "exitcode offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, control.np_enable) == 0x090, "np_enable offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, control.eventinj) == 0x0A8, "eventinj offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, control.n_cr3) == 0x0B0, "n_cr3 offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, control.clean) == 0x0C0, "clean offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, control.next_rip) == 0x0C8, "next_rip offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.cs) == 0x410, "save.cs offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.cpl) == 0x4CB, "save.cpl offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.efer) == 0x4D0, "save.efer offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.cr4) == 0x548, "save.cr4 offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.cr3) == 0x550, "save.cr3 offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.cr0) == 0x558, "save.cr0 offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.rflags) == 0x570, "save.rflags offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.rip) == 0x578, "save.rip offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.rsp) == 0x5D8, "save.rsp offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.rax) == 0x5F8, "save.rax offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.cr2) == 0x640, "save.cr2 offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.g_pat) == 0x668, "save.g_pat offset");
R1_STATIC_ASSERT(offsetof(r1_vmcb_t, save.spec_ctrl) == 0x6E0, "save.spec_ctrl offset");

/* Guest general-purpose registers saved/restored around VMRUN */
typedef struct {
	u64 rbx; /* +0x00 */
	u64 rcx; /* +0x08 */
	u64 rdx; /* +0x10 */
	u64 rsi; /* +0x18 */
	u64 rdi; /* +0x20 */
	u64 rbp; /* +0x28 */
	u64 r8;  /* +0x30 */
	u64 r9;  /* +0x38 */
	u64 r10; /* +0x40 */
	u64 r11; /* +0x48 */
	u64 r12; /* +0x50 */
	u64 r13; /* +0x58 */
	u64 r14; /* +0x60 */
	u64 r15; /* +0x68 */
} r1_guest_regs_t;

R1_STATIC_ASSERT(sizeof(r1_guest_regs_t) == 112, "r1_guest_regs_t size");

#endif /* R1_SVM_H */
