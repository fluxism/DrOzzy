/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_INTERNAL_H
#define R1_INTERNAL_H

#include <linux/types.h>
#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>

#include "r1_uapi.h"
#include "r1_svm.h"
#include "r1_npt.h"
#include "r1_x86_decode.h"
#include "r1_policy.h"
#include "r1_llm_engine.h"

#define R1_HOST_STACK_ORDER  3U /* 32 KiB per-CPU Ring -1 stack */
#define R1_HOST_STACK_SIZE   (PAGE_SIZE << R1_HOST_STACK_ORDER)
#define R1_CPU_SLAB_ORDER    4U /* 64 KiB contiguous per-CPU Ring -1 slab (minimizes 2 MiB NPT splits!) */
#define R1_CPU_SLAB_SIZE     (PAGE_SIZE << R1_CPU_SLAB_ORDER)
#define R1_MSRPM_ORDER       1U /* 8 KiB MSRPM */
#define R1_MAX_CPUS_TRACKED  256U
#define R1_MAX_MOD_SNAPSHOT  256U

/* Fixed offsets verified against kernel/r1_svm_asm.S */
#define R1_CPU_OFF_REGS           0x00
#define R1_CPU_OFF_GUEST_VMCB_PA  0x70
#define R1_CPU_OFF_HOST_VMCB_PA   0x78
#define R1_CPU_OFF_HOST_STACK_TOP 0x80
#define R1_CPU_OFF_HOST_CR3       0x88
#define R1_CPU_OFF_GUEST_VMCB     0x90

/* Fault escalation packet passed from Ring 0 (page_fault_oops) -> Ring -1 via VMMCALL */
struct r1_fault_packet {
	u32  magic;           /* 0x52314650 "R1FP" */
	u32  vector;
	u64  error_code;
	u64  cr2;
	u64  rip;
	u64  rsp;
	u64  rflags;
	u64  rax;
	u64  rdx;
	u32  cpl;
	u32  ctx_flags;
	u32  preempt_cnt;
	u32  out_action;      /* filled by Ring -1: R1_ACT_* */
	u32  out_zero_rdx;    /* filled by Ring -1 */
	u32  out_patch_id;
	char symbol[64];
	char module[32];
	char log_tail[128];
};
#define R1_FAULT_PKT_MAGIC 0x52314650U

/* Compact module/extable/bug_table entry synced from Ring 0 -> Ring -1 */
struct r1_mod_entry {
	u64  text_start;
	u64  text_end;
	u64  init_start;
	u64  init_end;
	u64  extable_start;
	u32  num_exentries;
	u32  num_bugs;
	u64  bug_table_start;
	char name[32];
};

struct r1_mod_snapshot {
	u32 count;
	u32 reserved;
	u64 core_ex_start;
	u64 core_ex_stop;
	u64 core_bug_start;
	u64 core_bug_stop;
	struct r1_mod_entry mods[R1_MAX_MOD_SNAPSHOT];
};

/* Per-CPU Ring -1 private control structure (allocated on dedicated isolated 4 KiB page) */
struct r1_cpu {
	/* --- Assembly ABI (exact offsets checked by static_assert!) --- */
	r1_guest_regs_t regs;            /* +0x00 .. +0x6F */
	u64             guest_vmcb_pa;   /* +0x70 */
	u64             host_vmcb_pa;    /* +0x78 */
	u64             host_stack_top;  /* +0x80 */
	u64             host_cr3;        /* +0x88 */
	r1_vmcb_t      *guest_vmcb;      /* +0x90 */
	/* --- End Assembly ABI --- */

	r1_vmcb_t      *host_vmcb;
	void           *hsave;
	u64             hsave_pa;
	void           *host_stack;
	void           *xsave_area;
	u32             xsave_size;
	u32             cpu_id;          /* Linux logical CPU ID */
	u32             apic_id;         /* Hardware APIC / x2APIC ID (may be non-contiguous!) */
	u32             virtualized;     /* 1 while running inside Guest Mode under Ring -1 */
	u32             in_ring1;        /* 1 while inside Host Mode VMEXIT handler */
	u32             dirty_clean_mask;/* VMCB_CLEAN bits to clear on next entry */
	u32             need_tlb_flush;  /* 1 to flush guest ASID on next VMRUN */
	u32             need_intercept_sync; /* 1 to refresh exception intercepts */
	u32             nmi_suppress;    /* 1 if a Ring -1 rendezvous NMI may arrive late */
	u64             preempt_cnt_gva; /* &per_cpu(__preempt_count, cpu) */
	u64             current_task_gva;/* &per_cpu(pcpu_hot.current_task, cpu) */
	u64             nmi_serviced_epoch;

	/* Per-CPU VMEXIT counters (updated lock-free in Host Mode) */
	u64             vmexit_total;
	u64             vmexit_cpuid;
	u64             vmexit_msr;
	u64             vmexit_vmmcall;
	u64             vmexit_pf;
	u64             vmexit_de;
	u64             vmexit_ud;
	u64             vmexit_df;
	u64             vmexit_nmi;
	u64             vmexit_npf;

	/* Per-CPU Ring 0 escalation packet */
	struct r1_fault_packet *fault_pkt;
};

/* Patch ledger record stored in Ring -1 isolated RAM */
struct r1_patch_record {
	u32  id;
	u32  active;
	u32  vector;
	u32  len;
	u64  timestamp_ns;
	u64  rip_gva;
	u64  rip_gpa;
	u64  guest_cr3;
	u64  guest_cr4;
	u8   orig_bytes[16];
	u8   patch_bytes[16];
	char symbol[64];
	char module[32];
	char reason[96];
};

/* Ring -1 SMP Rendezvous state (for SMP-safe .text patching & Tier 1 LLM parallel matmul) */
#define R1_RZV_MODE_QUIESCE 1U
#define R1_RZV_MODE_LLM     2U

struct r1_rendezvous {
	atomic_t         lock;           /* Global surgeon lock (0=free, 1=held) */
	atomic_t         active;         /* 1 while rendezvous is in progress */
	atomic_t         mode;           /* R1_RZV_MODE_* */
	atomic_t         arrived;        /* Count of AP workers arrived in Ring -1 */
	atomic_t         expected;       /* Number of other virtualized CPUs expected */
	atomic_t         release_flag;   /* 1 when workers may exit rendezvous */
	atomic_t         exited;         /* Count of workers that exited rendezvous */
	u64              epoch;
	u32              leader_cpu;
	/* On-demand parallel LLM work dispatch inside rendezvous */
	atomic_t         llm_gen;
	atomic_t         llm_done;
	atomic_t         llm_workers;
	r1_parallel_fn_t llm_fn;
	void            *llm_ctx;
};

/* Global Ring -1 isolated state (allocated on dedicated isolated pages) */
struct r1_global {
	u32             nr_cpus;
	u32             active;          /* 1 = virtualized, 0 = paused-for-kvm */
	u32             fb_hud_enabled;
	u32             fb_hud_auto;
	u32             fb_in_panic;
	void           *fb_va;
	u64             fb_pa;
	u64             fb_size;
	u32             fb_width;
	u32             fb_height;
	u32             fb_stride;
	u32             fb_bpp;
	u32             svm_rev;
	u32             nasid;
	u64             svm_features;    /* R1_FEAT_* */
	u64             host_cr3;        /* permanent kernel-only root pgtable PA */
	void           *host_root_pgt;   /* VA of permanent host root pgtable page */
	void           *msrpm;           /* 8 KiB shared MSRPM */
	u64             msrpm_pa;
	void           *canary_page;     /* 4 KiB NPT-isolated canary page for isolation tests */
	u64             canary_gpa;
	u64             canary_magic;

	/* Kernel preempt_count masks passed from Linux headers */
	u32             mask_preempt;
	u32             mask_softirq;
	u32             mask_hardirq;
	u32             mask_nmi;
	u64             page_offset_base;
	u64             lapic_mmio_va;   /* ioremap/fixmap VA for xAPIC fallback */
	bool            x2apic_enabled;
	bool            nested_under_hv; /* true when running inside nested KVM/QEMU */

	/* CET/RWX-safe writable alias page for patching guest physical .text */
	void           *patch_alias_va;
	pte_t          *patch_alias_pte;

	/* Policy & NPT */
	r1_policy_cfg_t policy;
	r1_npt_t        npt;

	/* Per-CPU pointers (indexed by logical cpu 0..nr_cpus-1) */
	struct r1_cpu  *cpus[R1_MAX_CPUS_TRACKED];

	/* Global fault/event counters */
	atomic64_t      faults_intercepted;
	atomic64_t      faults_healed;
	atomic64_t      faults_audited;
	atomic64_t      faults_passed;
	atomic64_t      faults_halted;
	atomic64_t      npf_violations;
	atomic64_t      total_rollbacks;

	/* Lock-free Ring -1 Event Ring Buffer */
	atomic64_t      event_seq;
	struct r1_event_uapi events[R1_EVENT_RING_CAP];

	/* Patch Ledger */
	u32             patch_next_id;
	u32             patch_count;
	struct r1_patch_record patches[R1_MAX_PATCH_LEDGER];

	/* Module/extable/bug_table snapshot */
	struct r1_mod_snapshot *mod_snap;

	/* SMP Rendezvous */
	struct r1_rendezvous rzv;

	/* Optional Tier 1 .r1m LLM (NPT-isolated vmalloc pages) */
	void           *llm_model_va;
	u64             llm_model_bytes;
	u64             llm_model_sample_gpa;
	void           *llm_arena_va;
	u64             llm_arena_bytes;
	atomic64_t      llm_inferences;
	atomic64_t      llm_worker_jobs;
	char            llm_path[128];
	r1_llm_state_t  llm;
};

struct r1_fpu_saved {
	u64 cr0;
	u64 cr4;
	u64 xcr0;
};

/* Ring 0 accessible control shadow state (Present=1 in NPT).
 * Ring 0 NEVER dereferences NPT-isolated g_r1 while virtualized; all runtime queries
 * cross into Ring -1 via VMMCALL using Ring 0 buffers. */
struct r1_ring0_ctl {
	bool active;
	u32  nr_cpus;
	u32  mode;
	bool cpu_virt[R1_MAX_CPUS_TRACKED];
	struct r1_fault_packet *fault_pkts[R1_MAX_CPUS_TRACKED];
	atomic_t rzv_active;
	atomic_t rzv_nmi_pending[R1_MAX_CPUS_TRACKED];
};

extern struct r1_global *g_r1;
extern struct r1_ring0_ctl g_r0_ctl;
extern struct mutex g_r1_ctrl_lock;

/* Assembly symbols in kernel/r1_svm_asm.S */
extern char r1_priv_code_start[];
extern char r1_priv_code_end[];
int  r1_svm_launch_cpu_asm(struct r1_cpu *cpu);
void r1_xsave_full(void *buf, u64 xcr0_mask);
void r1_xrstor_full(const void *buf, u64 xcr0_mask);
u64  r1_xgetbv0(void);
void r1_xsetbv0(u64 val);

/* NPT Linux backend (kernel/r1_npt_linux.c) */
int  r1_npt_linux_init(struct r1_global *g);
void r1_npt_linux_destroy(struct r1_global *g);
int  r1_npt_isolate_priv_pages(struct r1_global *g);
int  r1_npt_isolate_vmalloc(struct r1_global *g, void *va, u64 bytes);
void r1_npt_remap_vmalloc(struct r1_global *g, void *va, u64 bytes);
int  r1_patch_alias_init(struct r1_global *g);
void r1_patch_alias_destroy(struct r1_global *g);
bool r1_host_phys_read_u64(void *ctx, u64 pa, u64 *val_out);
bool r1_guest_read_bytes(u64 cr3, u64 cr4, u64 gva, void *dst, size_t len);
bool r1_guest_write_bytes_safe(struct r1_global *g, u64 cr3, u64 cr4, u64 gva,
			       const void *src, size_t len);

/* SVM Core (kernel/r1_svm_core.c) */
int  r1_svm_check_hardware(struct r1_global *g);
int  r1_svm_alloc_cpus(struct r1_global *g);
void r1_svm_free_cpus(struct r1_global *g);
void r1_svm_sync_host_pgt(struct r1_global *g);
int  r1_virtualize_cpu_local(unsigned int cpu_id);
void r1_devirtualize_cpu_local(unsigned int cpu_id);
int  r1_virtualize_all_cpus(void);
void r1_devirtualize_all_cpus(void);
int  r1_handle_vmexit(struct r1_cpu *cpu);
void r1_record_event(struct r1_global *g, const struct r1_event_uapi *ev);

/* Hypercall helpers from Ring 0 */
u64  r1_vmmcall_4(u64 rax, u64 rbx, u64 rcx, u64 rdx,
		  u64 *out_rbx, u64 *out_rcx, u64 *out_rdx);
bool r1_cpuid_hypervisor_present(void);
void r1_fill_status_uapi(struct r1_status_uapi *st);

/* M3/M4/M5 hooks */
int  r1_fault_hook_init(void);
void r1_fault_hook_exit(void);
void r1_sync_modules_to_ring1(void);
unsigned long r1_kallsyms_lookup(const char *name);

/* Rendezvous (kernel/r1_rendezvous.c) */
void r1_surgeon_lock_acquire(struct r1_global *g, struct r1_cpu *c);
void r1_surgeon_lock_release(struct r1_global *g);
int  r1_rendezvous_begin(struct r1_global *g, struct r1_cpu *leader, u32 mode);
void r1_rendezvous_end(struct r1_global *g, struct r1_cpu *leader);
void r1_rendezvous_worker_join(struct r1_global *g, struct r1_cpu *c);
bool r1_rendezvous_handle_nmi(struct r1_global *g, struct r1_cpu *c);

/* Surgeon & Patcher (kernel/r1_patcher.c) */
int  r1_surgeon_handle_hw_fault(struct r1_global *g, struct r1_cpu *c,
				u32 vector, u64 err, u64 cr2, u32 source);
void r1_surgeon_handle_escalated_fault(struct r1_global *g, struct r1_cpu *c,
				       struct r1_fault_packet *pkt);
u32  r1_surgeon_rollback_patch(struct r1_global *g, struct r1_cpu *c, u32 patch_id);
u32  r1_surgeon_read_events(struct r1_global *g, u64 after_seq,
			    struct r1_event_uapi *dst, u32 max_events);
u32  r1_surgeon_read_patches(struct r1_global *g,
			     struct r1_patch_entry_uapi *dst, u32 max_patches);
void r1_surgeon_set_policy(struct r1_global *g, const struct r1_policy_uapi *in);
void r1_surgeon_get_policy(struct r1_global *g, struct r1_policy_uapi *out);

/* Tier 1 LLM engine & Zen 5 XSAVE isolation (kernel/r1_llm_linux.c) */
void r1_host_fpu_enter(struct r1_cpu *c, struct r1_fpu_saved *s);
void r1_host_fpu_exit(struct r1_cpu *c, const struct r1_fpu_saved *s);
void r1_llm_worker_exec(struct r1_global *g, struct r1_cpu *c,
			r1_parallel_fn_t fn, int tid, int nthreads, void *ctx);
bool r1_llm_try_triage(struct r1_global *g, struct r1_cpu *c,
		       const r1_fault_info_t *info, r1_verdict_t *out);
int  r1_llm_load_file(const char *path);
void r1_llm_unload_model(bool revirtualize);

/* Safe optional boot-EFI / panic-only FB HUD (kernel/r1_fb_hud.c) */
void r1_fb_hud_init(struct r1_global *g);
void r1_fb_hud_exit(struct r1_global *g);
bool r1_fb_hud_drm_active(const struct r1_global *g);
void r1_fb_hud_refresh_state(struct r1_global *g);
void r1_fb_hud_on_event(struct r1_global *g, const struct r1_event_uapi *ev);

#endif /* R1_INTERNAL_H */
