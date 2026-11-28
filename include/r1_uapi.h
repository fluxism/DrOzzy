/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_UAPI_H
#define R1_UAPI_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef int32_t  __s32;
#endif

#define R1_DEVICE_NAME   "ring1_surgeon"
#define R1_DEVICE_PATH   "/dev/ring1_surgeon"
#define R1_ABI_VERSION   1U

/* Operating modes */
#define R1_MODE_AUDIT     0U  /* Default: diagnose, validate, log, pass through (no .text mutation) */
#define R1_MODE_ENFORCE   1U  /* Active live-patching within hard safety policy & allow/denylist */
#define R1_MODE_STRICT_PF 2U  /* Optional hardware #PF intercept diagnostic mode */

/* Policy actions */
#define R1_ACT_PASS_TO_LINUX 0U
#define R1_ACT_PATCH_BYTES   1U
#define R1_ACT_HALT_FOR_DUMP 2U
#define R1_ACT_AUDIT_ONLY    3U
#define R1_ACT_NPF_VIOLATION 4U

/* Fault origin */
#define R1_SRC_HW_VMEXIT     0U
#define R1_SRC_OOPS_VMMCALL  1U
#define R1_SRC_STRICT_PF     2U
#define R1_SRC_NPF           3U

/* Decision tier */
#define R1_TIER_POLICY       0U
#define R1_TIER_DETERMINISTIC 1U
#define R1_TIER_LLM          2U

/* SVM feature flags reported to userspace */
#define R1_FEAT_SVM             (1ULL << 0)
#define R1_FEAT_NPT             (1ULL << 1)
#define R1_FEAT_NRIP_SAVE       (1ULL << 2)
#define R1_FEAT_VMCB_CLEAN      (1ULL << 3)
#define R1_FEAT_FLUSHBYASID     (1ULL << 4)
#define R1_FEAT_DECODEASSISTS   (1ULL << 5)
#define R1_FEAT_V_VMSAVE_VMLOAD (1ULL << 6)
#define R1_FEAT_VGIF            (1ULL << 7)
#define R1_FEAT_VNMI            (1ULL << 8)
#define R1_FEAT_V_SPEC_CTRL     (1ULL << 9)
#define R1_FEAT_PDPE1GB         (1ULL << 10)
#define R1_FEAT_X2APIC          (1ULL << 11)
#define R1_FEAT_AVX2            (1ULL << 12)
#define R1_FEAT_AVX512          (1ULL << 13)

/* Hypercall numbers (RAX) */
#define R1_CPUID_LEAF            0x40000000U
#define R1_CPUID_SIG_EBX         0x676E6952U /* "Ring" */
#define R1_CPUID_SIG_ECX         0x72755331U /* "1Sur" */
#define R1_CPUID_SIG_EDX         0x6E6F6567U /* "geon" */
#define R1_VMMCALL_MAGIC_RET     0x4F4B5F52494E4731ULL /* "OK_RING1" */

#define R1_HC_PING               0x53555247ULL /* "SURG": status ping */
#define R1_HC_DEVIRT             0x53555244ULL /* "SURD": devirtualize calling CPU */
#define R1_HC_ESCALATE_FAULT     0x53555246ULL /* "SURF": escalate unhandled Ring 0 fault */
#define R1_HC_GET_STATS          0x53555253ULL /* "SURS": copy global/per-CPU stats */
#define R1_HC_SET_MODE           0x5355524DULL /* "SURM": set operating mode */
#define R1_HC_READ_EVENTS        0x53555245ULL /* "SURE": drain/read event ring */
#define R1_HC_READ_PATCHES       0x53555250ULL /* "SURP": read patch ledger */
#define R1_HC_ROLLBACK_PATCH     0x53555252ULL /* "SURR": rollback patch by id */
#define R1_HC_SET_POLICY         0x53555243ULL /* "SURC": update subsystem policy */
#define R1_HC_GET_CANARY_GPA     0x5355524BULL /* "SURK": test helper returning NPT-isolated canary GPA */
#define R1_HC_SYNC_MOD_TABLE     0x53555254ULL /* "SURT": sync module/extable/bugtable snapshot */
#define R1_HC_SET_LLM            0x5355524CULL /* "SURL": attach/detach NPT-isolated .r1m LLM */
#define R1_HC_NPT_FLUSH          0x5355524EULL /* "SURN": flush NPT ASID on calling CPU */
#define R1_HC_RZV_JOIN           0x5355525AULL /* "SURZ": NMI worker joins Ring -1 rendezvous */

#define R1_MAX_SUBSYS_RULES 64U
#define R1_SUBSYS_NAME_LEN  32U
#define R1_MAX_PATCH_LEDGER 128U
#define R1_EVENT_RING_CAP   128U

struct r1_status_uapi {
	__u32 abi_version;
	__u32 active;            /* 1 if Ring -1 active, 0 if paused-for-kvm */
	__u32 mode;              /* R1_MODE_* */
	__u32 hard_halt_on_danger;
	__u32 online_cpus;
	__u32 virtualized_cpus;
	__u32 max_cpus;
	__u32 fb_hud_enabled;
	__u64 svm_features;      /* R1_FEAT_* */
	__u64 npt_mapped_bytes;
	__u64 npt_isolated_pages;
	__u64 total_vmexits;
	__u64 vmexit_cpuid;
	__u64 vmexit_msr;
	__u64 vmexit_vmmcall;
	__u64 vmexit_pf;
	__u64 vmexit_de;
	__u64 vmexit_ud;
	__u64 vmexit_df;
	__u64 vmexit_nmi;
	__u64 vmexit_npf;
	__u64 faults_intercepted;
	__u64 faults_healed;
	__u64 faults_audited;
	__u64 faults_passed;
	__u64 faults_halted;
	__u64 npf_violations;
	__u64 active_patches;
	__u64 total_rollbacks;
	__u32 llm_ready;
	__u32 llm_dim;
	__u32 llm_layers;
	__u32 llm_vocab;
	__u64 llm_model_bytes;
	__u64 llm_arena_bytes;
	char  llm_path[128];
};

struct r1_event_uapi {
	__u64 seq;
	__u64 timestamp_ns;
	__u32 cpu;
	__u32 apic_id;
	__u32 vector;
	__u32 source;            /* R1_SRC_* */
	__u32 action;            /* R1_ACT_* */
	__u32 tier;              /* R1_TIER_* */
	__u32 cpl;
	__u32 patch_id;          /* 0 if none */
	__u64 error_code;
	__u64 cr2;
	__u64 rip_gva;
	__u64 rip_gpa;
	__u32 ctx_flags;         /* bit0=lock,1=irq,2=nmi,3=extable,4=warn,5=bug,6=stack_ok,7=obs_ok,8=side_eff,9=denylist */
	__u32 insn_len;
	__u32 patch_len;
	__u32 elapsed_us;
	__u8  orig_bytes[16];
	__u8  patch_bytes[16];
	char  symbol[64];
	char  module[32];
	char  diagnosis[160];
};

struct r1_patch_entry_uapi {
	__u32 id;
	__u32 active;            /* 1 = applied, 0 = rolled back */
	__u32 vector;
	__u32 len;
	__u64 timestamp_ns;
	__u64 rip_gva;
	__u64 rip_gpa;
	__u8  orig_bytes[16];
	__u8  patch_bytes[16];
	char  symbol[64];
	char  module[32];
	char  reason[96];
};

struct r1_events_req {
	__u64 after_seq;         /* return events with seq > after_seq */
	__u32 max_events;
	__u32 out_count;
	__u64 user_buf;          /* pointer to struct r1_event_uapi[max_events] */
};

struct r1_patches_req {
	__u32 max_patches;
	__u32 out_count;
	__u64 user_buf;          /* pointer to struct r1_patch_entry_uapi[max_patches] */
};

struct r1_policy_uapi {
	__u32 mode;
	__u32 allowlist_only;
	__u32 hard_halt_on_danger;
	__u32 fb_hud_auto;
	__u32 allow_count;
	__u32 deny_count;
	char  allowlist[R1_MAX_SUBSYS_RULES][R1_SUBSYS_NAME_LEN];
	char  denylist[R1_MAX_SUBSYS_RULES][R1_SUBSYS_NAME_LEN];
};

struct r1_model_req {
	char  path[256];
};

struct r1_rollback_req {
	__u32 patch_id;          /* 0 = rollback ALL active patches */
	__u32 rolled_back_count;
};

#define R1_IOC_MAGIC          'R'
#define R1_IOC_GET_STATUS     _IOR(R1_IOC_MAGIC, 0x01, struct r1_status_uapi)
#define R1_IOC_SET_MODE       _IOW(R1_IOC_MAGIC, 0x02, __u32)
#define R1_IOC_PAUSE          _IO(R1_IOC_MAGIC,  0x03)
#define R1_IOC_RESUME         _IO(R1_IOC_MAGIC,  0x04)
#define R1_IOC_GET_EVENTS     _IOWR(R1_IOC_MAGIC, 0x05, struct r1_events_req)
#define R1_IOC_GET_PATCHES    _IOWR(R1_IOC_MAGIC, 0x06, struct r1_patches_req)
#define R1_IOC_ROLLBACK_PATCH _IOWR(R1_IOC_MAGIC, 0x07, struct r1_rollback_req)
#define R1_IOC_SET_POLICY     _IOW(R1_IOC_MAGIC, 0x08, struct r1_policy_uapi)
#define R1_IOC_LOAD_MODEL     _IOW(R1_IOC_MAGIC, 0x09, struct r1_model_req)
#define R1_IOC_UNLOAD_MODEL   _IO(R1_IOC_MAGIC,  0x0A)
#define R1_IOC_GET_POLICY     _IOR(R1_IOC_MAGIC, 0x0B, struct r1_policy_uapi)

/* Context bit flags shared between Ring 0, Ring -1, and userspace */
#define R1_CTX_LOCK_HELD    (1U << 0)
#define R1_CTX_IRQ_CTX      (1U << 1)
#define R1_CTX_NMI_CTX      (1U << 2)
#define R1_CTX_EXTABLE      (1U << 3)
#define R1_CTX_BUG_WARN     (1U << 4)
#define R1_CTX_BUG_FATAL    (1U << 5)
#define R1_CTX_STACK_OK     (1U << 6)
#define R1_CTX_OBS_COMPLETE (1U << 7)
#define R1_CTX_SIDE_EFFECT  (1U << 8)
#define R1_CTX_DENYLISTED   (1U << 9)
#define R1_CTX_ALLOWLISTED  (1U << 10)
#define R1_CTX_IF_DISABLED  (1U << 11)

#endif /* R1_UAPI_H */
