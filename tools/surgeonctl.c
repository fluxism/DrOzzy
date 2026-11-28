/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tools/surgeonctl.c — Production userspace CLI for DrOzzy (ring1_surgeon.ko).
 *
 * Subcommands:
 *   status [--json]
 *   events [--after N] [--json]
 *   patches [--json]
 *   rollback <patch_id | --all>
 *   mode <audit | enforce | strict-pf>
 *   policy show | deny <name> | allow <name> | reload [path]
 *   model load <path.r1m> | unload | status
 *   pause-for-kvm
 *   resume
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>

#include "r1_uapi.h"

static const char *mode_str(uint32_t m)
{
	switch (m) {
	case R1_MODE_AUDIT:     return "audit";
	case R1_MODE_ENFORCE:   return "enforce";
	case R1_MODE_STRICT_PF: return "strict-pf";
	default:                return "unknown";
	}
}

static const char *action_str(uint32_t a)
{
	switch (a) {
	case R1_ACT_PASS_TO_LINUX: return "PASS_TO_LINUX";
	case R1_ACT_PATCH_BYTES:   return "PATCH_BYTES";
	case R1_ACT_HALT_FOR_DUMP: return "HALT_FOR_DUMP";
	case R1_ACT_AUDIT_ONLY:    return "AUDIT_ONLY";
	case R1_ACT_NPF_VIOLATION: return "NPF_VIOLATION";
	default:                   return "UNKNOWN";
	}
}

static const char *tier_str(uint32_t t)
{
	switch (t) {
	case R1_TIER_POLICY:        return "POLICY";
	case R1_TIER_DETERMINISTIC: return "TIER0";
	case R1_TIER_LLM:           return "TIER1_LLM";
	default:                    return "?";
	}
}

static int open_dev(void)
{
	int fd = open(R1_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "surgeonctl: cannot open %s: %s\n", R1_DEVICE_PATH, strerror(errno));
		return -1;
	}
	return fd;
}

static void print_hex_bytes(const uint8_t *b, uint32_t len)
{
	for (uint32_t i = 0; i < len && i < 16; i++)
		printf("%s%02x", i ? " " : "", b[i]);
}

static int cmd_status(int fd, bool json)
{
	struct r1_status_uapi st;

	memset(&st, 0, sizeof(st));
	if (ioctl(fd, R1_IOC_GET_STATUS, &st) < 0) {
		perror("R1_IOC_GET_STATUS");
		return 1;
	}

	if (json) {
		printf("{\"active\":%u,\"mode\":\"%s\",\"online_cpus\":%u,\"virtualized_cpus\":%u,"
		       "\"npt_mapped_bytes\":%llu,\"npt_isolated_pages\":%llu,"
		       "\"total_vmexits\":%llu,\"vmexit_cpuid\":%llu,\"vmexit_msr\":%llu,"
		       "\"vmexit_vmmcall\":%llu,\"vmexit_pf\":%llu,\"vmexit_de\":%llu,"
		       "\"vmexit_ud\":%llu,\"vmexit_nmi\":%llu,\"vmexit_npf\":%llu,"
		       "\"faults_intercepted\":%llu,\"faults_healed\":%llu,\"faults_audited\":%llu,"
		       "\"faults_passed\":%llu,\"faults_halted\":%llu,\"npf_violations\":%llu,"
		       "\"active_patches\":%llu,\"total_rollbacks\":%llu,\"llm_ready\":%u,\"fb_hud_enabled\":%u}\n",
		       st.active, mode_str(st.mode), st.online_cpus, st.virtualized_cpus,
		       (unsigned long long)st.npt_mapped_bytes, (unsigned long long)st.npt_isolated_pages,
		       (unsigned long long)st.total_vmexits, (unsigned long long)st.vmexit_cpuid,
		       (unsigned long long)st.vmexit_msr, (unsigned long long)st.vmexit_vmmcall,
		       (unsigned long long)st.vmexit_pf, (unsigned long long)st.vmexit_de,
		       (unsigned long long)st.vmexit_ud, (unsigned long long)st.vmexit_nmi,
		       (unsigned long long)st.vmexit_npf,
		       (unsigned long long)st.faults_intercepted, (unsigned long long)st.faults_healed,
		       (unsigned long long)st.faults_audited, (unsigned long long)st.faults_passed,
		       (unsigned long long)st.faults_halted, (unsigned long long)st.npf_violations,
		       (unsigned long long)st.active_patches, (unsigned long long)st.total_rollbacks,
		       st.llm_ready, st.fb_hud_enabled);
	} else {
		printf("DrOzzy Ring -1 AMD SVM Kernel Surgeon\n");
		printf("  State            : %s\n", st.active ? "ACTIVE (Ring -1)" : "PAUSED (KVM-ready)");
		printf("  Mode             : %s\n", mode_str(st.mode));
		printf("  CPUs Virtualized : %u / %u online (max %u)\n",
		       st.virtualized_cpus, st.online_cpus, st.max_cpus);
		printf("  NPT              : %llu GiB mapped, %llu private 4 KiB pages isolated\n",
		       (unsigned long long)(st.npt_mapped_bytes >> 30),
		       (unsigned long long)st.npt_isolated_pages);
		printf("  SVM Features     : 0x%llx (1G=%d CLEAN=%d NRIP=%d VGIF=%d X2APIC=%d AVX512=%d)\n",
		       (unsigned long long)st.svm_features,
		       !!(st.svm_features & R1_FEAT_PDPE1GB),
		       !!(st.svm_features & R1_FEAT_VMCB_CLEAN),
		       !!(st.svm_features & R1_FEAT_NRIP_SAVE),
		       !!(st.svm_features & R1_FEAT_VGIF),
		       !!(st.svm_features & R1_FEAT_X2APIC),
		       !!(st.svm_features & R1_FEAT_AVX512));
		printf("  VMEXITs          : total=%llu cpuid=%llu msr=%llu vmmcall=%llu pf=%llu de=%llu ud=%llu nmi=%llu npf=%llu\n",
		       (unsigned long long)st.total_vmexits, (unsigned long long)st.vmexit_cpuid,
		       (unsigned long long)st.vmexit_msr, (unsigned long long)st.vmexit_vmmcall,
		       (unsigned long long)st.vmexit_pf, (unsigned long long)st.vmexit_de,
		       (unsigned long long)st.vmexit_ud, (unsigned long long)st.vmexit_nmi,
		       (unsigned long long)st.vmexit_npf);
		printf("  Faults           : intercepted=%llu healed=%llu audited=%llu passed=%llu halted=%llu npf_viol=%llu\n",
		       (unsigned long long)st.faults_intercepted, (unsigned long long)st.faults_healed,
		       (unsigned long long)st.faults_audited, (unsigned long long)st.faults_passed,
		       (unsigned long long)st.faults_halted, (unsigned long long)st.npf_violations);
		printf("  Patch Ledger     : active=%llu rollbacks=%llu\n",
		       (unsigned long long)st.active_patches, (unsigned long long)st.total_rollbacks);
		printf("  Framebuffer HUD  : %s\n", st.fb_hud_enabled ? "active (efifb/simpledrm)" : "disabled (DRM-safe / headless)");
		printf("  Tier 1 LLM       : %s", st.llm_ready ? "READY" : "none (Tier 0 active)");
		if (st.llm_ready)
			printf(" (dim=%u layers=%u vocab=%u size=%lluB path=%s)",
			       st.llm_dim, st.llm_layers, st.llm_vocab,
			       (unsigned long long)st.llm_model_bytes, st.llm_path);
		printf("\n");
	}
	return 0;
}

static int cmd_events(int fd, uint64_t after_seq, bool json)
{
	struct r1_event_uapi buf[R1_EVENT_RING_CAP];
	struct r1_events_req req;

	memset(&req, 0, sizeof(req));
	req.after_seq = after_seq;
	req.max_events = R1_EVENT_RING_CAP;
	req.user_buf = (uint64_t)(uintptr_t)buf;

	if (ioctl(fd, R1_IOC_GET_EVENTS, &req) < 0) {
		perror("R1_IOC_GET_EVENTS");
		return 1;
	}

	for (uint32_t i = 0; i < req.out_count; i++) {
		const struct r1_event_uapi *e = &buf[i];
		if (json) {
			printf("{\"seq\":%llu,\"cpu\":%u,\"apic\":%u,\"vec\":%u,\"action\":\"%s\","
			       "\"tier\":\"%s\",\"patch_id\":%u,\"rip\":\"0x%llx\",\"cr2\":\"0x%llx\","
			       "\"ctx_flags\":%u,\"module\":\"%s\",\"symbol\":\"%s\",\"diagnosis\":\"%s\"}\n",
			       (unsigned long long)e->seq, e->cpu, e->apic_id, e->vector,
			       action_str(e->action), tier_str(e->tier), e->patch_id,
			       (unsigned long long)e->rip_gva, (unsigned long long)e->cr2,
			       e->ctx_flags, e->module, e->symbol, e->diagnosis);
		} else {
			printf("#%llu cpu=%u(apic=%u) vec=%u action=%s tier=%s patch=%u rip=0x%llx cr2=0x%llx mod=%s sym=%s | %s\n",
			       (unsigned long long)e->seq, e->cpu, e->apic_id, e->vector,
			       action_str(e->action), tier_str(e->tier), e->patch_id,
			       (unsigned long long)e->rip_gva, (unsigned long long)e->cr2,
			       e->module[0] ? e->module : "-",
			       e->symbol[0] ? e->symbol : "-",
			       e->diagnosis);
		}
	}
	return 0;
}

static int cmd_patches(int fd, bool json)
{
	struct r1_patch_entry_uapi buf[R1_MAX_PATCH_LEDGER];
	struct r1_patches_req req;

	memset(&req, 0, sizeof(req));
	req.max_patches = R1_MAX_PATCH_LEDGER;
	req.user_buf = (uint64_t)(uintptr_t)buf;

	if (ioctl(fd, R1_IOC_GET_PATCHES, &req) < 0) {
		perror("R1_IOC_GET_PATCHES");
		return 1;
	}

	for (uint32_t i = 0; i < req.out_count; i++) {
		const struct r1_patch_entry_uapi *p = &buf[i];
		if (json) {
			printf("{\"id\":%u,\"active\":%u,\"vec\":%u,\"len\":%u,\"rip\":\"0x%llx\","
			       "\"module\":\"%s\",\"symbol\":\"%s\",\"reason\":\"%s\"}\n",
			       p->id, p->active, p->vector, p->len,
			       (unsigned long long)p->rip_gva, p->module, p->symbol, p->reason);
		} else {
			printf("patch#%u [%s] vec=%u rip=0x%llx mod=%s sym=%s orig=[",
			       p->id, p->active ? "ACTIVE" : "ROLLED_BACK", p->vector,
			       (unsigned long long)p->rip_gva,
			       p->module[0] ? p->module : "-",
			       p->symbol[0] ? p->symbol : "-");
			print_hex_bytes(p->orig_bytes, p->len);
			printf("] -> patch=[");
			print_hex_bytes(p->patch_bytes, p->len);
			printf("] (%s)\n", p->reason);
		}
	}
	return 0;
}

static int cmd_rollback(int fd, const char *arg)
{
	struct r1_rollback_req req;

	memset(&req, 0, sizeof(req));
	if (strcmp(arg, "--all") == 0 || strcmp(arg, "all") == 0)
		req.patch_id = 0;
	else
		req.patch_id = (uint32_t)strtoul(arg, NULL, 10);

	if (ioctl(fd, R1_IOC_ROLLBACK_PATCH, &req) < 0) {
		perror("R1_IOC_ROLLBACK_PATCH");
		return 1;
	}
	printf("rolled_back=%u\n", req.rolled_back_count);
	return 0;
}

static int cmd_mode(int fd, const char *m)
{
	uint32_t mode;

	if (strcmp(m, "audit") == 0)
		mode = R1_MODE_AUDIT;
	else if (strcmp(m, "enforce") == 0)
		mode = R1_MODE_ENFORCE;
	else if (strcmp(m, "strict-pf") == 0)
		mode = R1_MODE_STRICT_PF;
	else {
		fprintf(stderr, "Invalid mode '%s' (use: audit | enforce | strict-pf)\n", m);
		return 1;
	}
	if (ioctl(fd, R1_IOC_SET_MODE, &mode) < 0) {
		perror("R1_IOC_SET_MODE");
		return 1;
	}
	printf("mode=%s\n", mode_str(mode));
	return 0;
}

static int load_policy_file(int fd, const char *path)
{
	struct r1_policy_uapi pol;
	FILE *f = fopen(path, "r");
	char line[256];

	if (!f) {
		perror(path);
		return 1;
	}
	if (ioctl(fd, R1_IOC_GET_POLICY, &pol) < 0) {
		fclose(f);
		perror("R1_IOC_GET_POLICY");
		return 1;
	}

	while (fgets(line, sizeof(line), f)) {
		char *p = line;
		while (*p == ' ' || *p == '\t') p++;
		if (*p == '#' || *p == '\n' || *p == '\0')
			continue;
		char *nl = strchr(p, '\n');
		if (nl) *nl = '\0';
		char *eq = strchr(p, '=');
		if (!eq) continue;
		*eq++ = '\0';
		while (*eq == ' ' || *eq == '\t') eq++;

		if (strcmp(p, "mode") == 0) {
			if (strcmp(eq, "audit") == 0) pol.mode = R1_MODE_AUDIT;
			else if (strcmp(eq, "enforce") == 0) pol.mode = R1_MODE_ENFORCE;
			else if (strcmp(eq, "strict-pf") == 0) pol.mode = R1_MODE_STRICT_PF;
		} else if (strcmp(p, "allowlist_only") == 0) {
			pol.allowlist_only = (uint32_t)atoi(eq);
		} else if (strcmp(p, "hard_halt_on_danger") == 0) {
			pol.hard_halt_on_danger = (uint32_t)atoi(eq);
		} else if (strcmp(p, "denylist") == 0) {
			pol.deny_count = 0;
			char *tok = strtok(eq, ", ");
			while (tok && pol.deny_count < R1_MAX_SUBSYS_RULES) {
				snprintf(pol.denylist[pol.deny_count++], R1_SUBSYS_NAME_LEN, "%s", tok);
				tok = strtok(NULL, ", ");
			}
		} else if (strcmp(p, "allowlist") == 0) {
			pol.allow_count = 0;
			char *tok = strtok(eq, ", ");
			while (tok && pol.allow_count < R1_MAX_SUBSYS_RULES) {
				snprintf(pol.allowlist[pol.allow_count++], R1_SUBSYS_NAME_LEN, "%s", tok);
				tok = strtok(NULL, ", ");
			}
		}
	}
	fclose(f);

	if (ioctl(fd, R1_IOC_SET_POLICY, &pol) < 0) {
		perror("R1_IOC_SET_POLICY");
		return 1;
	}
	printf("policy_reloaded mode=%s allow=%u deny=%u\n",
	       mode_str(pol.mode), pol.allow_count, pol.deny_count);
	return 0;
}

static int cmd_policy(int fd, int argc, char **argv)
{
	struct r1_policy_uapi pol;

	if (argc < 1 || strcmp(argv[0], "show") == 0) {
		if (ioctl(fd, R1_IOC_GET_POLICY, &pol) < 0) {
			perror("R1_IOC_GET_POLICY");
			return 1;
		}
		printf("mode=%s allowlist_only=%u hard_halt=%u\n",
		       mode_str(pol.mode), pol.allowlist_only, pol.hard_halt_on_danger);
		printf("allowlist(%u):", pol.allow_count);
		for (uint32_t i = 0; i < pol.allow_count; i++) printf(" %s", pol.allowlist[i]);
		printf("\ndenylist(%u):", pol.deny_count);
		for (uint32_t i = 0; i < pol.deny_count; i++) printf(" %s", pol.denylist[i]);
		printf("\n");
		return 0;
	}
	if (strcmp(argv[0], "reload") == 0) {
		const char *path = (argc >= 2) ? argv[1] : "/etc/ring1-surgeon.conf";
		return load_policy_file(fd, path);
	}
	if ((strcmp(argv[0], "deny") == 0 || strcmp(argv[0], "allow") == 0) && argc >= 2) {
		if (ioctl(fd, R1_IOC_GET_POLICY, &pol) < 0) {
			perror("R1_IOC_GET_POLICY");
			return 1;
		}
		if (strcmp(argv[0], "deny") == 0 && pol.deny_count < R1_MAX_SUBSYS_RULES)
			snprintf(pol.denylist[pol.deny_count++], R1_SUBSYS_NAME_LEN, "%s", argv[1]);
		else if (strcmp(argv[0], "allow") == 0 && pol.allow_count < R1_MAX_SUBSYS_RULES)
			snprintf(pol.allowlist[pol.allow_count++], R1_SUBSYS_NAME_LEN, "%s", argv[1]);
		if (ioctl(fd, R1_IOC_SET_POLICY, &pol) < 0) {
			perror("R1_IOC_SET_POLICY");
			return 1;
		}
		printf("policy_updated\n");
		return 0;
	}
	fprintf(stderr, "Usage: surgeonctl policy show | deny <name> | allow <name> | reload [path]\n");
	return 1;
}

static int cmd_model(int fd, int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[0], "load") == 0) {
		struct r1_model_req req;
		memset(&req, 0, sizeof(req));
		snprintf(req.path, sizeof(req.path), "%s", argv[1]);
		if (ioctl(fd, R1_IOC_LOAD_MODEL, &req) < 0) {
			perror("R1_IOC_LOAD_MODEL");
			return 1;
		}
		printf("model_loaded=%s\n", req.path);
		return 0;
	}
	if (argc >= 1 && strcmp(argv[0], "unload") == 0) {
		if (ioctl(fd, R1_IOC_UNLOAD_MODEL) < 0) {
			perror("R1_IOC_UNLOAD_MODEL");
			return 1;
		}
		printf("model_unloaded\n");
		return 0;
	}
	return cmd_status(fd, false);
}

int main(int argc, char **argv)
{
	int fd, rc = 0;
	bool json = false;

	if (argc < 2) {
		fprintf(stderr,
			"Usage: surgeonctl <status|events|patches|rollback|mode|policy|model|pause-for-kvm|resume> [args]\n");
		return 1;
	}

	for (int i = 2; i < argc; i++) {
		if (strcmp(argv[i], "--json") == 0)
			json = true;
	}

	fd = open_dev();
	if (fd < 0)
		return 1;

	if (strcmp(argv[1], "status") == 0) {
		rc = cmd_status(fd, json);
	} else if (strcmp(argv[1], "events") == 0) {
		uint64_t after = 0;
		for (int i = 2; i + 1 < argc; i++) {
			if (strcmp(argv[i], "--after") == 0)
				after = strtoull(argv[i + 1], NULL, 10);
		}
		rc = cmd_events(fd, after, json);
	} else if (strcmp(argv[1], "patches") == 0) {
		rc = cmd_patches(fd, json);
	} else if (strcmp(argv[1], "rollback") == 0 && argc >= 3) {
		rc = cmd_rollback(fd, argv[2]);
	} else if (strcmp(argv[1], "mode") == 0 && argc >= 3) {
		rc = cmd_mode(fd, argv[2]);
	} else if (strcmp(argv[1], "policy") == 0) {
		rc = cmd_policy(fd, argc - 2, argv + 2);
	} else if (strcmp(argv[1], "model") == 0) {
		rc = cmd_model(fd, argc - 2, argv + 2);
	} else if (strcmp(argv[1], "pause-for-kvm") == 0) {
		if (ioctl(fd, R1_IOC_PAUSE) < 0) {
			perror("R1_IOC_PAUSE");
			rc = 1;
		} else {
			printf("paused_for_kvm=1\n");
		}
	} else if (strcmp(argv[1], "resume") == 0) {
		if (ioctl(fd, R1_IOC_RESUME) < 0) {
			perror("R1_IOC_RESUME");
			rc = 1;
		} else {
			printf("resumed=1\n");
		}
	} else {
		fprintf(stderr, "Unknown command: %s\n", argv[1]);
		rc = 1;
	}

	close(fd);
	return rc;
}
