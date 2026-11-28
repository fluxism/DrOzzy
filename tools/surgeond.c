/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tools/surgeond.c — Production Ring -1 Kernel Surgeon Telemetry & Policy Daemon.
 *
 * Responsibilities:
 *   1. On startup (and on SIGHUP), loads /etc/ring1-surgeon.conf, pushes policy
 *      (mode, allowlist, denylist, fb_hud_auto, hard_halt_on_danger) into Ring -1,
 *      and optionally loads a configured Tier 1 .r1m LLM file.
 *   2. Polls /dev/ring1_surgeon (R1_IOC_GET_EVENTS) with low overhead (default 250ms),
 *      streaming structured JSON telemetry to stdout (journald) and optional log file/syslog.
 *   3. Optionally dispatches desktop notifications via notify-send on fault events
 *      without blocking the polling loop or invoking a shell.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#include "r1_uapi.h"

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

struct daemon_cfg {
	char     config_path[256];
	char     log_file[256];
	char     model_path[256];
	uint32_t poll_ms;
	bool     use_syslog;
	bool     notify_desktop;
	bool     once;
};

static void on_sigterm(int sig) { (void)sig; g_stop = 1; }
static void on_sighup(int sig)  { (void)sig; g_reload = 1; }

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
	default:                    return "UNKNOWN";
	}
}

static char *trim(char *s)
{
	char *end;
	while (*s && isspace((unsigned char)*s)) s++;
	end = s + strlen(s);
	while (end > s && isspace((unsigned char)end[-1])) *--end = '\0';
	return s;
}

static void json_escape(const char *src, char *dst, size_t cap)
{
	size_t o = 0;
	if (!cap) return;
	for (; src && *src && o + 2 < cap; src++) {
		unsigned char c = (unsigned char)*src;
		if (c == '"' || c == '\\') {
			dst[o++] = '\\';
			dst[o++] = (char)c;
		} else if (c == '\n') {
			dst[o++] = '\\';
			dst[o++] = 'n';
		} else if (c < 0x20) {
			dst[o++] = ' ';
		} else {
			dst[o++] = (char)c;
		}
	}
	dst[o] = '\0';
}

static void send_desktop_notification(const struct r1_event_uapi *e)
{
	pid_t pid;
	const char *urgency = "normal";
	char title[128];
	char body[320];

	/* Only attempt notification if a graphical display / D-Bus session is reachable */
	if (!getenv("DBUS_SESSION_BUS_ADDRESS") && !getenv("DISPLAY") && !getenv("WAYLAND_DISPLAY"))
		return;

	if (e->action == R1_ACT_HALT_FOR_DUMP || e->action == R1_ACT_NPF_VIOLATION)
		urgency = "critical";

	snprintf(title, sizeof(title), "DrOzzy Ring -1: %s (vec=%u)", action_str(e->action), e->vector);
	snprintf(body, sizeof(body), "tier=%s mod=%s rip=0x%llx patch=#%u — %s",
		 tier_str(e->tier),
		 e->module[0] ? e->module : "vmlinux",
		 (unsigned long long)e->rip_gva,
		 e->patch_id,
		 e->diagnosis);

	pid = fork();
	if (pid == 0) {
		int devnull = open("/dev/null", O_RDWR);
		if (devnull >= 0) {
			dup2(devnull, STDIN_FILENO);
			dup2(devnull, STDOUT_FILENO);
			dup2(devnull, STDERR_FILENO);
			close(devnull);
		}
		execlp("notify-send", "notify-send", "-u", urgency, "-a", "ring1-surgeon",
		       title, body, (char *)NULL);
		_exit(127);
	}
	/* Reaped non-blockingly in main loop via waitpid(-1, ..., WNOHANG) */
}

static int apply_config(int fd, struct daemon_cfg *cfg)
{
	struct r1_policy_uapi pol;
	FILE *f;
	char line[512];

	if (ioctl(fd, R1_IOC_GET_POLICY, &pol) < 0) {
		fprintf(stderr, "surgeond: R1_IOC_GET_POLICY failed: %s\n", strerror(errno));
		return -1;
	}

	cfg->model_path[0] = '\0';
	f = fopen(cfg->config_path, "r");
	if (!f) {
		fprintf(stderr, "surgeond: config %s not found (%s); keeping kernel defaults\n",
			cfg->config_path, strerror(errno));
		return 0;
	}

	while (fgets(line, sizeof(line), f)) {
		char *p = trim(line);
		char *eq, *k, *v;

		if (*p == '\0' || *p == '#')
			continue;
		eq = strchr(p, '=');
		if (!eq)
			continue;
		*eq = '\0';
		k = trim(p);
		v = trim(eq + 1);

		if (strcmp(k, "mode") == 0) {
			if (strcmp(v, "audit") == 0) pol.mode = R1_MODE_AUDIT;
			else if (strcmp(v, "enforce") == 0) pol.mode = R1_MODE_ENFORCE;
			else if (strcmp(v, "strict-pf") == 0) pol.mode = R1_MODE_STRICT_PF;
		} else if (strcmp(k, "allowlist_only") == 0) {
			pol.allowlist_only = (uint32_t)atoi(v);
		} else if (strcmp(k, "hard_halt_on_danger") == 0) {
			pol.hard_halt_on_danger = (uint32_t)atoi(v);
		} else if (strcmp(k, "fb_hud_auto") == 0) {
			pol.fb_hud_auto = (uint32_t)atoi(v);
		} else if (strcmp(k, "poll_ms") == 0) {
			int ms = atoi(v);
			if (ms >= 20 && ms <= 10000)
				cfg->poll_ms = (uint32_t)ms;
		} else if (strcmp(k, "notify_desktop") == 0) {
			cfg->notify_desktop = (atoi(v) != 0);
		} else if (strcmp(k, "model_path") == 0) {
			snprintf(cfg->model_path, sizeof(cfg->model_path), "%s", v);
		} else if (strcmp(k, "denylist") == 0) {
			pol.deny_count = 0;
			for (char *tok = strtok(v, ", "); tok && pol.deny_count < R1_MAX_SUBSYS_RULES;
			     tok = strtok(NULL, ", ")) {
				snprintf(pol.denylist[pol.deny_count++], R1_SUBSYS_NAME_LEN, "%s", tok);
			}
		} else if (strcmp(k, "allowlist") == 0) {
			pol.allow_count = 0;
			for (char *tok = strtok(v, ", "); tok && pol.allow_count < R1_MAX_SUBSYS_RULES;
			     tok = strtok(NULL, ", ")) {
				snprintf(pol.allowlist[pol.allow_count++], R1_SUBSYS_NAME_LEN, "%s", tok);
			}
		}
	}
	fclose(f);

	if (ioctl(fd, R1_IOC_SET_POLICY, &pol) < 0) {
		fprintf(stderr, "surgeond: R1_IOC_SET_POLICY failed: %s\n", strerror(errno));
		return -1;
	}

	fprintf(stdout,
		"{\"event\":\"config_applied\",\"config\":\"%s\",\"mode\":\"%s\",\"allow_rules\":%u,\"deny_rules\":%u,\"fb_hud_auto\":%u}\n",
		cfg->config_path, mode_str(pol.mode), pol.allow_count, pol.deny_count, pol.fb_hud_auto);
	fflush(stdout);

	if (cfg->model_path[0] && access(cfg->model_path, R_OK) == 0) {
		struct r1_model_req req;
		memset(&req, 0, sizeof(req));
		snprintf(req.path, sizeof(req.path), "%s", cfg->model_path);
		if (ioctl(fd, R1_IOC_LOAD_MODEL, &req) == 0) {
			fprintf(stdout, "{\"event\":\"model_loaded\",\"path\":\"%s\"}\n", req.path);
		} else {
			fprintf(stderr, "surgeond: failed to load model %s: %s (falling back to Tier 0)\n",
				req.path, strerror(errno));
		}
		fflush(stdout);
	}
	return 0;
}

static void emit_event_json(const struct daemon_cfg *cfg, FILE *log_fp, const struct r1_event_uapi *e)
{
	char esc_mod[96], esc_sym[160], esc_diag[360];
	char hex_orig[64] = "", hex_patch[64] = "";
	char line[1024];
	struct timespec ts;
	size_t off;

	clock_gettime(CLOCK_REALTIME, &ts);
	json_escape(e->module[0] ? e->module : "vmlinux", esc_mod, sizeof(esc_mod));
	json_escape(e->symbol[0] ? e->symbol : "-", esc_sym, sizeof(esc_sym));
	json_escape(e->diagnosis, esc_diag, sizeof(esc_diag));

	off = 0;
	for (uint32_t i = 0; i < e->insn_len && i < 16 && off + 4 < sizeof(hex_orig); i++)
		off += (size_t)snprintf(hex_orig + off, sizeof(hex_orig) - off, "%s%02x", i ? " " : "", e->orig_bytes[i]);
	off = 0;
	for (uint32_t i = 0; i < e->patch_len && i < 16 && off + 4 < sizeof(hex_patch); i++)
		off += (size_t)snprintf(hex_patch + off, sizeof(hex_patch) - off, "%s%02x", i ? " " : "", e->patch_bytes[i]);

	snprintf(line, sizeof(line),
		 "{\"event\":\"fault\",\"wall_sec\":%lld,\"seq\":%llu,\"cpu\":%u,\"apic\":%u,"
		 "\"vec\":%u,\"source\":%u,\"action\":\"%s\",\"tier\":\"%s\",\"patch_id\":%u,"
		 "\"rip\":\"0x%llx\",\"rip_gpa\":\"0x%llx\",\"cr2\":\"0x%llx\",\"ctx_flags\":%u,"
		 "\"elapsed_us\":%u,\"orig_bytes\":\"%s\",\"patch_bytes\":\"%s\","
		 "\"module\":\"%s\",\"symbol\":\"%s\",\"diagnosis\":\"%s\"}",
		 (long long)ts.tv_sec,
		 (unsigned long long)e->seq, e->cpu, e->apic_id,
		 e->vector, e->source, action_str(e->action), tier_str(e->tier), e->patch_id,
		 (unsigned long long)e->rip_gva, (unsigned long long)e->rip_gpa,
		 (unsigned long long)e->cr2, e->ctx_flags, e->elapsed_us,
		 hex_orig, hex_patch, esc_mod, esc_sym, esc_diag);

	fprintf(stdout, "%s\n", line);
	fflush(stdout);

	if (log_fp) {
		fprintf(log_fp, "%s\n", line);
		fflush(log_fp);
	}
	if (cfg->use_syslog) {
		int prio = (e->action == R1_ACT_HALT_FOR_DUMP || e->action == R1_ACT_NPF_VIOLATION)
			   ? LOG_CRIT : LOG_WARNING;
		syslog(prio, "%s", line);
	}
	if (cfg->notify_desktop)
		send_desktop_notification(e);
}

int main(int argc, char **argv)
{
	struct daemon_cfg cfg;
	struct r1_event_uapi buf[R1_EVENT_RING_CAP];
	uint64_t last_seq = 0;
	FILE *log_fp = NULL;
	int fd;

	memset(&cfg, 0, sizeof(cfg));
	snprintf(cfg.config_path, sizeof(cfg.config_path), "%s", "/etc/ring1-surgeon.conf");
	cfg.poll_ms = 250;
	cfg.notify_desktop = false;

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
			snprintf(cfg.config_path, sizeof(cfg.config_path), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--log-file") == 0 && i + 1 < argc) {
			snprintf(cfg.log_file, sizeof(cfg.log_file), "%s", argv[++i]);
		} else if (strcmp(argv[i], "--poll-ms") == 0 && i + 1 < argc) {
			cfg.poll_ms = (uint32_t)atoi(argv[++i]);
		} else if (strcmp(argv[i], "--syslog") == 0) {
			cfg.use_syslog = true;
		} else if (strcmp(argv[i], "--once") == 0) {
			cfg.once = true;
		} else {
			fprintf(stderr,
				"Usage: surgeond [--config PATH] [--log-file PATH] [--poll-ms N] [--syslog] [--once]\n");
			return 1;
		}
	}

	signal(SIGTERM, on_sigterm);
	signal(SIGINT, on_sigterm);
	signal(SIGHUP, on_sighup);

	if (cfg.use_syslog)
		openlog("surgeond", LOG_PID | LOG_NDELAY, LOG_DAEMON);

	if (cfg.log_file[0]) {
		log_fp = fopen(cfg.log_file, "a");
		if (!log_fp) {
			fprintf(stderr, "surgeond: cannot open log file %s: %s\n",
				cfg.log_file, strerror(errno));
			return 1;
		}
	}

	fd = open(R1_DEVICE_PATH, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "surgeond: cannot open %s: %s\n", R1_DEVICE_PATH, strerror(errno));
		if (log_fp) fclose(log_fp);
		return 1;
	}

	apply_config(fd, &cfg);

	while (!g_stop) {
		struct r1_events_req req;

		if (g_reload) {
			g_reload = 0;
			apply_config(fd, &cfg);
		}

		memset(&req, 0, sizeof(req));
		req.after_seq = last_seq;
		req.max_events = R1_EVENT_RING_CAP;
		req.user_buf = (uint64_t)(uintptr_t)buf;

		if (ioctl(fd, R1_IOC_GET_EVENTS, &req) == 0) {
			for (uint32_t i = 0; i < req.out_count; i++) {
				emit_event_json(&cfg, log_fp, &buf[i]);
				if (buf[i].seq > last_seq)
					last_seq = buf[i].seq;
			}
		}

		/* Reap any completed notify-send children */
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;

		if (cfg.once)
			break;

		struct timespec nap = {
			.tv_sec  = cfg.poll_ms / 1000U,
			.tv_nsec = (long)(cfg.poll_ms % 1000U) * 1000000L,
		};
		nanosleep(&nap, NULL);
	}

	close(fd);
	if (log_fp)
		fclose(log_fp);
	if (cfg.use_syslog)
		closelog();
	return 0;
}
