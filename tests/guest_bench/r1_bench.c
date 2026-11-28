/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tests/guest_bench/r1_bench.c — Quantitative Overhead Benchmark Suite for DrOzzy.
 *
 * Runs cleanly inside nested-SVM Linux guest (Hypervisor OFF vs Hypervisor ON)
 * and outputs machine-parseable JSON metrics:
 *   1. idle_vmexit_rate  : #VMEXIT/sec over 2s idle + vmexit_pf breakdown
 *   2. syscall_ns        : getpid() latency (ns/op, median of 5 rounds x 1M calls)
 *   3. pagefault_kops    : 131,072 minor page faults (mmap+touch+munmap) + VMEXIT delta!
 *   4. cpu_mops          : 8-thread compute kernel throughput (Mops/sec)
 *   5. pipe_kops         : 4-pair multi-process pipe ping-pong throughput (Kops/sec)
 *   6. fork_ops_s        : 400-process fork+exit+waitpid throughput (kernel-build proxy)
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <time.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>

#include "r1_uapi.h"

static inline uint64_t now_ns(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC_RAW, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static bool read_r1_status(struct r1_status_uapi *st)
{
	int fd = open(R1_DEVICE_PATH, O_RDWR);
	bool ok = false;
	memset(st, 0, sizeof(*st));
	if (fd < 0)
		return false;
	if (ioctl(fd, R1_IOC_GET_STATUS, st) == 0)
		ok = true;
	close(fd);
	return ok;
}

static int cmp_double(const void *a, const void *b)
{
	double da = *(const double *)a, db = *(const double *)b;
	return (da > db) - (da < db);
}

static void pin_cpu(int cpu)
{
	cpu_set_t set;
	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	sched_setaffinity(0, sizeof(set), &set);
}

/* 1. Syscall latency (ns/op, median of 5 x 1,000,000 getpid syscalls) */
static double bench_syscall_ns(void)
{
	const int iters = 1000000;
	double samples[5];
	volatile long sink = 0;

	pin_cpu(1);
	/* Brief 200k-call warmup so CPU boost frequency & TLB are identical across OFF/ON */
	for (int i = 0; i < 200000; i++)
		sink += syscall(SYS_getpid);

	for (int r = 0; r < 5; r++) {
		uint64_t t0 = now_ns();
		for (int i = 0; i < iters; i++)
			sink += syscall(SYS_getpid);
		uint64_t dt = now_ns() - t0;
		samples[r] = (double)dt / (double)iters;
	}
	(void)sink;
	qsort(samples, 5, sizeof(double), cmp_double);
	return samples[2];
}

/* 2. Real 4 KiB Page-fault throughput (MADV_NOHUGEPAGE: 4 x 16,384 = 65,536 minor faults) */
static double bench_pagefault_kops(uint64_t *vmexit_total_delta, uint64_t *vmexit_pf_delta)
{
	const size_t sz = 64ULL << 20; /* 16,384 x 4 KiB pages per round */
	const size_t pages = sz / 4096ULL;
	const int rounds = 4;
	struct r1_status_uapi s0, s1;
	bool has_r1 = read_r1_status(&s0);
	uint64_t t0 = now_ns();

	for (int r = 0; r < rounds; r++) {
		uint8_t *p = mmap(NULL, sz, PROT_READ | PROT_WRITE,
				  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == MAP_FAILED) {
			perror("mmap");
			exit(1);
		}
		/* Force genuine 4 KiB minor faults (prevent THP collapsing 16384 faults into 32!) */
		madvise(p, sz, MADV_NOHUGEPAGE);
		for (size_t pg = 0; pg < pages; pg++)
			p[pg * 4096ULL] = (uint8_t)(pg + r);
		munmap(p, sz);
	}
	uint64_t dt = now_ns() - t0;
	if (has_r1 && read_r1_status(&s1)) {
		uint64_t d_tot = (s1.total_vmexits > s0.total_vmexits) ? (s1.total_vmexits - s0.total_vmexits) : 0;
		uint64_t d_vmm = (s1.vmexit_vmmcall > s0.vmexit_vmmcall) ? (s1.vmexit_vmmcall - s0.vmexit_vmmcall) : 0;
		*vmexit_total_delta = (d_tot >= d_vmm) ? (d_tot - d_vmm) : d_tot;
		*vmexit_pf_delta    = s1.vmexit_pf - s0.vmexit_pf;
	} else {
		*vmexit_total_delta = 0;
		*vmexit_pf_delta    = 0;
	}
	double total_faults = (double)pages * (double)rounds;
	return (total_faults / 1000.0) / ((double)dt / 1e9);
}

/* 3. Multi-threaded CPU-bound compute throughput */
struct cpu_arg {
	int      tid;
	uint64_t iters;
	uint64_t acc;
};

static void *cpu_worker(void *arg)
{
	struct cpu_arg *a = (struct cpu_arg *)arg;
	uint64_t x = 0x9E3779B97F4A7C15ULL ^ (uint64_t)(a->tid + 1);
	uint64_t y = 0xD1B54A32D192ED03ULL;

	pin_cpu(a->tid);
	for (uint64_t i = 0; i < a->iters; i++) {
		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		y += x * 0x2545F4914F6CDD1DULL;
	}
	a->acc = x ^ y;
	return NULL;
}

static double bench_cpu_mops(int nthreads)
{
	const uint64_t iters = 120000000ULL;
	pthread_t th[32];
	struct cpu_arg args[32];
	if (nthreads > 32) nthreads = 32;

	uint64_t t0 = now_ns();
	for (int i = 0; i < nthreads; i++) {
		args[i].tid = i;
		args[i].iters = iters;
		args[i].acc = 0;
		pthread_create(&th[i], NULL, cpu_worker, &args[i]);
	}
	volatile uint64_t sink = 0;
	for (int i = 0; i < nthreads; i++) {
		pthread_join(th[i], NULL);
		sink ^= args[i].acc;
	}
	(void)sink;
	uint64_t dt = now_ns() - t0;
	return ((double)nthreads * (double)iters / 1e6) / ((double)dt / 1e9);
}

/* 4. Multi-process pipe ping-pong throughput (4 pairs = 8 procs) */
static double bench_pipe_kops(int npairs)
{
	const int msgs_per_pair = 40000;
	pid_t pids[32];
	int start_pipe[2];
	if (npairs > 16) npairs = 16;

	if (pipe(start_pipe) != 0) exit(1);

	for (int i = 0; i < npairs; i++) {
		int p2c[2], c2p[2];
		if (pipe(p2c) != 0 || pipe(c2p) != 0) exit(1);

		pid_t c1 = fork();
		if (c1 == 0) {
			char b[64];
			close(start_pipe[1]);
			close(p2c[1]); close(c2p[0]);
			if (read(start_pipe[0], b, 1) != 1) _exit(1);
			for (int k = 0; k < msgs_per_pair; k++) {
				if (read(p2c[0], b, 64) != 64) _exit(2);
				if (write(c2p[1], b, 64) != 64) _exit(3);
			}
			_exit(0);
		}
		pid_t c2 = fork();
		if (c2 == 0) {
			char b[64] = {0};
			close(start_pipe[1]);
			close(p2c[0]); close(c2p[1]);
			if (read(start_pipe[0], b, 1) != 1) _exit(1);
			for (int k = 0; k < msgs_per_pair; k++) {
				if (write(p2c[1], b, 64) != 64) _exit(2);
				if (read(c2p[0], b, 64) != 64) _exit(3);
			}
			_exit(0);
		}
		close(p2c[0]); close(p2c[1]);
		close(c2p[0]); close(c2p[1]);
		pids[2 * i] = c1;
		pids[2 * i + 1] = c2;
	}
	close(start_pipe[0]);

	uint64_t t0 = now_ns();
	char go[32];
	memset(go, 'G', sizeof(go));
	if (write(start_pipe[1], go, (size_t)(npairs * 2)) != npairs * 2) exit(1);
	close(start_pipe[1]);

	for (int i = 0; i < npairs * 2; i++)
		waitpid(pids[i], NULL, 0);
	uint64_t dt = now_ns() - t0;

	/* Each round-trip is 2 pipe transfers (write+read x2) */
	double total_ops = (double)npairs * (double)msgs_per_pair * 2.0;
	return (total_ops / 1000.0) / ((double)dt / 1e9);
}

/* 5. Process fork+COW+exit throughput (kernel-build / shell spawn proxy) */
static double bench_fork_ops(void)
{
	const int nforks = 400;
	uint64_t t0 = now_ns();

	for (int i = 0; i < nforks; i++) {
		pid_t pid = fork();
		if (pid == 0)
			_exit(0);
		waitpid(pid, NULL, 0);
	}
	uint64_t dt = now_ns() - t0;
	return (double)nforks / ((double)dt / 1e9);
}

/* 6. Idle VMEXIT rate (2-second idle sample) */
static void bench_idle_vmexits(double *rate_out, uint64_t *pf_out, uint64_t *cpuid_out, uint64_t *vmm_out)
{
	struct r1_status_uapi s0, s1;

	*rate_out = 0.0;
	*pf_out = 0;
	*cpuid_out = 0;
	*vmm_out = 0;

	if (!read_r1_status(&s0) || !s0.active)
		return;
	uint64_t t0 = now_ns();
	sleep(2);
	uint64_t dt = now_ns() - t0;
	if (!read_r1_status(&s1))
		return;

	/* Subtract the 1 VMMCALL used by read_r1_status(&s1) itself */
	uint64_t d_tot = (s1.total_vmexits > s0.total_vmexits) ? (s1.total_vmexits - s0.total_vmexits) : 0;
	uint64_t d_vmm = (s1.vmexit_vmmcall > s0.vmexit_vmmcall) ? (s1.vmexit_vmmcall - s0.vmexit_vmmcall) : 0;
	if (d_tot >= d_vmm && d_vmm > 0)
		d_tot -= d_vmm;

	*rate_out  = (double)d_tot / ((double)dt / 1e9);
	*pf_out    = s1.vmexit_pf - s0.vmexit_pf;
	*cpuid_out = s1.vmexit_cpuid - s0.vmexit_cpuid;
	*vmm_out   = d_vmm;
}

int main(int argc, char **argv)
{
	const char *label = (argc >= 2) ? argv[1] : "run";
	int ncpus = (int)sysconf(_SC_NPROCESSORS_ONLN);
	if (ncpus < 1) ncpus = 1;

	double sys_ns = bench_syscall_ns();

	uint64_t pf_vmexit_tot = 0, pf_vmexit_pf = 0;
	double pf_kops = bench_pagefault_kops(&pf_vmexit_tot, &pf_vmexit_pf);

	double cpu_mops = bench_cpu_mops(ncpus);
	double pipe_kops = bench_pipe_kops(ncpus >= 2 ? ncpus / 2 : 1);
	double fork_ops = bench_fork_ops();

	/* Measure idle VMEXIT rate AFTER active benchmarks so sleep(2) doesn't cool CPU P-states! */
	double idle_rate = 0.0;
	uint64_t idle_pf = 0, idle_cpuid = 0, idle_vmm = 0;
	bench_idle_vmexits(&idle_rate, &idle_pf, &idle_cpuid, &idle_vmm);

	printf("BENCH_JSON {\"label\":\"%s\",\"cpus\":%d,\"idle_vmexit_per_s\":%.2f,"
	       "\"idle_vmexit_pf\":%llu,\"idle_vmexit_cpuid\":%llu,"
	       "\"syscall_ns\":%.2f,\"pagefault_kops\":%.2f,"
	       "\"pf_stress_vmexit_total\":%llu,\"pf_stress_vmexit_pf\":%llu,"
	       "\"cpu_mops\":%.2f,\"pipe_kops\":%.2f,\"fork_ops_s\":%.2f}\n",
	       label, ncpus, idle_rate,
	       (unsigned long long)idle_pf, (unsigned long long)idle_cpuid,
	       sys_ns, pf_kops,
	       (unsigned long long)pf_vmexit_tot, (unsigned long long)pf_vmexit_pf,
	       cpu_mops, pipe_kops, fork_ops);
	return 0;
}
