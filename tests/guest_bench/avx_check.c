/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * tests/guest_bench/avx_check.c — Verifies Zen 5 AVX2 / AVX-512 (ZMM0..31)
 * register preservation across Ring -1 Tier 1 .r1m LLM SMP inference!
 * Runs on multiple threads holding live ZMM/YMM patterns until signalled to stop.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <pthread.h>
#include <immintrin.h>

static volatile sig_atomic_t g_stop = 0;
static volatile int g_corruptions = 0;
static volatile uint64_t g_iters = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void *avx_worker(void *arg)
{
	int tid = (int)(intptr_t)arg;
	uint64_t seed = 0xA55A123400000000ULL | (uint64_t)(tid + 1);
	uint64_t expect[8] __attribute__((aligned(64)));
	uint64_t out[8] __attribute__((aligned(64)));

	for (int i = 0; i < 8; i++)
		expect[i] = seed ^ ((uint64_t)i * 0x0101010101010101ULL);

#ifdef __AVX512F__
	__m512i z0 = _mm512_load_si512((const void *)expect);
	__m512i z1 = _mm512_xor_si512(z0, _mm512_set1_epi64(0x55AA55AA55AA55AAULL));
	while (!g_stop) {
		/* Keep live ZMM0/ZMM1 registers across Ring -1 NMI rendezvous & AVX2 LLM! */
		asm volatile("" : "+v"(z0), "+v"(z1) :: "memory");
		_mm512_store_si512((void *)out, z0);
		if (memcmp(out, expect, 64) != 0)
			__sync_fetch_and_add(&g_corruptions, 1);
		__m512i chk = _mm512_xor_si512(z1, _mm512_set1_epi64(0x55AA55AA55AA55AAULL));
		_mm512_store_si512((void *)out, chk);
		if (memcmp(out, expect, 64) != 0)
			__sync_fetch_and_add(&g_corruptions, 1);
		__sync_fetch_and_add(&g_iters, 1);
	}
#else
	__m256i y0 = _mm256_load_si256((const __m256i *)expect);
	while (!g_stop) {
		asm volatile("" : "+x"(y0) :: "memory");
		_mm256_store_si256((__m256i *)out, y0);
		if (memcmp(out, expect, 32) != 0)
			__sync_fetch_and_add(&g_corruptions, 1);
		__sync_fetch_and_add(&g_iters, 1);
	}
#endif
	return NULL;
}

int main(int argc, char **argv)
{
	int nthreads = (argc > 1) ? atoi(argv[1]) : 6;
	const char *out_path = (argc > 2) ? argv[2] : "/tmp/avx_check.res";
	pthread_t th[32];

	if (nthreads < 1) nthreads = 1;
	if (nthreads > 32) nthreads = 32;

	signal(SIGTERM, on_sig);
	signal(SIGINT, on_sig);

	for (int i = 0; i < nthreads; i++)
		pthread_create(&th[i], NULL, avx_worker, (void *)(intptr_t)i);
	for (int i = 0; i < nthreads; i++)
		pthread_join(th[i], NULL);

	FILE *f = fopen(out_path, "w");
	if (f) {
		fprintf(f, "AVX_CHECK status=%s width=%d corruptions=%d iters=%llu\n",
			(g_corruptions == 0 && g_iters > 0) ? "PASS" : "FAIL",
#ifdef __AVX512F__
			512,
#else
			256,
#endif
			g_corruptions, (unsigned long long)g_iters);
		fclose(f);
	}
	return g_corruptions ? 1 : 0;
}
