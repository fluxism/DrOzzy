/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * common/r1_llm_engine.c — Hardened Freestanding AVX2 + FMA + F16C .r1m LLM Engine.
 * Ported from upstream 04-ring1-kernel-surgeon/hv/llm_engine.c with strict
 * header/bounds validation, overflow protection, dynamic arena sizing, and
 * safe bounded BPE merge probing. Zero libc, zero libm.
 */
#include "r1_llm_engine.h"

#if defined(__KERNEL__) || !__STDC_HOSTED__
#define _MM_MALLOC_H_INCLUDED
#define __MM_MALLOC_H
#endif
#include <immintrin.h>

typedef struct __attribute__((packed)) {
	u16 d;
	u16 dmin;
	u8  scales[12];
	u8  qs[128];
} r1_block_q4k_t;

typedef struct __attribute__((packed)) {
	u8  ql[128];
	u8  qh[64];
	s8  scales[16];
	u16 d;
} r1_block_q6k_t;

R1_STATIC_ASSERT(sizeof(r1_block_q4k_t) == 144, "BlockQ4K must be 144 bytes");
R1_STATIC_ASSERT(sizeof(r1_block_q6k_t) == 210, "BlockQ6K must be 210 bytes");

#define R1_PREFILL_B 16

/* ============================================================================
 * Freestanding Math (zero libm)
 * ============================================================================ */
static inline float fp16_to_fp32(u16 h)
{
	return _cvtsh_ss(h);
}

static inline float r1_sqrtf(float x)
{
	__m128 v = _mm_set_ss(x);

	return _mm_cvtss_f32(_mm_sqrt_ss(v));
}

static float r1_expf(float x)
{
	const double inv_ln2 = 1.4426950408889634;
	const double ln2 = 0.6931471805599453;
	int k;
	double r, p;
	union { double d; u64 u; } scale;

	if (x < -88.0f)
		return 0.0f;
	if (x > 88.0f)
		x = 88.0f;
	k = (int)(x * inv_ln2 + (x >= 0.0f ? 0.5 : -0.5));
	r = (double)x - (double)k * ln2;
	p = 1.0 + r * (1.0 + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 +
		r * (1.0 / 120.0 + r * (1.0 / 720.0))))));
	scale.u = (u64)(k + 1023) << 52;
	return (float)(p * scale.d);
}

static void r1_sincos_d(double x, float *s_out, float *c_out)
{
	const double two_pi  = 6.28318530717958647692;
	const double pi      = 3.14159265358979323846;
	const double half_pi = 1.57079632679489661923;
	double q = (double)(s64)(x / two_pi + (x >= 0.0 ? 0.5 : -0.5));
	double sign_c = 1.0;
	double x2, s, c;

	x -= q * two_pi;
	if (x > pi)
		x -= two_pi;
	if (x < -pi)
		x += two_pi;
	if (x > half_pi) {
		x = pi - x;
		sign_c = -1.0;
	} else if (x < -half_pi) {
		x = -pi - x;
		sign_c = -1.0;
	}
	x2 = x * x;
	s = x * (1.0 - x2 * (1.0 / 6.0 - x2 * (1.0 / 120.0 - x2 * (1.0 / 5040.0 - x2 * (1.0 / 362880.0)))));
	c = 1.0 - x2 * (0.5 - x2 * (1.0 / 24.0 - x2 * (1.0 / 720.0 - x2 * (1.0 / 40320.0 - x2 * (1.0 / 3628800.0)))));
	*s_out = (float)s;
	*c_out = (float)(c * sign_c);
}

static double r1_log_d(double x)
{
	union { double d; u64 u; } v;
	int e;
	double m, y, y2, ln_m;

	v.d = x;
	e = (int)((v.u >> 52) & 0x7FFU) - 1023;
	v.u = (v.u & 0x000FFFFFFFFFFFFFULL) | (1023ULL << 52);
	m = v.d;
	y = (m - 1.0) / (m + 1.0);
	y2 = y * y;
	ln_m = 2.0 * y * (1.0 + y2 * (1.0 / 3.0 + y2 * (1.0 / 5.0 +
		y2 * (1.0 / 7.0 + y2 * (1.0 / 9.0 + y2 * (1.0 / 11.0))))));
	return ln_m + (double)e * 0.6931471805599453;
}

static double r1_pow_d(double base, double exp_val)
{
	double lx = exp_val * r1_log_d(base);
	const double inv_ln2 = 1.4426950408889634;
	const double ln2     = 0.6931471805599453;
	int k = (int)(lx * inv_ln2 + (lx >= 0.0 ? 0.5 : -0.5));
	double r = lx - (double)k * ln2;
	double p = 1.0 + r * (1.0 + r * (0.5 + r * (1.0 / 6.0 + r * (1.0 / 24.0 +
		r * (1.0 / 120.0 + r * (1.0 / 720.0))))));
	union { double d; u64 u; } sc;

	sc.u = (u64)(k + 1023) << 52;
	return p * sc.d;
}

/* ============================================================================
 * AVX2 + FMA + F16C Quantized Dot Products (Q4_K, Q6_K, F32)
 * ============================================================================ */
static inline float hsum256_ps(__m256 v)
{
	__m128 lo = _mm256_castps256_ps128(v);
	__m128 hi = _mm256_extractf128_ps(v, 1);
	__m128 s  = _mm_add_ps(lo, hi);

	s = _mm_hadd_ps(s, s);
	s = _mm_hadd_ps(s, s);
	return _mm_cvtss_f32(s);
}

static inline void get_scale_min_k4(int j, const u8 *q, u8 *d, u8 *m)
{
	if (j < 4) {
		*d = q[j] & 63U;
		*m = q[j + 4] & 63U;
	} else {
		*d = (u8)((q[j + 4] & 0xFU) | ((q[j - 4] >> 6) << 4));
		*m = (u8)((q[j + 4] >> 4)   | ((q[j]     >> 6) << 4));
	}
}

static float dot_f32_f32(const float *row, const float *x, int cols)
{
	__m256 acc = _mm256_setzero_ps();
	int i;

	for (i = 0; i < cols; i += 8)
		acc = _mm256_fmadd_ps(_mm256_loadu_ps(row + i), _mm256_loadu_ps(x + i), acc);
	return hsum256_ps(acc);
}

static float dot_q4_K_f32(const r1_block_q4k_t *row, const float *x, int cols)
{
	const int nb = cols >> 8;
	float sum = 0.0f;
	const __m128i mask_lo = _mm_set1_epi8(0x0F);
	int i;

	for (i = 0; i < nb; i++) {
		const float d   = fp16_to_fp32(row[i].d);
		const float min = fp16_to_fp32(row[i].dmin);
		const u8 *q = row[i].qs;
		const float *xp = x + (i << 8);
		int is = 0, j;

		for (j = 0; j < 256; j += 64) {
			u8 sc1, m1, sc2, m2;
			float d1, dm1, d2, dm2;
			__m256 aq1 = _mm256_setzero_ps(), ax1 = _mm256_setzero_ps();
			__m256 aq2 = _mm256_setzero_ps(), ax2 = _mm256_setzero_ps();
			int l;

			get_scale_min_k4(is + 0, row[i].scales, &sc1, &m1);
			get_scale_min_k4(is + 1, row[i].scales, &sc2, &m2);
			d1 = d * (float)sc1;
			dm1 = min * (float)m1;
			d2 = d * (float)sc2;
			dm2 = min * (float)m2;

			for (l = 0; l < 32; l += 8) {
				__m128i qb  = _mm_loadl_epi64((const __m128i *)(q + l));
				__m128i qlo = _mm_and_si128(qb, mask_lo);
				__m128i qhi = _mm_and_si128(_mm_srli_epi16(qb, 4), mask_lo);

				__m256 f_lo = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(qlo));
				__m256 f_hi = _mm256_cvtepi32_ps(_mm256_cvtepu8_epi32(qhi));
				__m256 x_lo = _mm256_loadu_ps(xp + l);
				__m256 x_hi = _mm256_loadu_ps(xp + 32 + l);

				aq1 = _mm256_fmadd_ps(f_lo, x_lo, aq1);
				ax1 = _mm256_add_ps(x_lo, ax1);
				aq2 = _mm256_fmadd_ps(f_hi, x_hi, aq2);
				ax2 = _mm256_add_ps(x_hi, ax2);
			}

			sum += d1 * hsum256_ps(aq1) - dm1 * hsum256_ps(ax1)
			     + d2 * hsum256_ps(aq2) - dm2 * hsum256_ps(ax2);

			q  += 32;
			xp += 64;
			is += 2;
		}
	}
	return sum;
}

static float dot_q6_K_f32(const r1_block_q6k_t *row, const float *x, int cols)
{
	const int nb = cols >> 8;
	float sum = 0.0f;
	const __m128i m_0f = _mm_set1_epi8(0x0F);
	const __m128i m_03 = _mm_set1_epi8(0x03);
	const __m256i v_32 = _mm256_set1_epi32(32);
	int i;

	for (i = 0; i < nb; i++) {
		const float d = fp16_to_fp32(row[i].d);
		const u8 *ql = row[i].ql;
		const u8 *qh = row[i].qh;
		const s8 *sc = row[i].scales;
		const float *xp = x + (i << 8);
		float bsum = 0.0f;
		int n;

		for (n = 0; n < 256; n += 128) {
			int half;

			for (half = 0; half < 2; half++) {
				const int loff = half * 16;
				__m256 a1 = _mm256_setzero_ps(), a2 = _mm256_setzero_ps();
				__m256 a3 = _mm256_setzero_ps(), a4 = _mm256_setzero_ps();
				int k;

				for (k = 0; k < 16; k += 8) {
					int l = loff + k;
					__m128i ql0 = _mm_loadl_epi64((const __m128i *)(ql + l));
					__m128i ql1 = _mm_loadl_epi64((const __m128i *)(ql + l + 32));
					__m128i qhb = _mm_loadl_epi64((const __m128i *)(qh + l));

					__m128i h1 = _mm_slli_epi16(_mm_and_si128(qhb, m_03), 4);
					__m128i h2 = _mm_slli_epi16(_mm_and_si128(_mm_srli_epi16(qhb, 2), m_03), 4);
					__m128i h3 = _mm_slli_epi16(_mm_and_si128(_mm_srli_epi16(qhb, 4), m_03), 4);
					__m128i h4 = _mm_slli_epi16(_mm_and_si128(_mm_srli_epi16(qhb, 6), m_03), 4);

					__m128i q1b = _mm_or_si128(_mm_and_si128(ql0, m_0f), h1);
					__m128i q2b = _mm_or_si128(_mm_and_si128(ql1, m_0f), h2);
					__m128i q3b = _mm_or_si128(_mm_and_si128(_mm_srli_epi16(ql0, 4), m_0f), h3);
					__m128i q4b = _mm_or_si128(_mm_and_si128(_mm_srli_epi16(ql1, 4), m_0f), h4);

					__m256 f1 = _mm256_cvtepi32_ps(_mm256_sub_epi32(_mm256_cvtepu8_epi32(q1b), v_32));
					__m256 f2 = _mm256_cvtepi32_ps(_mm256_sub_epi32(_mm256_cvtepu8_epi32(q2b), v_32));
					__m256 f3 = _mm256_cvtepi32_ps(_mm256_sub_epi32(_mm256_cvtepu8_epi32(q3b), v_32));
					__m256 f4 = _mm256_cvtepi32_ps(_mm256_sub_epi32(_mm256_cvtepu8_epi32(q4b), v_32));

					a1 = _mm256_fmadd_ps(f1, _mm256_loadu_ps(xp + l +  0), a1);
					a2 = _mm256_fmadd_ps(f2, _mm256_loadu_ps(xp + l + 32), a2);
					a3 = _mm256_fmadd_ps(f3, _mm256_loadu_ps(xp + l + 64), a3);
					a4 = _mm256_fmadd_ps(f4, _mm256_loadu_ps(xp + l + 96), a4);
				}

				bsum += (float)sc[half + 0] * hsum256_ps(a1)
				      + (float)sc[half + 2] * hsum256_ps(a2)
				      + (float)sc[half + 4] * hsum256_ps(a3)
				      + (float)sc[half + 6] * hsum256_ps(a4);
			}
			xp += 128;
			ql += 64;
			qh += 32;
			sc += 8;
		}
		sum += d * bsum;
	}
	return sum;
}

static void dequant_row_q4k(const r1_block_q4k_t *row, float *dst, int cols)
{
	const int nb = cols >> 8;
	int i;

	for (i = 0; i < nb; i++) {
		const float d   = fp16_to_fp32(row[i].d);
		const float min = fp16_to_fp32(row[i].dmin);
		const u8 *q = row[i].qs;
		int is = 0, j;

		for (j = 0; j < 256; j += 64) {
			u8 sc, m;
			float d1, m1, d2, m2;
			int l;

			get_scale_min_k4(is + 0, row[i].scales, &sc, &m);
			d1 = d * (float)sc;
			m1 = min * (float)m;
			get_scale_min_k4(is + 1, row[i].scales, &sc, &m);
			d2 = d * (float)sc;
			m2 = min * (float)m;
			for (l = 0; l < 32; l++)
				dst[l] = d1 * (float)(q[l] & 0xFU) - m1;
			for (l = 0; l < 32; l++)
				dst[l + 32] = d2 * (float)(q[l] >> 4) - m2;
			dst += 64;
			q   += 32;
			is  += 2;
		}
	}
}

static void dequant_row_q6k(const r1_block_q6k_t *row, float *dst, int cols)
{
	const int nb = cols >> 8;
	int i;

	for (i = 0; i < nb; i++) {
		const float d = fp16_to_fp32(row[i].d);
		const u8 *ql = row[i].ql;
		const u8 *qh = row[i].qh;
		const s8 *sc = row[i].scales;
		int n;

		for (n = 0; n < 256; n += 128) {
			int l;

			for (l = 0; l < 32; l++) {
				int is = l >> 4;
				s8 q1 = (s8)((ql[l +  0] & 0xFU) | (((qh[l] >> 0) & 3U) << 4)) - 32;
				s8 q2 = (s8)((ql[l + 32] & 0xFU) | (((qh[l] >> 2) & 3U) << 4)) - 32;
				s8 q3 = (s8)((ql[l +  0]  >> 4)  | (((qh[l] >> 4) & 3U) << 4)) - 32;
				s8 q4 = (s8)((ql[l + 32]  >> 4)  | (((qh[l] >> 6) & 3U) << 4)) - 32;

				dst[l +  0] = d * (float)sc[is + 0] * (float)q1;
				dst[l + 32] = d * (float)sc[is + 2] * (float)q2;
				dst[l + 64] = d * (float)sc[is + 4] * (float)q3;
				dst[l + 96] = d * (float)sc[is + 6] * (float)q4;
			}
			dst += 128;
			ql  += 64;
			qh  += 32;
			sc  += 8;
		}
	}
}

static void embed_lookup(const r1_llm_state_t *st, u32 token, float *dst)
{
	const int dim = (int)st->hdr->dim;
	const r1m_tensor_desc_t *td = &st->tdescs[0];
	const u8 *base = st->model_base + td->offset;

	if (token >= st->hdr->vocab_size)
		token = 0;

	if (td->dtype == R1M_DTYPE_Q4K) {
		size_t rb = (size_t)(dim >> 8) * sizeof(r1_block_q4k_t);
		dequant_row_q4k((const r1_block_q4k_t *)(base + (size_t)token * rb), dst, dim);
	} else if (td->dtype == R1M_DTYPE_Q6K) {
		size_t rb = (size_t)(dim >> 8) * sizeof(r1_block_q6k_t);
		dequant_row_q6k((const r1_block_q6k_t *)(base + (size_t)token * rb), dst, dim);
	} else {
		r1_memcpy(dst, base + (size_t)token * (size_t)dim * sizeof(float),
			  (size_t)dim * sizeof(float));
	}
}

typedef struct {
	const u8    *w_base;
	u32          dtype;
	const float *X;
	float       *Out;
	int          B;
	int          rows;
	int          cols;
} r1_matmul_batch_job_t;

static void matmul_batch_worker(int tid, int nthreads, void *arg)
{
	const r1_matmul_batch_job_t *job = (const r1_matmul_batch_job_t *)arg;
	const int r0 = (job->rows * tid) / nthreads;
	const int r1 = (job->rows * (tid + 1)) / nthreads;
	const int cols = job->cols;
	const int rows = job->rows;
	const int B = job->B;
	const int nb = cols >> 8;
	float wbuf[256] __attribute__((aligned(32)));
	size_t row_bytes;
	int r;

	if (job->dtype == R1M_DTYPE_F32)
		row_bytes = (size_t)cols * sizeof(float);
	else if (job->dtype == R1M_DTYPE_Q4K)
		row_bytes = (size_t)nb * sizeof(r1_block_q4k_t);
	else
		row_bytes = (size_t)nb * sizeof(r1_block_q6k_t);

	for (r = r0; r < r1; r++) {
		const u8 *row_ptr = job->w_base + (size_t)r * row_bytes;
		__m256 acc[R1_PREFILL_B];
		int b, blk;

		for (b = 0; b < B; b++)
			acc[b] = _mm256_setzero_ps();

		if (job->dtype == R1M_DTYPE_F32) {
			const float *frow = (const float *)row_ptr;
			for (b = 0; b < B; b++)
				job->Out[(size_t)b * rows + r] =
					dot_f32_f32(frow, job->X + (size_t)b * cols, cols);
			continue;
		}

		for (blk = 0; blk < nb; blk++) {
			int col_off = blk << 8;

			if (job->dtype == R1M_DTYPE_Q4K)
				dequant_row_q4k(((const r1_block_q4k_t *)row_ptr) + blk, wbuf, 256);
			else
				dequant_row_q6k(((const r1_block_q6k_t *)row_ptr) + blk, wbuf, 256);

			for (b = 0; b < B; b++) {
				const float *xb = job->X + (size_t)b * cols + col_off;
				__m256 a = acc[b];
				int k;

				for (k = 0; k < 256; k += 8)
					a = _mm256_fmadd_ps(_mm256_load_ps(wbuf + k),
							    _mm256_loadu_ps(xb + k), a);
				acc[b] = a;
			}
		}
		for (b = 0; b < B; b++)
			job->Out[(size_t)b * rows + r] = hsum256_ps(acc[b]);
	}
}

static void matmul_batch_run(const r1_llm_state_t *st, int tensor_idx,
			     const float *X, float *Out, int B, int rows, int cols)
{
	r1_matmul_batch_job_t job = {
		.w_base = st->model_base + st->tdescs[tensor_idx].offset,
		.dtype  = st->tdescs[tensor_idx].dtype,
		.X      = X,
		.Out    = Out,
		.B      = B,
		.rows   = rows,
		.cols   = cols,
	};

	if (st->dispatch)
		st->dispatch(matmul_batch_worker, &job);
	else
		matmul_batch_worker(0, 1, &job);
}

typedef struct {
	const u8    *w_base;
	u32          dtype;
	const float *x;
	float       *out;
	int          rows;
	int          cols;
} r1_matmul_job_t;

static void matmul_worker(int tid, int nthreads, void *arg)
{
	const r1_matmul_job_t *job = (const r1_matmul_job_t *)arg;
	int r0 = (job->rows * tid) / nthreads;
	int r1 = (job->rows * (tid + 1)) / nthreads;
	int nb = job->cols >> 8;
	int r;

	if (job->dtype == R1M_DTYPE_Q4K) {
		size_t row_bytes = (size_t)nb * sizeof(r1_block_q4k_t);
		for (r = r0; r < r1; r++) {
			const r1_block_q4k_t *blk =
				(const r1_block_q4k_t *)(job->w_base + (size_t)r * row_bytes);
			job->out[r] = dot_q4_K_f32(blk, job->x, job->cols);
		}
	} else if (job->dtype == R1M_DTYPE_Q6K) {
		size_t row_bytes = (size_t)nb * sizeof(r1_block_q6k_t);
		for (r = r0; r < r1; r++) {
			const r1_block_q6k_t *blk =
				(const r1_block_q6k_t *)(job->w_base + (size_t)r * row_bytes);
			job->out[r] = dot_q6_K_f32(blk, job->x, job->cols);
		}
	} else if (job->dtype == R1M_DTYPE_F32) {
		size_t row_bytes = (size_t)job->cols * sizeof(float);
		for (r = r0; r < r1; r++) {
			const float *row = (const float *)(job->w_base + (size_t)r * row_bytes);
			job->out[r] = dot_f32_f32(row, job->x, job->cols);
		}
	}
}

static void matmul_run(const r1_llm_state_t *st, int tensor_idx,
		       const float *x, float *out, int rows, int cols)
{
	r1_matmul_job_t job = {
		.w_base = st->model_base + st->tdescs[tensor_idx].offset,
		.dtype  = st->tdescs[tensor_idx].dtype,
		.x      = x,
		.out    = out,
		.rows   = rows,
		.cols   = cols,
	};

	if (st->dispatch)
		st->dispatch(matmul_worker, &job);
	else
		matmul_worker(0, 1, &job);
}

static void rmsnorm(float *out, const float *x, const float *w, int n, float eps)
{
	__m256 acc = _mm256_setzero_ps();
	float ss, inv;
	__m256 vinv;
	int i;

	for (i = 0; i < n; i += 8) {
		__m256 vx = _mm256_loadu_ps(x + i);
		acc = _mm256_fmadd_ps(vx, vx, acc);
	}
	ss = hsum256_ps(acc) / (float)n + eps;
	inv = 1.0f / r1_sqrtf(ss);
	vinv = _mm256_set1_ps(inv);
	for (i = 0; i < n; i += 8) {
		__m256 vx = _mm256_loadu_ps(x + i);
		__m256 vw = _mm256_loadu_ps(w + i);
		_mm256_storeu_ps(out + i, _mm256_mul_ps(_mm256_mul_ps(vx, vinv), vw));
	}
}

/* ============================================================================
 * Strict Header & Bounds Validation
 * ============================================================================ */
static bool check_range(u64 off, u64 len, u64 total)
{
	if (off > total)
		return false;
	if (len > total - off)
		return false;
	return true;
}

static u64 compute_arena_bytes(const r1m_header_t *h)
{
	u64 kv_dim = (u64)h->n_kv_heads * h->head_dim;
	u64 floats = 0;

	floats += (u64)h->n_layers * R1M_MAX_SEQ * kv_dim * 2ULL; /* k_cache + v_cache */
	floats += (u64)R1M_MAX_SEQ * (h->head_dim / 2U) * 2ULL;   /* rope_cos + rope_sin */
	floats += (u64)h->dim * 4ULL + kv_dim * 2ULL + (u64)h->ffn_dim * 2ULL;
	floats += (u64)h->n_heads * R1M_MAX_SEQ + (u64)h->vocab_size;
	floats += (u64)R1_PREFILL_B * ((u64)h->dim * 4ULL + kv_dim * 2ULL + (u64)h->ffn_dim * 2ULL);
	floats += (u64)R1M_MAX_SEQ; /* prompt_ids scratch (u32[R1M_MAX_SEQ]) */

	/* Add generous 64-byte alignment slack across 23 sub-buffers + page align */
	return ((floats * sizeof(float)) + 4096ULL + 4095ULL) & ~4095ULL;
}

static u64 expected_tensor_bytes(u32 dtype, u64 rows, u64 cols)
{
	if (dtype == R1M_DTYPE_F32)
		return rows * cols * sizeof(float);
	if (dtype == R1M_DTYPE_Q4K)
		return rows * (cols >> 8) * sizeof(r1_block_q4k_t);
	if (dtype == R1M_DTYPE_Q6K)
		return rows * (cols >> 8) * sizeof(r1_block_q6k_t);
	return 0;
}

bool r1_llm_validate_header(const void *model_base, u64 model_bytes,
			    u64 *required_arena_bytes_out)
{
	const u8 *base = (const u8 *)model_base;
	const r1m_header_t *h;
	const r1m_tensor_desc_t *td;
	const u32 *voffs;
	const u16 *vlens;
	u32 i, expected_tensors, kv_dim;
	u64 arena_need;

	if (!base || model_bytes < 4096ULL)
		return false;
	h = (const r1m_header_t *)base;
	if (r1_memcmp(h->magic, R1M_MAGIC, 8) != 0)
		return false;

	/* Dimension sanity checks */
	if (h->dim < 256 || h->dim > 16384 || (h->dim % 256) != 0)
		return false;
	if (h->ffn_dim < 256 || h->ffn_dim > 65536 || (h->ffn_dim % 256) != 0)
		return false;
	if (h->n_layers == 0 || h->n_layers > 128)
		return false;
	if (h->n_heads == 0 || h->n_kv_heads == 0 || h->head_dim == 0)
		return false;
	if (h->head_dim > 128 || (h->head_dim % 8) != 0)
		return false;
	if ((h->n_heads % h->n_kv_heads) != 0)
		return false;
	if (h->n_heads * h->head_dim != h->dim)
		return false;
	if (h->vocab_size < 256 || h->vocab_size > 262144)
		return false;
	if (h->merge_ht_cap == 0 || (h->merge_ht_cap & (h->merge_ht_cap - 1U)) != 0)
		return false;
	if (h->total_used < 4096ULL || h->total_used > model_bytes)
		return false;

	expected_tensors = 3U + h->n_layers * 9U;
	if (h->n_tensors != expected_tensors)
		return false;

	if (!check_range(h->tdesc_off, (u64)h->n_tensors * sizeof(r1m_tensor_desc_t), model_bytes))
		return false;
	if (!check_range(h->b2t_off, 256ULL * sizeof(u32), model_bytes))
		return false;
	if (!check_range(h->voffs_off, (u64)h->vocab_size * sizeof(u32), model_bytes))
		return false;
	if (!check_range(h->vlens_off, (u64)h->vocab_size * sizeof(u16), model_bytes))
		return false;
	if (!check_range(h->vpool_off, h->vpool_size, model_bytes))
		return false;
	if (!check_range(h->merge_ht_off, (u64)h->merge_ht_cap * sizeof(r1m_merge_slot_t), model_bytes))
		return false;

	/* Verify vocab pool bounds */
	voffs = (const u32 *)(base + h->voffs_off);
	vlens = (const u16 *)(base + h->vlens_off);
	for (i = 0; i < h->vocab_size; i++) {
		if (!check_range(voffs[i], vlens[i], h->vpool_size))
			return false;
	}

	/* Verify every tensor descriptor offset, dtype, and minimum payload bytes */
	td = (const r1m_tensor_desc_t *)(base + h->tdesc_off);
	kv_dim = h->n_kv_heads * h->head_dim;

	for (i = 0; i < h->n_tensors; i++) {
		u64 min_bytes = 0;

		if (td[i].dtype > R1M_DTYPE_Q6K)
			return false;
		if (!check_range(td[i].offset, td[i].nbytes, model_bytes))
			return false;

		if (i == 0) {
			min_bytes = expected_tensor_bytes(td[i].dtype, h->vocab_size, h->dim);
		} else if (i == 1) {
			if (td[i].dtype != R1M_DTYPE_F32)
				return false;
			min_bytes = (u64)h->dim * sizeof(float);
		} else if (i == 2) {
			min_bytes = expected_tensor_bytes(td[i].dtype, h->vocab_size, h->dim);
		} else {
			u32 sub = (i - 3U) % 9U;
			if (sub == 0 || sub == 5) {
				if (td[i].dtype != R1M_DTYPE_F32)
					return false;
				min_bytes = (u64)h->dim * sizeof(float);
			} else if (sub == 1 || sub == 4) {
				min_bytes = expected_tensor_bytes(td[i].dtype, h->dim, h->dim);
			} else if (sub == 2 || sub == 3) {
				min_bytes = expected_tensor_bytes(td[i].dtype, kv_dim, h->dim);
			} else if (sub == 6 || sub == 7) {
				min_bytes = expected_tensor_bytes(td[i].dtype, h->ffn_dim, h->dim);
			} else {
				min_bytes = expected_tensor_bytes(td[i].dtype, h->dim, h->ffn_dim);
			}
		}
		if (min_bytes == 0 || (u64)td[i].nbytes < min_bytes)
			return false;
	}

	arena_need = compute_arena_bytes(h);
	if (required_arena_bytes_out)
		*required_arena_bytes_out = arena_need;
	return true;
}

bool r1_llm_init(r1_llm_state_t *st, const void *model_base, u64 model_bytes,
		 void *arena, u64 arena_bytes, r1_parallel_dispatch_t dispatch)
{
	u64 required_arena = 0;
	const r1m_header_t *h;
	u8 *ptr;
	u32 kv_dim;
	int half, i, pos;
	double inv_freqs[64];

	if (!st || !arena)
		return false;
	r1_memset(st, 0, sizeof(*st));

	if (!r1_llm_validate_header(model_base, model_bytes, &required_arena))
		return false;
	if (arena_bytes < required_arena)
		return false;

	h = (const r1m_header_t *)model_base;
	st->model_base  = (const u8 *)model_base;
	st->model_bytes = model_bytes;
	st->arena_bytes = arena_bytes;
	st->hdr         = h;
	st->tdescs      = (const r1m_tensor_desc_t *)(st->model_base + h->tdesc_off);
	st->byte_to_tok = (const u32 *)(st->model_base + h->b2t_off);
	st->vocab_offs  = (const u32 *)(st->model_base + h->voffs_off);
	st->vocab_lens  = (const u16 *)(st->model_base + h->vlens_off);
	st->vocab_pool  = (const u8 *)(st->model_base + h->vpool_off);
	st->merge_ht    = (const r1m_merge_slot_t *)(st->model_base + h->merge_ht_off);
	st->dispatch    = dispatch;

	ptr = (u8 *)arena;
#define ALLOC_F32(dst, count) do { \
		ptr = (u8 *)(((uintptr_t)ptr + 63ULL) & ~63ULL); \
		(dst) = (float *)ptr; \
		ptr += (size_t)(count) * sizeof(float); \
	} while (0)

	kv_dim = h->n_kv_heads * h->head_dim;
	ALLOC_F32(st->k_cache,  (size_t)h->n_layers * R1M_MAX_SEQ * kv_dim);
	ALLOC_F32(st->v_cache,  (size_t)h->n_layers * R1M_MAX_SEQ * kv_dim);
	ALLOC_F32(st->rope_cos, (size_t)R1M_MAX_SEQ * (h->head_dim / 2U));
	ALLOC_F32(st->rope_sin, (size_t)R1M_MAX_SEQ * (h->head_dim / 2U));
	ALLOC_F32(st->x,        h->dim);
	ALLOC_F32(st->xb,       h->dim);
	ALLOC_F32(st->xb2,      h->dim);
	ALLOC_F32(st->q,        h->dim);
	ALLOC_F32(st->k,        kv_dim);
	ALLOC_F32(st->v,        kv_dim);
	ALLOC_F32(st->hb,       h->ffn_dim);
	ALLOC_F32(st->hb2,      h->ffn_dim);
	ALLOC_F32(st->att,      (size_t)h->n_heads * R1M_MAX_SEQ);
	ALLOC_F32(st->logits,   h->vocab_size);
	ALLOC_F32(st->bx,       (size_t)R1_PREFILL_B * h->dim);
	ALLOC_F32(st->bxb,      (size_t)R1_PREFILL_B * h->dim);
	ALLOC_F32(st->bxb2,     (size_t)R1_PREFILL_B * h->dim);
	ALLOC_F32(st->bq,       (size_t)R1_PREFILL_B * h->dim);
	ALLOC_F32(st->bk,       (size_t)R1_PREFILL_B * kv_dim);
	ALLOC_F32(st->bv,       (size_t)R1_PREFILL_B * kv_dim);
	ALLOC_F32(st->bhb,      (size_t)R1_PREFILL_B * h->ffn_dim);
	ALLOC_F32(st->bhb2,     (size_t)R1_PREFILL_B * h->ffn_dim);
	ptr = (u8 *)(((uintptr_t)ptr + 63ULL) & ~63ULL);
	st->prompt_ids = (u32 *)ptr;
	ptr += (size_t)R1M_MAX_SEQ * sizeof(u32);
#undef ALLOC_F32

	if ((u64)(ptr - (u8 *)arena) > arena_bytes)
		return false;

	half = (int)(h->head_dim / 2U);
	for (i = 0; i < half; i++)
		inv_freqs[i] = 1.0 / r1_pow_d((double)h->rope_theta, (double)(2 * i) / (double)h->head_dim);

	for (pos = 0; pos < (int)R1M_MAX_SEQ; pos++) {
		for (i = 0; i < half; i++) {
			double ang = (double)pos * inv_freqs[i];
			r1_sincos_d(ang, &st->rope_sin[pos * half + i], &st->rope_cos[pos * half + i]);
		}
	}

	st->ready = true;
	return true;
}

static void transformer_forward(r1_llm_state_t *st, u32 token, int pos, bool compute_logits)
{
	const r1m_header_t *h = st->hdr;
	const int dim     = (int)h->dim;
	const int ffn_dim = (int)h->ffn_dim;
	const int n_heads = (int)h->n_heads;
	const int n_kv    = (int)h->n_kv_heads;
	const int hd      = (int)h->head_dim;
	const int kv_dim  = n_kv * hd;
	const int kv_mul  = n_heads / n_kv;
	const int half    = hd / 2;
	const float *rcos = st->rope_cos + pos * half;
	const float *rsin = st->rope_sin + pos * half;
	const float inv_sqrt_hd = 1.0f / r1_sqrtf((float)hd);
	int l;

	embed_lookup(st, token, st->x);

	for (l = 0; l < (int)h->n_layers; l++) {
		int base_t = 3 + l * 9;
		const float *attn_norm = (const float *)(st->model_base + st->tdescs[base_t + 0].offset);
		const float *ffn_norm  = (const float *)(st->model_base + st->tdescs[base_t + 5].offset);
		size_t loff = (size_t)l * R1M_MAX_SEQ * kv_dim;
		int hi, ki, head, i;

		rmsnorm(st->xb, st->x, attn_norm, dim, h->rms_eps);
		matmul_run(st, base_t + 1, st->xb, st->q, dim,    dim);
		matmul_run(st, base_t + 2, st->xb, st->k, kv_dim, dim);
		matmul_run(st, base_t + 3, st->xb, st->v, kv_dim, dim);

		for (hi = 0; hi < n_heads; hi++) {
			float *qh = st->q + hi * hd;
			for (i = 0; i < half; i++) {
				float q0 = qh[2 * i], q1 = qh[2 * i + 1];
				qh[2 * i]     = q0 * rcos[i] - q1 * rsin[i];
				qh[2 * i + 1] = q0 * rsin[i] + q1 * rcos[i];
			}
		}
		for (ki = 0; ki < n_kv; ki++) {
			float *kh = st->k + ki * hd;
			for (i = 0; i < half; i++) {
				float k0 = kh[2 * i], k1 = kh[2 * i + 1];
				kh[2 * i]     = k0 * rcos[i] - k1 * rsin[i];
				kh[2 * i + 1] = k0 * rsin[i] + k1 * rcos[i];
			}
		}

		r1_memcpy(st->k_cache + loff + (size_t)pos * kv_dim, st->k, (size_t)kv_dim * sizeof(float));
		r1_memcpy(st->v_cache + loff + (size_t)pos * kv_dim, st->v, (size_t)kv_dim * sizeof(float));

		for (head = 0; head < n_heads; head++) {
			const float *qh = st->q + head * hd;
			float *att = st->att + head * R1M_MAX_SEQ;
			int kvh = head / kv_mul;
			float max_s = -1e30f, sum_e = 0.0f, inv_e;
			float *oh = st->xb + head * hd;
			int t;

			for (t = 0; t <= pos; t++) {
				const float *kh = st->k_cache + loff + (size_t)t * kv_dim + kvh * hd;
				__m256 acc = _mm256_setzero_ps();
				float sc;

				for (i = 0; i < hd; i += 8)
					acc = _mm256_fmadd_ps(_mm256_loadu_ps(qh + i),
							      _mm256_loadu_ps(kh + i), acc);
				sc = hsum256_ps(acc) * inv_sqrt_hd;
				att[t] = sc;
				if (sc > max_s)
					max_s = sc;
			}
			for (t = 0; t <= pos; t++) {
				float e = r1_expf(att[t] - max_s);
				att[t] = e;
				sum_e += e;
			}
			inv_e = 1.0f / sum_e;
			for (t = 0; t <= pos; t++)
				att[t] *= inv_e;

			for (i = 0; i < hd; i++)
				oh[i] = 0.0f;
			for (t = 0; t <= pos; t++) {
				const float *vh = st->v_cache + loff + (size_t)t * kv_dim + kvh * hd;
				__m256 va = _mm256_set1_ps(att[t]);
				for (i = 0; i < hd; i += 8) {
					__m256 vo = _mm256_loadu_ps(oh + i);
					vo = _mm256_fmadd_ps(va, _mm256_loadu_ps(vh + i), vo);
					_mm256_storeu_ps(oh + i, vo);
				}
			}
		}

		matmul_run(st, base_t + 4, st->xb, st->xb2, dim, dim);
		for (i = 0; i < dim; i += 8)
			_mm256_storeu_ps(st->x + i,
					 _mm256_add_ps(_mm256_loadu_ps(st->x + i),
						       _mm256_loadu_ps(st->xb2 + i)));

		rmsnorm(st->xb, st->x, ffn_norm, dim, h->rms_eps);
		matmul_run(st, base_t + 6, st->xb, st->hb,  ffn_dim, dim);
		matmul_run(st, base_t + 7, st->xb, st->hb2, ffn_dim, dim);
		for (i = 0; i < ffn_dim; i++) {
			float g = st->hb[i];
			st->hb[i] = (g / (1.0f + r1_expf(-g))) * st->hb2[i];
		}
		matmul_run(st, base_t + 8, st->hb, st->xb2, dim, ffn_dim);
		for (i = 0; i < dim; i += 8)
			_mm256_storeu_ps(st->x + i,
					 _mm256_add_ps(_mm256_loadu_ps(st->x + i),
						       _mm256_loadu_ps(st->xb2 + i)));
	}

	if (!compute_logits)
		return;

	rmsnorm(st->xb, st->x, (const float *)(st->model_base + st->tdescs[1].offset), dim, h->rms_eps);
	matmul_run(st, 2, st->xb, st->logits, (int)h->vocab_size, dim);
}

/* ============================================================================
 * Bounded Byte-Level BPE Tokenizer
 * ============================================================================ */
static bool bpe_lookup_merge(const r1_llm_state_t *st, u32 lid, u32 rid,
			     u32 *merged_out, u32 *rank_out)
{
	u32 cap = st->hdr->merge_ht_cap;
	u32 mask = cap - 1U;
	u32 idx = ((lid * 2654435761U) ^ (rid * 2246822519U)) & mask;
	u32 probe;

	for (probe = 0; probe < cap; probe++) {
		const r1m_merge_slot_t *s = &st->merge_ht[idx];

		if (s->rank == 0xFFFFFFFFU)
			return false;
		if (s->left_id == lid && s->right_id == rid) {
			*merged_out = s->merged_id;
			*rank_out   = s->rank;
			return true;
		}
		idx = (idx + 1U) & mask;
	}
	return false;
}

static int bpe_encode_chunk(const r1_llm_state_t *st, const u8 *bytes, int len,
			    u32 *out, int max_out)
{
	u32 buf[128];
	int n = 0, i, emitted = 0;

	if (len <= 0)
		return 0;
	for (i = 0; i < len && n < 128; i++)
		buf[n++] = st->byte_to_tok[bytes[i]];

	while (n >= 2) {
		u32 best_rank = 0xFFFFFFFFU, best_merged = 0;
		int best_pos = -1;

		for (i = 0; i < n - 1; i++) {
			u32 mid, rk;
			if (bpe_lookup_merge(st, buf[i], buf[i + 1], &mid, &rk)) {
				if (rk < best_rank) {
					best_rank = rk;
					best_merged = mid;
					best_pos = i;
				}
			}
		}
		if (best_pos < 0)
			break;
		buf[best_pos] = best_merged;
		for (i = best_pos + 1; i < n - 1; i++)
			buf[i] = buf[i + 1];
		n--;
	}
	for (i = 0; i < n && emitted < max_out; i++)
		out[emitted++] = buf[i];
	return emitted;
}

static inline bool is_alpha_u8(u8 c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

static inline bool is_digit_u8(u8 c)
{
	return (c >= '0' && c <= '9');
}

static int bpe_encode_text(const r1_llm_state_t *st, const char *text, u32 *out, int max_out)
{
	const u8 *s = (const u8 *)text;
	int len = (int)r1_strlen(text);
	int i = 0, total = 0;

	while (i < len && total < max_out) {
		int start = i;

		if (s[i] == '\n') {
			while (i < len && s[i] == '\n' && (i - start) < 4)
				i++;
		} else if (s[i] == ' ' && i + 1 < len && (is_alpha_u8(s[i + 1]) || s[i + 1] == '_')) {
			i++;
			while (i < len && (is_alpha_u8(s[i]) || s[i] == '_') && (i - start) < 32)
				i++;
		} else if (is_alpha_u8(s[i]) || s[i] == '_') {
			while (i < len && (is_alpha_u8(s[i]) || s[i] == '_') && (i - start) < 32)
				i++;
		} else if (is_digit_u8(s[i])) {
			i++;
		} else if (s[i] == ' ') {
			if (i + 1 < len && s[i + 1] != ' ' && s[i + 1] != '\n' && !is_digit_u8(s[i + 1])) {
				i += 2;
				while (i < len && !is_alpha_u8(s[i]) && !is_digit_u8(s[i]) &&
				       s[i] != ' ' && s[i] != '\n' && (i - start) < 8)
					i++;
			} else {
				while (i < len && s[i] == ' ' && (i - start) < 4)
					i++;
			}
		} else {
			i++;
		}
		total += bpe_encode_chunk(st, s + start, i - start, out + total, max_out - total);
	}
	return total;
}

int r1_llm_tokenize_chat(const r1_llm_state_t *st, const char *system_msg,
			 const char *user_msg, u32 *out_ids, int max_ids)
{
	const r1m_header_t *h = st->hdr;
	int n = 0;

#define PUSH(tok) do { if (n < max_ids) out_ids[n++] = (tok); } while (0)
	PUSH(h->bos_id);
	PUSH(h->im_start_id);
	n += bpe_encode_text(st, "system\n", out_ids + n, max_ids - n);
	n += bpe_encode_text(st, system_msg, out_ids + n, max_ids - n);
	PUSH(h->im_end_id);
	n += bpe_encode_text(st, "\n", out_ids + n, max_ids - n);

	PUSH(h->im_start_id);
	n += bpe_encode_text(st, "user\n", out_ids + n, max_ids - n);
	n += bpe_encode_text(st, user_msg, out_ids + n, max_ids - n);
	PUSH(h->im_end_id);
	n += bpe_encode_text(st, "\n", out_ids + n, max_ids - n);

	PUSH(h->im_start_id);
	n += bpe_encode_text(st, "assistant\n", out_ids + n, max_ids - n);
	PUSH(h->think_start_id);
	PUSH(h->nl_nl_id);
	PUSH(h->think_end_id);
	PUSH(h->nl_nl_id);
#undef PUSH
	return n;
}

int r1_llm_decode_piece(const r1_llm_state_t *st, u32 tok_id, char *out, int max_len)
{
	u32 off;
	u16 len;
	int copy;

	if (!st || !st->ready || tok_id >= st->hdr->vocab_size || max_len <= 1)
		return 0;
	off = st->vocab_offs[tok_id];
	len = st->vocab_lens[tok_id];
	copy = (len < (u16)(max_len - 1)) ? (int)len : (max_len - 1);
	r1_memcpy(out, st->vocab_pool + off, (size_t)copy);
	out[copy] = '\0';
	return copy;
}

int r1_llm_generate(r1_llm_state_t *st, const char *system_msg, const char *user_msg,
		    char *out_text, int max_out_bytes, int max_new_tokens,
		    int *prompt_toks_out, int *gen_toks_out,
		    r1_token_cb_t cb, void *cb_ctx)
{
	u32 *prompt_ids;
	const r1m_header_t *h;
	int n_prompt, dim, ffn_dim, n_heads, n_kv, hd, kv_dim, kv_mul, half;
	float inv_sqrt_hd;
	int p0, out_pos = 0, gen_cnt = 0, cur_pos, step;
	u32 vocab;

	if (!st || !st->ready || !st->prompt_ids || !out_text || max_out_bytes <= 1)
		return -1;
	prompt_ids = st->prompt_ids;
	if (max_new_tokens <= 0 || max_new_tokens > 128)
		max_new_tokens = 64;

	h = st->hdr;
	dim     = (int)h->dim;
	ffn_dim = (int)h->ffn_dim;
	n_heads = (int)h->n_heads;
	n_kv    = (int)h->n_kv_heads;
	hd      = (int)h->head_dim;
	kv_dim  = n_kv * hd;
	kv_mul  = n_heads / n_kv;
	half    = hd / 2;
	inv_sqrt_hd = 1.0f / r1_sqrtf((float)hd);

	n_prompt = r1_llm_tokenize_chat(st, system_msg, user_msg, prompt_ids,
					(int)R1M_MAX_SEQ - max_new_tokens - 2);
	if (n_prompt <= 0)
		return -1;
	if (prompt_toks_out)
		*prompt_toks_out = n_prompt;

	for (p0 = 0; p0 < n_prompt; p0 += R1_PREFILL_B) {
		int B = n_prompt - p0;
		int b, l;

		if (B > R1_PREFILL_B)
			B = R1_PREFILL_B;

		for (b = 0; b < B; b++)
			embed_lookup(st, prompt_ids[p0 + b], st->bx + (size_t)b * dim);

		for (l = 0; l < (int)h->n_layers; l++) {
			int base_t = 3 + l * 9;
			const float *attn_norm = (const float *)(st->model_base + st->tdescs[base_t + 0].offset);
			const float *ffn_norm  = (const float *)(st->model_base + st->tdescs[base_t + 5].offset);
			size_t loff = (size_t)l * R1M_MAX_SEQ * kv_dim;
			int i;

			for (b = 0; b < B; b++)
				rmsnorm(st->bxb + (size_t)b * dim, st->bx + (size_t)b * dim,
					attn_norm, dim, h->rms_eps);

			matmul_batch_run(st, base_t + 1, st->bxb, st->bq, B, dim,    dim);
			matmul_batch_run(st, base_t + 2, st->bxb, st->bk, B, kv_dim, dim);
			matmul_batch_run(st, base_t + 3, st->bxb, st->bv, B, kv_dim, dim);

			for (b = 0; b < B; b++) {
				int pos = p0 + b;
				const float *rcos = st->rope_cos + pos * half;
				const float *rsin = st->rope_sin + pos * half;
				float *qb = st->bq + (size_t)b * dim;
				float *kb = st->bk + (size_t)b * kv_dim;
				float *vb = st->bv + (size_t)b * kv_dim;
				float *ob = st->bxb + (size_t)b * dim;
				int hi, ki, head;

				for (hi = 0; hi < n_heads; hi++) {
					float *qh = qb + hi * hd;
					for (i = 0; i < half; i++) {
						float q0 = qh[2 * i], q1 = qh[2 * i + 1];
						qh[2 * i]     = q0 * rcos[i] - q1 * rsin[i];
						qh[2 * i + 1] = q0 * rsin[i] + q1 * rcos[i];
					}
				}
				for (ki = 0; ki < n_kv; ki++) {
					float *kh = kb + ki * hd;
					for (i = 0; i < half; i++) {
						float k0 = kh[2 * i], k1 = kh[2 * i + 1];
						kh[2 * i]     = k0 * rcos[i] - k1 * rsin[i];
						kh[2 * i + 1] = k0 * rsin[i] + k1 * rcos[i];
					}
				}
				r1_memcpy(st->k_cache + loff + (size_t)pos * kv_dim, kb, (size_t)kv_dim * sizeof(float));
				r1_memcpy(st->v_cache + loff + (size_t)pos * kv_dim, vb, (size_t)kv_dim * sizeof(float));

				for (head = 0; head < n_heads; head++) {
					const float *qh = qb + head * hd;
					float *att = st->att + head * R1M_MAX_SEQ;
					int kvh = head / kv_mul;
					float max_s = -1e30f, sum_e = 0.0f, inv_e;
					float *oh = ob + head * hd;
					int t;

					for (t = 0; t <= pos; t++) {
						const float *kh = st->k_cache + loff + (size_t)t * kv_dim + kvh * hd;
						__m256 acc = _mm256_setzero_ps();
						float sc;

						for (i = 0; i < hd; i += 8)
							acc = _mm256_fmadd_ps(_mm256_loadu_ps(qh + i),
									      _mm256_loadu_ps(kh + i), acc);
						sc = hsum256_ps(acc) * inv_sqrt_hd;
						att[t] = sc;
						if (sc > max_s)
							max_s = sc;
					}
					for (t = 0; t <= pos; t++) {
						float e = r1_expf(att[t] - max_s);
						att[t] = e;
						sum_e += e;
					}
					inv_e = 1.0f / sum_e;
					for (t = 0; t <= pos; t++)
						att[t] *= inv_e;
					for (i = 0; i < hd; i++)
						oh[i] = 0.0f;
					for (t = 0; t <= pos; t++) {
						const float *vh = st->v_cache + loff + (size_t)t * kv_dim + kvh * hd;
						__m256 va = _mm256_set1_ps(att[t]);
						for (i = 0; i < hd; i += 8)
							_mm256_storeu_ps(oh + i,
									 _mm256_fmadd_ps(va, _mm256_loadu_ps(vh + i),
											 _mm256_loadu_ps(oh + i)));
					}
				}
			}

			matmul_batch_run(st, base_t + 4, st->bxb, st->bxb2, B, dim, dim);
			for (i = 0; i < B * dim; i += 8)
				_mm256_storeu_ps(st->bx + i,
						 _mm256_add_ps(_mm256_loadu_ps(st->bx + i),
							       _mm256_loadu_ps(st->bxb2 + i)));

			for (b = 0; b < B; b++)
				rmsnorm(st->bxb + (size_t)b * dim, st->bx + (size_t)b * dim,
					ffn_norm, dim, h->rms_eps);
			matmul_batch_run(st, base_t + 6, st->bxb, st->bhb,  B, ffn_dim, dim);
			matmul_batch_run(st, base_t + 7, st->bxb, st->bhb2, B, ffn_dim, dim);
			for (i = 0; i < B * ffn_dim; i++) {
				float g = st->bhb[i];
				st->bhb[i] = (g / (1.0f + r1_expf(-g))) * st->bhb2[i];
			}
			matmul_batch_run(st, base_t + 8, st->bhb, st->bxb2, B, dim, ffn_dim);
			for (i = 0; i < B * dim; i += 8)
				_mm256_storeu_ps(st->bx + i,
						 _mm256_add_ps(_mm256_loadu_ps(st->bx + i),
							       _mm256_loadu_ps(st->bxb2 + i)));
		}

		if (p0 + B == n_prompt) {
			rmsnorm(st->xb, st->bx + (size_t)(B - 1) * dim,
				(const float *)(st->model_base + st->tdescs[1].offset), dim, h->rms_eps);
			matmul_run(st, 2, st->xb, st->logits, (int)h->vocab_size, dim);
		}
	}

	cur_pos = n_prompt;
	vocab = h->vocab_size;
	out_text[0] = '\0';

	for (step = 0; step < max_new_tokens && cur_pos < (int)R1M_MAX_SEQ; step++) {
		u32 best_id = 0, i;
		float best_val = st->logits[0];
		char piece[128];
		int plen;

		for (i = 1; i < vocab; i++) {
			if (st->logits[i] > best_val) {
				best_val = st->logits[i];
				best_id = i;
			}
		}

		if (best_id == h->eos_id || best_id == h->im_end_id)
			break;

		plen = r1_llm_decode_piece(st, best_id, piece, sizeof(piece));
		if (plen > 0 && out_pos + plen < max_out_bytes) {
			r1_memcpy(out_text + out_pos, piece, (size_t)plen);
			out_pos += plen;
			out_text[out_pos] = '\0';
		}
		if (cb)
			cb(piece, plen, step, cb_ctx);
		gen_cnt++;

		if (step + 1 < max_new_tokens && cur_pos < (int)R1M_MAX_SEQ)
			transformer_forward(st, best_id, cur_pos++, true);
	}

	if (out_pos < max_out_bytes)
		out_text[out_pos] = '\0';
	if (gen_toks_out)
		*gen_toks_out = gen_cnt;
	return out_pos;
}
