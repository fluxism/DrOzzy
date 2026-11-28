/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef R1_LLM_ENGINE_H
#define R1_LLM_ENGINE_H

#include "r1_compat.h"

#define R1M_MAGIC     "R1SURG01"
#define R1M_MAX_SEQ   512U
#define R1M_DTYPE_F32 0U
#define R1M_DTYPE_Q4K 1U
#define R1M_DTYPE_Q6K 2U

typedef struct __attribute__((packed)) {
	char magic[8];          /* "R1SURG01" */
	u32  dim;
	u32  n_layers;
	u32  ffn_dim;
	u32  n_heads;
	u32  n_kv_heads;
	u32  head_dim;
	u32  vocab_size;
	u32  n_tensors;
	float rms_eps;
	float rope_theta;
	u32  bos_id;
	u32  eos_id;
	u32  im_start_id;
	u32  im_end_id;
	u32  think_start_id;
	u32  think_end_id;
	u32  nl_nl_id;
	u32  merge_ht_cap;
	u64  tdesc_off;
	u64  b2t_off;
	u64  voffs_off;
	u64  vlens_off;
	u64  vpool_off;
	u64  vpool_size;
	u64  merge_ht_off;
	u64  total_used;
} r1m_header_t;

typedef struct __attribute__((packed)) {
	u64 offset;
	u32 dtype;
	u32 nbytes;
} r1m_tensor_desc_t;

typedef struct __attribute__((packed)) {
	u32 left_id;
	u32 right_id;
	u32 merged_id;
	u32 rank;
} r1m_merge_slot_t;

typedef void (*r1_parallel_fn_t)(int tid, int nthreads, void *ctx);
typedef void (*r1_parallel_dispatch_t)(r1_parallel_fn_t fn, void *ctx);
typedef void (*r1_token_cb_t)(const char *piece, int piece_len, int step, void *user_ctx);

typedef struct {
	const u8               *model_base;
	u64                     model_bytes;
	const r1m_header_t     *hdr;
	const r1m_tensor_desc_t *tdescs;
	const u32              *byte_to_tok;
	const u32              *vocab_offs;
	const u16              *vocab_lens;
	const u8               *vocab_pool;
	const r1m_merge_slot_t *merge_ht;

	/* Runtime arena pointers (dynamically allocated & NPT-isolated) */
	u64    arena_bytes;
	float *k_cache;
	float *v_cache;
	float *rope_cos;
	float *rope_sin;
	float *x;
	float *xb;
	float *xb2;
	float *q;
	float *k;
	float *v;
	float *hb;
	float *hb2;
	float *att;
	float *logits;
	float *bx, *bxb, *bxb2, *bq, *bk, *bv, *bhb, *bhb2;
	u32   *prompt_ids;

	r1_parallel_dispatch_t dispatch;
	bool ready;
} r1_llm_state_t;

/* Strictly validate .r1m header and all table/tensor bounds against model_bytes.
 * Optionally returns exact required runtime arena size in bytes. */
bool r1_llm_validate_header(const void *model_base, u64 model_bytes,
			    u64 *required_arena_bytes_out);

/* Initialize LLM state from validated model_base + arena buffer (of size >= arena_bytes). */
bool r1_llm_init(r1_llm_state_t *st, const void *model_base, u64 model_bytes,
		 void *arena, u64 arena_bytes, r1_parallel_dispatch_t dispatch);

int  r1_llm_tokenize_chat(const r1_llm_state_t *st, const char *system_msg,
			  const char *user_msg, u32 *out_ids, int max_ids);

int  r1_llm_decode_piece(const r1_llm_state_t *st, u32 tok_id, char *out, int max_len);

int  r1_llm_generate(r1_llm_state_t *st, const char *system_msg, const char *user_msg,
		     char *out_text, int max_out_bytes, int max_new_tokens,
		     int *prompt_toks_out, int *gen_toks_out,
		     r1_token_cb_t cb, void *cb_ctx);

#endif /* R1_LLM_ENGINE_H */
