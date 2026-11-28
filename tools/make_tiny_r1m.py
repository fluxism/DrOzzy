#!/usr/bin/env python3
"""
Generate a tiny, valid Q4_K + Q6_K + F32 .r1m model for host unit tests and
nested-SVM Ring -1 Tier 1 LLM integration tests.

Constructs a deterministic 1-layer Transformer (dim=256, ffn=256, heads=4/2,
vocab=288) with real Q4_K and Q6_K quantized weight blocks so that all AVX2 +
FMA + F16C dot products, RMSNorm, RoPE, GQA, SwiGLU, BPE tokenizer, and SMP
parallel matmul paths execute identically to MiniCPM5-2B Q4_K_M.
"""
from __future__ import annotations
import argparse
import os
import struct

DTYPE_F32 = 0
DTYPE_Q4K = 1
DTYPE_Q6K = 2


def align64(n: int) -> int:
    return (n + 63) & ~63


def align4096(n: int) -> int:
    return (n + 4095) & ~4095


def fp32_to_fp16_bits(val: float) -> int:
    return struct.unpack("<H", struct.pack("<e", val))[0]


def make_q4k_block(scale_val: float = 0.01, q_nibble: int = 1) -> bytes:
    """144-byte BlockQ4K: d (f16), dmin (f16), scales[12], qs[128]."""
    d = fp32_to_fp16_bits(scale_val)
    dmin = fp32_to_fp16_bits(0.0)
    scales = bytes([1, 1, 1, 1, 0, 0, 0, 0, 1, 1, 1, 1])
    qbyte = ((q_nibble & 0xF) << 4) | (q_nibble & 0xF)
    qs = bytes([qbyte] * 128)
    blk = struct.pack("<HH", d, dmin) + scales + qs
    assert len(blk) == 144
    return blk


def make_q6k_block(scale_val: float = 0.02, q_signed: int = 1) -> bytes:
    """210-byte BlockQ6K: ql[128], qh[64], scales[16], d (f16)."""
    q6 = (q_signed + 32) & 0x3F
    lo4 = q6 & 0xF
    hi2 = (q6 >> 4) & 0x3
    ql = bytes([((lo4 << 4) | lo4)] * 128)
    qh = bytes([hi2 | (hi2 << 2) | (hi2 << 4) | (hi2 << 6)] * 64)
    scales = bytes([1] * 16)
    d = fp32_to_fp16_bits(scale_val)
    blk = ql + qh + scales + struct.pack("<H", d)
    assert len(blk) == 210
    return blk


def generate_tiny_r1m(out_path: str) -> int:
    dim = 256
    n_layers = 1
    ffn_dim = 256
    n_heads = 4
    n_kv_heads = 2
    head_dim = dim // n_heads  # 64
    kv_dim = n_kv_heads * head_dim  # 128
    vocab_size = 288
    n_tensors = 3 + n_layers * 9  # 12
    rms_eps = 1e-5
    rope_theta = 10000.0

    # Special tokens: 0..255 raw bytes, 256..287 special/structured tokens
    bos_id = 256
    eos_id = 257
    im_start_id = 258
    im_end_id = 259
    think_start_id = 260
    think_end_id = 261
    nl_nl_id = 262
    verdict_tok_id = 263

    tokens = [bytes([b]) for b in range(256)]
    specials = [
        b"<s>",
        b"</s>",
        b"<|im_start|>",
        b"<|im_end|>",
        b"<think>",
        b"</think>",
        b"\n\n",
        b"DIAGNOSIS: Tiny R1M test.\nACTION: PATCH_BYTES\nPATCH: 90 90\n",
    ]
    tokens.extend(specials)
    while len(tokens) < vocab_size:
        tokens.append(f"<tok{len(tokens)}>".encode("ascii"))

    vocab_pool = bytearray()
    vocab_offs = []
    vocab_lens = []
    for raw in tokens:
        vocab_offs.append(len(vocab_pool))
        vocab_lens.append(len(raw))
        vocab_pool.extend(raw)

    byte_to_tok = list(range(256))

    # Minimal BPE merge hash table (cap=32, one sample merge: 'R'+'1' -> 264)
    ht_cap = 32
    ht_buf = bytearray(ht_cap * 16)
    for i in range(ht_cap):
        struct.pack_into("<IIII", ht_buf, i * 16, 0, 0, 0, 0xFFFFFFFF)
    lid, rid, mid, rank = ord("R"), ord("1"), 264, 0
    idx = (((lid * 2654435761) ^ (rid * 2246822519)) & 0xFFFFFFFF) & (ht_cap - 1)
    struct.pack_into("<IIII", ht_buf, idx * 16, lid, rid, mid, rank)

    # Build tensor payloads:
    # 0: token_embd (vocab_size x dim, Q4_K)
    # 1: output_norm (dim, F32 = 1.0)
    # 2: output.weight (vocab_size x dim, Q6_K) — row verdict_tok_id strongly positive, eos_id second
    # Layer 0 (tensors 3..11):
    #   3: attn_norm (dim, F32)
    #   4: attn_q (dim x dim, Q4_K)
    #   5: attn_k (kv_dim x dim, Q4_K)
    #   6: attn_v (kv_dim x dim, Q4_K)
    #   7: attn_out (dim x dim, Q4_K)
    #   8: ffn_norm (dim, F32)
    #   9: ffn_gate (ffn_dim x dim, Q4_K)
    #  10: ffn_up (ffn_dim x dim, Q4_K)
    #  11: ffn_down (dim x ffn_dim, Q6_K)
    ones_f32 = struct.pack(f"<{dim}f", *([1.0] * dim))
    q4_row_pos = make_q4k_block(0.05, 2)
    q4_row_small = make_q4k_block(0.01, 1)
    q6_row_zero = make_q6k_block(0.0, 0)
    q6_row_win = make_q6k_block(0.5, 4)
    q6_row_eos = make_q6k_block(0.8, 6)

    # Make token_embd distinct for verdict_tok_id (so step 0 picks verdict_tok_id, step 1 picks eos_id!)
    emb_bytes = bytearray()
    for tid in range(vocab_size):
        if tid == verdict_tok_id:
            emb_bytes.extend(make_q4k_block(-0.5, 4))  # negative sign flips output logits toward EOS!
        else:
            emb_bytes.extend(q4_row_pos)

    out_w_bytes = bytearray()
    for tid in range(vocab_size):
        if tid == verdict_tok_id:
            out_w_bytes.extend(q6_row_win)  # positive weights -> wins when x > 0
        elif tid == eos_id:
            out_w_bytes.extend(make_q6k_block(-0.8, 6))  # negative weights -> wins when x < 0!
        else:
            out_w_bytes.extend(q6_row_zero)

    tensors = [
        (DTYPE_Q4K, bytes(emb_bytes)),
        (DTYPE_F32, ones_f32),
        (DTYPE_Q6K, bytes(out_w_bytes)),
        (DTYPE_F32, ones_f32),
        (DTYPE_Q4K, q4_row_small * dim),
        (DTYPE_Q4K, q4_row_small * kv_dim),
        (DTYPE_Q4K, q4_row_small * kv_dim),
        (DTYPE_Q4K, q4_row_small * dim),
        (DTYPE_F32, ones_f32),
        (DTYPE_Q4K, q4_row_small * ffn_dim),
        (DTYPE_Q4K, q4_row_small * ffn_dim),
        (DTYPE_Q6K, q6_row_zero * dim),
    ]
    assert len(tensors) == n_tensors

    cur = 4096
    tdesc_off = cur
    cur = align64(cur + n_tensors * 16)
    b2t_off = cur
    cur = align64(cur + 256 * 4)
    voffs_off = cur
    cur = align64(cur + vocab_size * 4)
    vlens_off = cur
    cur = align64(cur + vocab_size * 2)
    vpool_off = cur
    cur = align64(cur + len(vocab_pool))
    ht_off = cur
    cur = align4096(cur + len(ht_buf))

    tdescs = []
    for dt, payload in tensors:
        tdescs.append((cur, dt, len(payload), payload))
        cur = align64(cur + len(payload))

    total_used = align4096(cur)

    hdr = struct.pack(
        "<8sIIIIIIIIffIIIIIIIIQQQQQQQQ",
        b"R1SURG01",
        dim, n_layers, ffn_dim, n_heads, n_kv_heads, head_dim, vocab_size, n_tensors,
        rms_eps, rope_theta,
        bos_id, eos_id, im_start_id, im_end_id, think_start_id, think_end_id, nl_nl_id, ht_cap,
        tdesc_off, b2t_off, voffs_off, vlens_off, vpool_off, len(vocab_pool), ht_off, total_used,
    )

    parent = os.path.dirname(os.path.abspath(out_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "wb") as out:
        out.write(hdr + b"\x00" * (4096 - len(hdr)))
        out.seek(tdesc_off)
        for off, dt, nb, _ in tdescs:
            out.write(struct.pack("<QII", off, dt, nb))
        out.seek(b2t_off)
        out.write(struct.pack("<256I", *byte_to_tok))
        out.seek(voffs_off)
        out.write(struct.pack(f"<{vocab_size}I", *vocab_offs))
        out.seek(vlens_off)
        out.write(struct.pack(f"<{vocab_size}H", *vocab_lens))
        out.seek(vpool_off)
        out.write(vocab_pool)
        out.seek(ht_off)
        out.write(ht_buf)
        for off, dt, nb, payload in tdescs:
            out.seek(off)
            out.write(payload)
        out.truncate(total_used)

    return total_used


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="build/tiny_test.r1m")
    args = ap.parse_args()
    sz = generate_tiny_r1m(args.out)
    print(f"[TINY-R1M] Generated {args.out} ({sz} bytes)")


if __name__ == "__main__":
    main()
