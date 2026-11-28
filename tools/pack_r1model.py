#!/usr/bin/env python3
"""
Pack a Llama/MiniCPM5 Q4_K_M GGUF + HuggingFace byte-level BPE tokenizer.json
into a dynamic-size, page-aligned Ring -1 binary (.r1m) for DrOzzy.

Zero external Python dependencies required (includes a built-in GGUF v2/v3 reader).
"""
from __future__ import annotations
import argparse
import json
import mmap
import os
import struct
import sys

DTYPE_MAP = {"F32": 0, "Q4_K": 1, "Q6_K": 2}
GGML_TYPE_NAMES = {
    0: "F32", 1: "F16", 2: "Q4_0", 3: "Q4_1", 6: "Q5_0", 7: "Q5_1",
    8: "Q8_0", 9: "Q8_1", 10: "Q2_K", 11: "Q3_K", 12: "Q4_K", 13: "Q5_K",
    14: "Q6_K", 15: "Q8_K", 30: "BF16",
}
GGML_BLOCK_SPEC = {
    "F32":  (1, 4),
    "F16":  (1, 2),
    "BF16": (1, 2),
    "Q4_K": (256, 144),
    "Q6_K": (256, 210),
}
SCALAR_FMT = {
    0: "<B", 1: "<b", 2: "<H", 3: "<h", 4: "<I", 5: "<i",
    6: "<f", 7: "<?", 10: "<Q", 11: "<q", 12: "<d",
}


class MinimalGGUF:
    """Zero-dependency mmap-backed GGUF v2/v3 reader."""

    def __init__(self, path: str):
        self._fp = open(path, "rb")
        self._mm = mmap.mmap(self._fp.fileno(), 0, access=mmap.ACCESS_READ)
        self.meta: dict[str, object] = {}
        self.tensors: dict[str, dict] = {}
        self._parse()

    def close(self):
        self._mm.close()
        self._fp.close()

    def _read_str(self, off: int) -> tuple[str, int]:
        n = struct.unpack_from("<Q", self._mm, off)[0]
        off += 8
        return self._mm[off:off + n].decode("utf-8", "replace"), off + n

    def _skip_val(self, off: int, vt: int) -> int:
        if vt == 8:
            _, off = self._read_str(off)
            return off
        if vt == 9:
            et, cnt = struct.unpack_from("<IQ", self._mm, off)
            off += 12
            if et in SCALAR_FMT:
                return off + cnt * struct.calcsize(SCALAR_FMT[et])
            for _ in range(cnt):
                off = self._skip_val(off, et)
            return off
        return off + struct.calcsize(SCALAR_FMT[vt])

    def _parse(self):
        magic, ver, n_tensors, n_kv = struct.unpack_from("<4sIQQ", self._mm, 0)
        if magic != b"GGUF" or ver not in (2, 3):
            raise ValueError(f"Unsupported GGUF header: magic={magic!r} ver={ver}")
        off = 24
        for _ in range(n_kv):
            k, off = self._read_str(off)
            vt = struct.unpack_from("<I", self._mm, off)[0]
            off += 4
            if vt in SCALAR_FMT:
                fmt = SCALAR_FMT[vt]
                self.meta[k] = struct.unpack_from(fmt, self._mm, off)[0]
                off += struct.calcsize(fmt)
            elif vt == 8:
                self.meta[k], off = self._read_str(off)
            else:
                off = self._skip_val(off, vt)

        alignment = int(self.meta.get("general.alignment", 32))
        raw_tensors = []
        for _ in range(n_tensors):
            name, off = self._read_str(off)
            nd = struct.unpack_from("<I", self._mm, off)[0]
            off += 4
            dims = struct.unpack_from(f"<{nd}Q", self._mm, off)
            off += 8 * nd
            tt, rel_off = struct.unpack_from("<IQ", self._mm, off)
            off += 12
            tname = GGML_TYPE_NAMES.get(tt, f"UNKNOWN_{tt}")
            raw_tensors.append((name, dims, tname, rel_off))

        data_base = (off + alignment - 1) & ~(alignment - 1)
        for name, dims, tname, rel_off in raw_tensors:
            nelem = 1
            for d in dims:
                nelem *= d
            if tname not in GGML_BLOCK_SPEC:
                nbytes = 0
            else:
                bs, bb = GGML_BLOCK_SPEC[tname]
                nbytes = (nelem // bs) * bb
            self.tensors[name] = {
                "dims": dims,
                "type": tname,
                "file_off": data_base + rel_off,
                "nbytes": nbytes,
            }

    def slice_tensor(self, name: str) -> memoryview:
        t = self.tensors[name]
        s = t["file_off"]
        return memoryview(self._mm)[s:s + t["nbytes"]]


def bytes_to_unicode():
    bs = (
        list(range(ord("!"), ord("~") + 1))
        + list(range(ord("¡"), ord("¬") + 1))
        + list(range(ord("®"), ord("ÿ") + 1))
    )
    cs = bs[:]
    n = 0
    for b in range(256):
        if b not in bs:
            bs.append(b)
            cs.append(256 + n)
            n += 1
    return dict(zip(bs, [chr(c) for c in cs]))


def align64(n: int) -> int:
    return (n + 63) & ~63


def align4096(n: int) -> int:
    return (n + 4095) & ~4095


def main():
    ap = argparse.ArgumentParser(description="Pack GGUF + HF tokenizer into .r1m")
    ap.add_argument("--gguf", required=True, help="Input Q4_K_M GGUF path")
    ap.add_argument("--hf-dir", required=True, help="Directory containing tokenizer.json (or direct path to tokenizer.json)")
    ap.add_argument("--out", required=True, help="Output .r1m file path")
    args = ap.parse_args()

    print(f"[PACK] Reading GGUF: {args.gguf}")
    g = MinimalGGUF(args.gguf)
    arch = str(g.meta.get("general.architecture", "llama"))

    def mf(suffix: str):
        for prefix in (arch, "llama"):
            k = f"{prefix}.{suffix}"
            if k in g.meta:
                return g.meta[k]
        raise KeyError(f"Missing GGUF metadata key: {arch}.{suffix}")

    dim = int(mf("embedding_length"))
    n_layers = int(mf("block_count"))
    ffn_dim = int(mf("feed_forward_length"))
    n_heads = int(mf("attention.head_count"))
    n_kv_heads = int(mf("attention.head_count_kv"))
    head_dim = dim // n_heads
    rms_eps = float(mf("attention.layer_norm_rms_epsilon"))
    rope_theta = float(mf("rope.freq_base"))
    vocab_size = int(g.tensors["output.weight"]["dims"][1])

    print(
        f"[PACK] Model ({arch}): dim={dim} layers={n_layers} ffn={ffn_dim} "
        f"heads={n_heads}/{n_kv_heads} head_dim={head_dim} vocab={vocab_size} "
        f"eps={rms_eps} theta={rope_theta}"
    )

    tok_path = args.hf_dir if os.path.isfile(args.hf_dir) else os.path.join(args.hf_dir, "tokenizer.json")
    with open(tok_path, "r", encoding="utf-8") as f:
        tj = json.load(f)
    vocab_dict = tj["model"]["vocab"]
    added_tokens = {a["id"]: a["content"] for a in tj.get("added_tokens", [])}
    added_by_str = {a["content"]: a["id"] for a in tj.get("added_tokens", [])}
    b2u = bytes_to_unicode()
    u2b = {v: k for k, v in b2u.items()}

    id_to_str = [""] * vocab_size
    for tok_s, tid in vocab_dict.items():
        if 0 <= tid < vocab_size:
            id_to_str[tid] = tok_s
    for tid, tok_s in added_tokens.items():
        if 0 <= tid < vocab_size:
            id_to_str[tid] = tok_s

    vocab_pool = bytearray()
    vocab_offs = []
    vocab_lens = []
    for tid in range(vocab_size):
        s = id_to_str[tid]
        if tid in added_tokens:
            raw = s.encode("utf-8")
        else:
            raw = bytes(u2b[ch] if ch in u2b else ord("?") for ch in s)
        vocab_offs.append(len(vocab_pool))
        vocab_lens.append(len(raw))
        vocab_pool.extend(raw)

    byte_to_tok = [vocab_dict[b2u[b]] for b in range(256)]

    merges = tj["model"]["merges"]
    merge_entries = []
    for rank, m in enumerate(merges):
        a, b = m.split(" ", 1) if isinstance(m, str) else (m[0], m[1])
        ab = a + b
        if a in vocab_dict and b in vocab_dict and ab in vocab_dict:
            merge_entries.append((vocab_dict[a], vocab_dict[b], vocab_dict[ab], rank))

    ht_cap = 1
    while ht_cap < max(16, len(merge_entries) * 3):
        ht_cap <<= 1
    print(f"[PACK] BPE merges: {len(merge_entries)} -> hash table cap={ht_cap}")

    ht_buf = bytearray(ht_cap * 16)
    for i in range(ht_cap):
        struct.pack_into("<IIII", ht_buf, i * 16, 0, 0, 0, 0xFFFFFFFF)

    mask = ht_cap - 1
    for lid, rid, mid, rank in merge_entries:
        h = ((lid * 2654435761) ^ (rid * 2246822519)) & 0xFFFFFFFF
        idx = h & mask
        while struct.unpack_from("<I", ht_buf, idx * 16 + 12)[0] != 0xFFFFFFFF:
            idx = (idx + 1) & mask
        struct.pack_into("<IIII", ht_buf, idx * 16, lid, rid, mid, rank)

    tensor_names = ["token_embd.weight", "output_norm.weight", "output.weight"]
    for l in range(n_layers):
        for suffix in [
            "attn_norm.weight", "attn_q.weight", "attn_k.weight", "attn_v.weight", "attn_output.weight",
            "ffn_norm.weight", "ffn_gate.weight", "ffn_up.weight", "ffn_down.weight",
        ]:
            tensor_names.append(f"blk.{l}.{suffix}")

    cur = 4096
    tdesc_off = cur
    cur = align64(cur + len(tensor_names) * 16)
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
    for name in tensor_names:
        if name not in g.tensors:
            raise KeyError(f"Required tensor missing from GGUF: {name}")
        t = g.tensors[name]
        if t["type"] not in DTYPE_MAP:
            raise ValueError(f"Unsupported tensor dtype for Ring -1 engine: {name} is {t['type']} (need F32/Q4_K/Q6_K)")
        dt = DTYPE_MAP[t["type"]]
        nb = int(t["nbytes"])
        tdescs.append((cur, dt, nb, name))
        cur = align64(cur + nb)

    total_used = align4096(cur)
    bos_id = added_by_str.get("<s>", 0)
    eos_id = added_by_str.get("</s>", 1)
    im_start_id = added_by_str.get("<|im_start|>", 130072 if vocab_size > 130073 else bos_id)
    im_end_id = added_by_str.get("<|im_end|>", 130073 if vocab_size > 130073 else eos_id)
    think_start_id = added_by_str.get("<think>", 8)
    think_end_id = added_by_str.get("</think>", 9)
    nl_nl_id = vocab_dict.get("ĊĊ", byte_to_tok[ord("\n")])

    hdr = struct.pack(
        "<8sIIIIIIIIffIIIIIIIIQQQQQQQQ",
        b"R1SURG01",
        dim, n_layers, ffn_dim, n_heads, n_kv_heads, head_dim, vocab_size, len(tensor_names),
        rms_eps, rope_theta,
        bos_id, eos_id, im_start_id, im_end_id, think_start_id, think_end_id, nl_nl_id, ht_cap,
        tdesc_off, b2t_off, voffs_off, vlens_off, vpool_off, len(vocab_pool), ht_off, total_used,
    )

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "wb") as out:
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
        for idx, (off, dt, nb, name) in enumerate(tdescs):
            out.seek(off)
            mv = g.slice_tensor(name)
            out.write(mv)
            mv.release()
            if idx % 90 == 0 or idx + 1 == len(tdescs):
                print(f"[PACK] Wrote tensor {idx + 1}/{len(tdescs)}...")
        out.truncate(total_used)

    g.close()
    print(f"[PACK] DONE -> {args.out} ({total_used / (1024**2):.2f} MiB, page-aligned)")


if __name__ == "__main__":
    main()
