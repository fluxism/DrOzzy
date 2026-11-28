#!/usr/bin/env bash
# Ported & hardened from upstream 04-ring1-kernel-surgeon/scripts/export_gguf.sh
set -euo pipefail

PROJ="${PROJ:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
MODEL_DIR="${1:?usage: export_gguf.sh <merged_hf_dir> <out_dir> [base_name]}"
OUT_DIR="${2:?missing out_dir}"
NAME="${3:-minicpm5-2b-surgeon}"

LLAMA_DIR="${LLAMA_DIR:-/opt/llama.cpp}"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"
CONVERT="${CONVERT:-$LLAMA_DIR/convert_hf_to_gguf.py}"
QUANT="${QUANT:-$LLAMA_DIR/build/bin/llama-quantize}"

if [[ ! -f "$CONVERT" || ! -x "$QUANT" ]]; then
    echo "[GGUF] Error: set LLAMA_DIR to a built llama.cpp checkout (need $CONVERT and $QUANT)" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
F16_GGUF="$OUT_DIR/${NAME}-f16.gguf"
Q4_GGUF="$OUT_DIR/${NAME}-q4_k_m.gguf"

echo "[GGUF] Converting $MODEL_DIR -> $F16_GGUF ..."
"$PYTHON_BIN" "$CONVERT" "$MODEL_DIR" --outfile "$F16_GGUF" --outtype f16

echo "[GGUF] Quantizing -> Q4_K_M ($Q4_GGUF) ..."
"$QUANT" "$F16_GGUF" "$Q4_GGUF" Q4_K_M

rm -f "$F16_GGUF"
ls -lh "$Q4_GGUF"
echo "[GGUF] Next: python3 tools/pack_r1model.py --gguf $Q4_GGUF --hf-dir $MODEL_DIR --out /var/lib/ring1-surgeon/${NAME}.r1m"
