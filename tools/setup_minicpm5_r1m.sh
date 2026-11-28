#!/usr/bin/env bash
# tools/setup_minicpm5_r1m.sh — Download, pack, and optionally install/load the
# upstream PoC's base model (OpenBMB MiniCPM5-2B Q4_K_M) into DrOzzy .r1m format.
#
# Usage:
#   ./tools/setup_minicpm5_r1m.sh [--out PATH] [--work-dir DIR] [--install]
#
# Examples:
#   # Download + pack locally (no sudo):
#   ./tools/setup_minicpm5_r1m.sh --out build/minicpm5-2b.r1m
#
#   # Download + pack + install to /var/lib/ring1-surgeon/minicpm5-2b.r1m + enable in
#   # /etc/ring1-surgeon.conf + hot-load into live Ring -1 hypervisor:
#   ./tools/setup_minicpm5_r1m.sh --install
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PACK_PY="${SCRIPT_DIR}/pack_r1model.py"
if [ ! -f "$PACK_PY" ]; then
    PACK_PY="/usr/share/ring1-surgeon/tools/pack_r1model.py"
fi

GGUF_URL="https://huggingface.co/openbmb/MiniCPM5-2B-GGUF/resolve/main/MiniCPM5-2B-Q4_K_M.gguf"
TOK_URL="https://huggingface.co/openbmb/MiniCPM5-2B/resolve/main/tokenizer.json"

WORK_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/ring1-surgeon/minicpm5-2b"
OUT_R1M=""
DO_INSTALL=0

while [ $# -gt 0 ]; do
    case "$1" in
        --out)      OUT_R1M="$2"; shift 2 ;;
        --work-dir) WORK_DIR="$2"; shift 2 ;;
        --install)  DO_INSTALL=1; shift ;;
        -h|--help)
            sed -n '2,15p' "$0"
            exit 0
            ;;
        *)
            echo "Unknown argument: $1" >&2
            exit 1
            ;;
    esac
done

mkdir -p "$WORK_DIR"
GGUF_PATH="${WORK_DIR}/MiniCPM5-2B-Q4_K_M.gguf"
TOK_PATH="${WORK_DIR}/tokenizer.json"
if [ -z "$OUT_R1M" ]; then
    OUT_R1M="${WORK_DIR}/minicpm5-2b.r1m"
fi

echo "[1/3] Downloading OpenBMB MiniCPM5-2B tokenizer.json..."
curl -fL --retry 3 --continue-at - -o "$TOK_PATH" "$TOK_URL"

echo "[2/3] Downloading OpenBMB MiniCPM5-2B-Q4_K_M.gguf (~1.67 GiB, resumable)..."
curl -fL --retry 3 --continue-at - --progress-bar -o "$GGUF_PATH" "$GGUF_URL"

echo "[3/3] Packing into Ring -1 .r1m binary -> $OUT_R1M"
python3 "$PACK_PY" --gguf "$GGUF_PATH" --hf-dir "$WORK_DIR" --out "$OUT_R1M"

if [ "$DO_INSTALL" -eq 1 ]; then
    TARGET="/var/lib/ring1-surgeon/minicpm5-2b.r1m"
    CONF="/etc/ring1-surgeon.conf"
    echo "[INSTALL] Installing $OUT_R1M -> $TARGET"
    sudo install -Dm640 "$OUT_R1M" "$TARGET"

    if [ -f "$CONF" ]; then
        if grep -qE '^[[:space:]]*#?[[:space:]]*model_path[[:space:]]*=' "$CONF"; then
            sudo sed -i "s|^[[:space:]]*#\?[[:space:]]*model_path[[:space:]]*=.*|model_path = ${TARGET}|" "$CONF"
        else
            echo "model_path = ${TARGET}" | sudo tee -a "$CONF" >/dev/null
        fi
        echo "[INSTALL] Enabled model_path = ${TARGET} in ${CONF}"
    fi

    echo "[INSTALL] Loading MiniCPM5-2B into NPT-isolated Ring -1 RAM..."
    sudo surgeonctl model load "$TARGET"
    sudo surgeonctl status
else
    echo ""
    echo "Packed cleanly at: $OUT_R1M"
    echo "To install & load on your laptop:"
    echo "  sudo install -Dm640 \"$OUT_R1M\" /var/lib/ring1-surgeon/minicpm5-2b.r1m"
    echo "  sudo surgeonctl model load /var/lib/ring1-surgeon/minicpm5-2b.r1m"
    echo "  sudo surgeonctl status"
fi
