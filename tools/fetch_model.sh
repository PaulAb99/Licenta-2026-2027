#!/usr/bin/env bash
# Downloads and SHA-256 verifies the standard Ultralytics YOLOv8n ONNX model (for Raspberry Pi 5 / Linux/macOS).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MODEL_DIR="${SCRIPT_DIR}/../models"
OUT_PATH="${MODEL_DIR}/yolov8n.onnx"
TMP_PATH="${OUT_PATH}.tmp"
EXPECTED_SHA256="b0ada942ffcbc3be0efac651d60fc15ed7cb9ec56554525fccc3b95aa906460c"
URL="https://huggingface.co/undeadrewrite/tessera-models/resolve/main/yolov8n.onnx"

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Neither sha256sum nor shasum found in PATH" >&2
    exit 1
  fi
}

cleanup() {
  rm -f "${TMP_PATH}"
}
trap cleanup EXIT

mkdir -p "${MODEL_DIR}"

if [[ -f "${OUT_PATH}" ]]; then
  ACTUAL="$(sha256_file "${OUT_PATH}")"
  if [[ "${ACTUAL}" == "${EXPECTED_SHA256}" ]]; then
    echo "yolov8n.onnx already present and SHA-256 verified: ${OUT_PATH}"
    exit 0
  fi
fi

echo "Downloading Ultralytics yolov8n.onnx (~12.85 MB)..."
rm -f "${TMP_PATH}"
curl -fL --retry 3 -o "${TMP_PATH}" "${URL}"

ACTUAL="$(sha256_file "${TMP_PATH}")"
if [[ "${ACTUAL}" != "${EXPECTED_SHA256}" ]]; then
  echo "SHA-256 mismatch! Expected ${EXPECTED_SHA256}, got ${ACTUAL}" >&2
  exit 1
fi

mv -f "${TMP_PATH}" "${OUT_PATH}"
echo "Downloaded and verified yolov8n.onnx (${ACTUAL}) -> ${OUT_PATH}"
