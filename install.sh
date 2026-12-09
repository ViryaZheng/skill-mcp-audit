#!/usr/bin/env bash
# Installer for the single-file skill-mcp-audit Skill (no dependencies except curl for remote install).
# Works from a local clone and via:
#   curl -fsSL https://raw.githubusercontent.com/ViryaZheng/skill-mcp-audit/main/install.sh | bash

set -euo pipefail

SKILL_NAME="skill-mcp-audit"
RAW_URL="https://raw.githubusercontent.com/ViryaZheng/skill-mcp-audit/main/skills/${SKILL_NAME}/SKILL.md"
TARGET="all"
DRY_RUN=false
TMP_SKILL=""

usage() {
  cat <<EOF
Usage: install.sh [--target all|claude|agents] [--dry-run]

Installs the single-file /${SKILL_NAME} Skill.

Targets:
  all     ~/.claude/skills/${SKILL_NAME} and ~/.agents/skills/${SKILL_NAME} (default)
  claude  ~/.claude/skills/${SKILL_NAME}/SKILL.md
  agents  ~/.agents/skills/${SKILL_NAME}/SKILL.md

Options:
  --dry-run   Print the planned install paths. Write no files.
  -h, --help  Show this help.
EOF
}

cleanup() {
  if [[ -n "${TMP_SKILL}" && -f "${TMP_SKILL}" ]]; then
    rm -f -- "${TMP_SKILL}"
  fi
}
trap cleanup EXIT

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      [[ $# -ge 2 ]] || { echo "error: --target needs a value" >&2; exit 2; }
      TARGET="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown option '$1'" >&2
      usage >&2
      exit 2
      ;;
  esac
done

case "${TARGET}" in
  all|claude|agents) ;;
  *)
    echo "error: unsupported target '${TARGET}' (expected: all|claude|agents)" >&2
    exit 2
    ;;
esac

# Use the SKILL.md next to this script when it exists (local clone). Else download it.
SRC_FILE=""
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
if [[ -n "${SCRIPT_PATH}" && -f "${SCRIPT_PATH}" ]]; then
  SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
  if [[ -f "${SCRIPT_DIR}/skills/${SKILL_NAME}/SKILL.md" ]]; then
    SRC_FILE="${SCRIPT_DIR}/skills/${SKILL_NAME}/SKILL.md"
  fi
fi

if [[ -z "${SRC_FILE}" && "${DRY_RUN}" != "true" ]]; then
  TMP_SKILL="$(mktemp)"
  curl -fsSL "${RAW_URL}" -o "${TMP_SKILL}"
  if ! head -n 5 "${TMP_SKILL}" | grep -q "^name: ${SKILL_NAME}$"; then
    echo "error: downloaded file is not the ${SKILL_NAME} SKILL.md" >&2
    exit 1
  fi
  SRC_FILE="${TMP_SKILL}"
fi

install_to() {
  local dst="$1"
  if [[ "${DRY_RUN}" == "true" ]]; then
    echo "[dry-run] install SKILL.md -> ${dst} (source: ${SRC_FILE:-${RAW_URL}})"
    return 0
  fi
  mkdir -p "$(dirname "${dst}")"
  cp "${SRC_FILE}" "${dst}"
  echo "[installed] ${dst}"
}

if [[ "${TARGET}" == "all" || "${TARGET}" == "claude" ]]; then
  install_to "${HOME}/.claude/skills/${SKILL_NAME}/SKILL.md"
fi
if [[ "${TARGET}" == "all" || "${TARGET}" == "agents" ]]; then
  install_to "${HOME}/.agents/skills/${SKILL_NAME}/SKILL.md"
fi

echo ""
echo "Done. Usage:"
echo "  /${SKILL_NAME} <path>                 audit a Skill, MCP server, or plugin"
echo "  /${SKILL_NAME} <path> tool=<name>     audit one MCP tool"
echo "  /${SKILL_NAME} <path> skill=<name>    audit one Skill"
echo "  OpenAI Codex: \$${SKILL_NAME}"
exit 0
