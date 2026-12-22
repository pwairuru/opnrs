#!/usr/bin/env bash
# Start a fresh OPNrs daemon in simulation mode for the E2E suite.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
BIN="${OPNRSD_BIN:-${REPO_DIR}/target/debug/opnrsd}"
ROOT="${OPNRS_E2E_ROOT:-/tmp/opnrs-e2e-root}"
LISTEN="${OPNRS_E2E_LISTEN:-127.0.0.1:18080}"
ADMIN_PASSWORD='E2e-Secure-Passw0rd!42'
if [[ ! -x "${BIN}" ]]; then
  echo "error: opnrsd binary not found at ${BIN}; build with: CARGO_BUILD_JOBS=2 cargo build -p opnrsd" >&2
  exit 1
fi
rm -rf "${ROOT}"
"${BIN}" init --root "${ROOT}" --hostname fw01 --domain home.arpa --listen "${LISTEN}" --admin-password "${ADMIN_PASSWORD}" >/dev/null
exec "${BIN}" serve --root "${ROOT}" --simulate --no-sandbox --listen "${LISTEN}"
