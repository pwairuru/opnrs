#!/usr/bin/env bash
# Run each Playwright spec file with a fresh simulated opnrsd server and root.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${E2E_DIR}"
failed=0
for spec in tests/*.spec.ts; do
  echo "===== ${spec}"
  if ! npx playwright test "${spec}" --workers=1; then
    failed=1
  fi
done
exit "${failed}"
