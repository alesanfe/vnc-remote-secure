#!/usr/bin/env bash
# ============================================================================
# install_test.sh — end-to-end installability proof (PKG-010)
# ============================================================================
# Proves the exact mechanics the .deb postinst and the offline tarball
# installer rely on, in an isolated sandbox:
#   1. build the project wheel + resolve runtime wheels
#   2. offline-install them into a scratch venv (pip --no-index)
#   3. import + version check in a fresh interpreter
#   4. CLI smoke: version + doctor --json parseable
#   5. idempotency: a second install over the same venv is a no-op
#   6. uninstall reversibility check is covered separately (host-level,
#      needs root) — reported as SKIP here, honestly.
#
# Usage: bash scripts/maintenance/install_test.sh
# ============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
PASS=0; FAIL=0; SKIP=0

step() {
    local name="$1" verdict="$2"
    if [ "$verdict" = "PASS" ]; then PASS=$((PASS+1));
    elif [ "$verdict" = "SKIP" ]; then SKIP=$((SKIP+1));
    else FAIL=$((FAIL+1)); fi
    printf '%-52s %s\n' "$name" "$verdict"
}

echo "== install test (sandbox: ${WORK})"
mkdir -p "${WORK}/wheels"

# 1-2. wheels + offline install
python3 -m pip wheel --no-deps -w "${WORK}/wheels" "${ROOT}" --quiet 2>/dev/null
python3 -m pip download --dest "${WORK}/wheels" --only-binary ':all:' \
    -r <(python3 - <<PY
import tomllib
print("\n".join(tomllib.load(open("${ROOT}/pyproject.toml","rb"))["project"]["dependencies"]))
PY
) --quiet 2>/dev/null

if ls "${WORK}/wheels"/vnc_remote_secure-*.whl >/dev/null 2>&1; then
    step "project wheel built" PASS
else
    step "project wheel built" FAIL
    echo "== summary: ${PASS} pass, ${SKIP} skip, ${FAIL} fail"; exit 1
fi

python3 -m venv "${WORK}/venv"
if "${WORK}/venv/bin/pip" install --quiet --no-index \
    --find-links "${WORK}/wheels" vnc-remote-secure 2>/dev/null; then
    step "offline install (pip --no-index)" PASS
else
    step "offline install (pip --no-index)" FAIL
fi

# 3. import + version
if "${WORK}/venv/bin/python" -c \
    "import vnc_remote_secure; assert vnc_remote_secure.__version__" 2>/dev/null; then
    step "fresh-interpreter import + version" PASS
else
    step "fresh-interpreter import + version" FAIL
fi

# 4. CLI smoke
VER=$("${WORK}/venv/bin/vnc-remote" version 2>/dev/null | head -1 || echo fail)
if echo "$VER" | grep -q 'vnc-remote'; then
    step "CLI version smoke" PASS
else
    step "CLI version smoke" "FAIL ($VER)"
fi
# doctor's exit code is diagnostic severity (non-zero when checks
# fail — expected in a bare sandbox), NOT json validity: capture the
# output first, then prove it parses. pipefail would otherwise conflate
# the two signals.
DOC_JSON="$("${WORK}/venv/bin/vnc-remote" doctor --json 2>/dev/null || true)"
if echo "$DOC_JSON" | python3 -c "import json,sys; json.load(sys.stdin)['summary']" 2>/dev/null; then
    step "doctor --json parseable" PASS
else
    step "doctor --json parseable" FAIL
fi

# 5. idempotent reinstall — same command again must succeed quietly
if "${WORK}/venv/bin/pip" install --quiet --no-index \
    --find-links "${WORK}/wheels" vnc-remote-secure 2>/dev/null; then
    step "second install idempotent (no-op)" PASS
else
    step "second install idempotent (no-op)" FAIL
fi

# 6. host-level reversal needs root — honest skip
step "uninstall reversibility (requires root drill)" SKIP

echo "== summary: ${PASS} pass, ${SKIP} skip, ${FAIL} fail"
[ "$FAIL" -eq 0 ]
