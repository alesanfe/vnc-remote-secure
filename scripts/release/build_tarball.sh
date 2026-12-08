#!/usr/bin/env bash
# ============================================================================
# build_tarball.sh — reproducible offline-install tarball (PKG-003)
# ============================================================================
# Content: project source needed for install + bundled wheels + installer
# + INSTALL instructions + MANIFEST with per-file sha256.
#
# Reproducibility contract:
#   * file ordering: --sort=name
#   * timestamps: normalized to SOURCE_DATE_EPOCH (default: the commit
#     timestamp of HEAD, so two builds of the same commit agree)
#   * ownership: numeric uid/gid 0, no host user leakage
#   * explicit exclusion of caches/secrets/local state — the include list
#     comes from `git ls-files` (never from the working tree, so editor
#     droppings and local .env can never leak in) plus generated artifacts
#     added explicitly.
#
# Two clean builds of the same commit MUST produce identical sha256.
# Verified by tests/release or manual double-build; the drill harness
# records the evidence.
#
# Usage: bash scripts/release/build_tarball.sh [--outdir DIR]
# ============================================================================
set -euo pipefail

# Reproducibility input for every nested build: setuptools embeds
# zip-entry timestamps in wheels and honors SOURCE_DATE_EPOCH — pin it
# to the commit time before anything builds, or the project wheel
# differs byte-to-byte between identical trees.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." 2>/dev/null && git log -1 --format=%ct 2>/dev/null || echo 1735689600)}"

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUTDIR="${ROOT}/dist"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --outdir) OUTDIR="$2"; shift 2 ;;
        *) echo "unknown arg: $1" >&2; exit 2 ;;
    esac
done

VERSION="$(python3 - <<'PY'
import re
print(re.search(r'version\s*=\s*"([^"]+)"', open('pyproject.toml').read()).group(1))
PY
)"
PKG="vnc-remote-secure_${VERSION}_offline"
STAGE="$(mktemp -d)/${PKG}"
trap 'rm -rf "$(dirname "$STAGE")"' EXIT
mkdir -p "${STAGE}"

# --- deterministic payload from git ls-files --------------------------------
# Only the paths an installation needs — not the whole repo.
# install.sh pre-flight requires the CLI wrapper and .env.example at the
# tree root — a tarball without them cannot run its own documented install.
INCLUDE_RE='^(src/|pyproject\.toml|README\.md|LICENSE|vnc-remote|\.env\.example|packaging/linux/install\.sh|docs/installation/|docs/runbook/|config\.schema)'
( cd "${ROOT}" && git ls-files | grep -E "${INCLUDE_RE}" | while read -r f; do
    mkdir -p "${STAGE}/$(dirname "$f")"
    cp "${ROOT}/$f" "${STAGE}/$f"
done )

# --- secrets/cache tripwire --------------------------------------------------
# Fail loudly if anything secret-shaped slipped through the include list.
if find "${STAGE}" -name '.env' -o -name '*.pem' -o -name '*.key' -o \
        -name 'node_modules' -o -name '__pycache__' -o -name '*.pyc' \
        2>/dev/null | grep -q .; then
    echo "FATAL: secret/cache-shaped file in tarball payload" >&2
    find "${STAGE}" -name '.env' -o -name '*.pem' -o -name '*.key' \
         -o -name 'node_modules' -o -name '__pycache__' >&2
    exit 1
fi

# --- bundled wheels (offline install, same design as the .deb) ---------------
echo "== bundling wheels"
mkdir -p "${STAGE}/wheels"

# --- project wheel: built once with pip wheel (pip download of a local
# tree re-builds interactively and behaves erratically) ------------------
echo "== building project wheel"
WHEEL_TMP="$(mktemp -d)"
python3 -m pip wheel --no-deps -w "${WHEEL_TMP}" "${ROOT}" --quiet
cp "${WHEEL_TMP}"/vnc_remote_secure-*.whl "${STAGE}/wheels/" 2>/dev/null || \
cp "${WHEEL_TMP}"/vnc-remote-secure-*.whl "${STAGE}/wheels/"
rm -rf "${WHEEL_TMP}"

python3 -m pip download --dest "${STAGE}/wheels" --only-binary ':all:' \
    -r <(python3 - <<PY
import tomllib
print("\n".join(tomllib.load(open("${ROOT}/pyproject.toml","rb"))["project"]["dependencies"]))
PY
) --quiet

# --- INSTALL instructions -----------------------------------------------------
cat > "${STAGE}/INSTALL.md" <<'EOF'
# Offline installation

This tarball is self-contained: the project and all Python runtime
dependencies are bundled as wheels — no network access is required
beyond system packages (python3-venv, tigervnc, ffmpeg, websockify).

```bash
tar xzf vnc-remote-secure_*_offline.tar.gz
cd vnc-remote-secure_*_offline
sudo bash packaging/linux/install.sh   # or: python3 -m venv /opt/vnc-remote-secure/venv \
                                       #   && pip install --no-index --find-links wheels vnc-remote-secure
sudo vnc-remote install
sudo vnc-remote doctor
```

Verify the payload first: `sha256sum -c SHA256SUMS.txt` inside the
unpacked tree, or compare the tarball digest against the signed
SHA256SUMS of the release.
EOF

# --- MANIFEST: per-file sha256, sorted ---------------------------------------
# sha256sum emits "<hash>  ./path" — strip exactly the "./", keeping the
# canonical two-space separator so `sha256sum -c` parses the file back.
( cd "${STAGE}" && find . -type f ! -name 'SHA256SUMS.txt' -print0 \
    | sort -z | xargs -0 sha256sum | sed 's|^\([0-9a-f]\{64\}\)  \./|\1  |' > SHA256SUMS.txt )

# --- normalized metadata + deterministic tar ---------------------------------
EPOCH="${SOURCE_DATE_EPOCH:-$(cd "${ROOT}" && git log -1 --format=%ct 2>/dev/null || echo 1735689600)}"
find "${STAGE}" -exec touch -h -d "@${EPOCH}" {} +
mkdir -p "${OUTDIR}"
# gzip -n: the gzip header otherwise embeds the compression time and
# two byte-identical tars hash differently — the classic reproducibility
# break. tar handles ordering/ownership/mtime; gzip -n strips the rest.
tar --sort=name --numeric-owner --owner=0 --group=0 \
    --format=gnu -C "$(dirname "${STAGE}")"     -cf - "${PKG}" | gzip -n > "${OUTDIR}/${PKG}.tar.gz"
echo "== built: ${OUTDIR}/${PKG}.tar.gz"
sha256sum "${OUTDIR}/${PKG}.tar.gz" | awk '{print "== sha256: " $1}'
