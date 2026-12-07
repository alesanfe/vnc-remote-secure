#!/usr/bin/env bash
# ============================================================================
# build_deb.sh — build the vnc-remote-secure .deb with dpkg-deb directly
# ============================================================================
# Design (PKG-001/PKG-002):
#   * no debhelper — plain dpkg-deb --build over a fully explicit staging
#     tree: every byte of the package is decided here, which is what makes
#     the artifact reproducible and reviewable.
#   * Python runtime dependencies ship as bundled wheels and install into
#     /opt/vnc-remote-secure/venv at postinst with pip --no-index — Debian
#     system packages cannot satisfy pyproject constraints (pydantic 2.x is
#     absent before trixie) and an offline install must never need PyPI.
#   * the artifact is arch+python-version specific (binary wheels):
#     vnc-remote-secure_<ver>-1_<arch>-cp<xy>.deb — per-target builds run
#     on matching CI hosts (PKG-002/009).
#
# Usage: bash scripts/release/build_deb.sh [--outdir DIR]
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
PYTAG="$(python3 -c 'import sys; print(f"cp{sys.version_info.major}{sys.version_info.minor}")')"
DEBARCH="$(dpkg --print-architecture)"
STAMP="${VERSION}-1_${DEBARCH}-${PYTAG}"
PKG="vnc-remote-secure_${STAMP}"
STAGE="$(mktemp -d)/${PKG}"
trap 'rm -rf "$(dirname "$STAGE")"' EXIT

echo "== building ${PKG} (outdir: ${OUTDIR})"

# --- payload tree -----------------------------------------------------------
mkdir -p "${STAGE}/DEBIAN" \
         "${STAGE}/usr/share/vnc-remote-secure/wheels" \
         "${STAGE}/lib/systemd/system" \
         "${STAGE}/opt/vnc-remote-secure"

cp "${ROOT}/src/vnc_remote_secure/native/linux/systemd/vnc-remote.service" \
   "${STAGE}/lib/systemd/system/"
cp "${ROOT}/packaging/linux/install.sh" "${STAGE}/usr/share/vnc-remote-secure/"

# --- wheels: project + runtime deps, frozen for exactly this python ---------
echo "== resolving wheels for ${PYTAG}/${DEBARCH}"
WHEELHOUSE="${STAGE}/usr/share/vnc-remote-secure/wheels"

# --- project wheel: built once with pip wheel (pip download of a local
# tree re-builds interactively and behaves erratically) ------------------
echo "== building project wheel"
WHEEL_TMP="$(mktemp -d)"
python3 -m pip wheel --no-deps -w "${WHEEL_TMP}" "${ROOT}" --quiet
cp "${WHEEL_TMP}"/vnc_remote_secure-*.whl "${WHEELHOUSE}/" 2>/dev/null || \
cp "${WHEEL_TMP}"/vnc-remote-secure-*.whl "${WHEELHOUSE}/"
rm -rf "${WHEEL_TMP}"

python3 -m pip download \
    --dest "${WHEELHOUSE}" \
    --only-binary ':all:' \
    --python-version "${PYTAG#cp}" \
    -r <(python3 - <<PY
import tomllib
print("\n".join(tomllib.load(open("${ROOT}/pyproject.toml","rb"))["project"]["dependencies"]))
PY
) --quiet
ls "${WHEELHOUSE}" | wc -l | xargs echo "== wheels bundled:"

# --- control file (generated — no debhelper substitution) -------------------
cat > "${STAGE}/DEBIAN/control" <<EOF
Package: vnc-remote-secure
Version: ${VERSION}-1
Section: net
Priority: optional
Architecture: ${DEBARCH}
Maintainer: VNC Remote Secure Contributors <security@localhost>
Depends: python3 (>= 3.11), python3-venv, tigervnc-standalone-server, ffmpeg, websockify
Recommends: nginx, certbot
Description: Secure browser-based remote access
 Self-hosted remote access platform: browser VNC through noVNC,
 a web terminal, health monitoring, HTTPS/TLS, ephemeral shareable
 remote sessions with RBAC, MFA, rate limiting and hash-chained
 audit logging. Unified Python CLI (vnc-remote).
 Python runtime dependencies ship as bundled wheels and install into
 /opt/vnc-remote-secure/venv at postinst (pip --no-index, offline-safe).
 Built for ${DEBARCH} python ${PYTAG}.
EOF

# --- maintainer scripts ------------------------------------------------------
install -m 0755 /dev/stdin "${STAGE}/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
# Post-install: venv from bundled wheels (offline), service user, dirs,
# CLI symlink, systemd reload. OS-integration beyond this (firewall,
# certs, config) is owned by `vnc-remote install` — run it afterwards.
set -e
case "$1" in
    configure)
        APP=/opt/vnc-remote-secure
        WH=/usr/share/vnc-remote-secure/wheels
        if [ ! -x "$APP/venv/bin/pip" ]; then
            python3 -m venv "$APP/venv"
        fi
        # --no-index: the install must never depend on PyPI reachability.
        # shellcheck disable=SC2046
        "$APP/venv/bin/pip" install --quiet --no-index --find-links "$WH" \
            $(ls "$WH" | sed -n 's/^\([a-zA-Z0-9_.-]*\)-[0-9].*/\1/p' | tr '_' '-' | sort -u) \
            >/dev/null 2>&1 || \
        "$APP/venv/bin/pip" install --quiet --no-index --find-links "$WH" \
            vnc-remote-secure >/dev/null
        ln -sf "$APP/venv/bin/vnc-remote" /usr/local/bin/vnc-remote
        if ! getent passwd vnc-remote >/dev/null 2>&1; then
            useradd --system --no-create-home \
                --shell /usr/sbin/nologin vnc-remote || true
        fi
        mkdir -p /var/lib/vnc-remote-secure \
                 /var/log/vnc-remote-secure \
                 /etc/vnc-remote-secure
        chmod 700 /var/lib/vnc-remote-secure /etc/vnc-remote-secure
        chown -R vnc-remote:vnc-remote \
            /var/lib/vnc-remote-secure /var/log/vnc-remote-secure || true
        systemctl daemon-reload || true
        ;;
esac
exit 0
POSTINST

install -m 0755 /dev/stdin "${STAGE}/DEBIAN/prerm" <<'PRERM'
#!/bin/sh
# Pre-removal: stop the supervised stack before the files go away.
set -e
case "$1" in
    remove|deconfigure)
        if command -v vnc-remote >/dev/null 2>&1; then
            vnc-remote stop || true
        fi
        systemctl stop vnc-remote.service 2>/dev/null || true
        ;;
esac
exit 0
PRERM

install -m 0755 /dev/stdin "${STAGE}/DEBIAN/postrm" <<'POSTRM'
#!/bin/sh
# Post-removal: purge state only on `purge` — remove/upgrade keep
# /var/lib (sessions, backups, certs) and /etc config. The venv under
# /opt is package payload and always goes.
set -e
case "$1" in
    remove|deconfigure)
        rm -f /usr/local/bin/vnc-remote
        rm -rf /opt/vnc-remote-secure/venv
        systemctl daemon-reload || true
        ;;
    purge)
        rm -f /usr/local/bin/vnc-remote
        rm -rf /opt/vnc-remote-secure
        rm -rf /var/lib/vnc-remote-secure /var/log/vnc-remote-secure
        rm -rf /etc/vnc-remote-secure
        getent passwd vnc-remote >/dev/null 2>&1 && \
            userdel vnc-remote || true
        systemctl daemon-reload || true
        ;;
esac
exit 0
POSTRM

# --- permissions + build ------------------------------------------------------
find "${STAGE}" -type d -exec chmod 755 {} +
chmod 644 "${STAGE}/DEBIAN/control" \
          "${STAGE}/lib/systemd/system/vnc-remote.service" \
          "${STAGE}/usr/share/vnc-remote-secure/install.sh" \
          "${WHEELHOUSE}"/*.whl 2>/dev/null || true

mkdir -p "${OUTDIR}"
dpkg-deb --build --root-owner-group "${STAGE}" "${OUTDIR}/${PKG}.deb"
echo "== built: ${OUTDIR}/${PKG}.deb"
dpkg-deb --info "${OUTDIR}/${PKG}.deb" | grep -E 'Package|Version|Architecture' | sed 's/^/   /'
