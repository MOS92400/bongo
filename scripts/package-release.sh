#!/usr/bin/env bash
#
# package-release.sh — build standalone binary release zips for Bongo.
#
# Produces, under dist/, one server zip per Linux OS/arch containing the two
# static binaries plus the example config, systemd unit and install guide —
# everything a first-time user needs to install and run a server without Docker
# or a build toolchain. It also produces one bongo-import-only zip per client
# OS/arch (Linux, macOS, Windows; amd64 and arm64).
#
# Overrides: PLATFORMS (server zips; may be empty), IMPORT_PLATFORMS (import
# zips; may be empty) and DIST_DIR (output directory, removed first).
#
# Usage:
#   scripts/package-release.sh [version]
#
# The version defaults to `git describe` (or "dev"). It is baked into the
# binaries via -ldflags and used in the zip names.
set -euo pipefail

cd "$(dirname "$0")/.."
REPO_ROOT="$(pwd)"

VERSION="${1:-$(git describe --tags --exact-match 2>/dev/null || echo dev)}"
COMMIT="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
VERSION_PKG="github.com/bongo-project/bongo/internal/version"
LDFLAGS="-s -w -X ${VERSION_PKG}.Version=${VERSION} -X ${VERSION_PKG}.Commit=${COMMIT} -X ${VERSION_PKG}.Date=${DATE}"

# Linux amd64 and arm64 by default; override with PLATFORMS="linux/amd64 ...".
# An explicitly empty value builds none (no colon in the expansion).
PLATFORMS="${PLATFORMS-linux/amd64 linux/arm64}"
# bongo-import for every client OS; override with IMPORT_PLATFORMS="...".
IMPORT_PLATFORMS="${IMPORT_PLATFORMS-linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64}"

DIST="${DIST_DIR-${REPO_ROOT}/dist}"
if [ -z "${DIST}" ] || [ "${DIST}" = "/" ]; then
  echo "error: refusing to use '${DIST}' as the dist directory" >&2
  exit 1
fi
rm -rf "${DIST}"
mkdir -p "${DIST}"

# Prefer the `zip` tool; fall back to python3's zipfile if it is not installed.
make_zip() {
  local name="$1"
  if command -v zip >/dev/null 2>&1; then
    ( cd "${DIST}" && zip -qr "${name}.zip" "${name}" )
  elif command -v python3 >/dev/null 2>&1; then
    ( cd "${DIST}" && python3 -m zipfile -c "${name}.zip" "${name}" )
  else
    echo "error: need either 'zip' or 'python3' to build the archive" >&2
    exit 1
  fi
  rm -rf "${DIST}/${name}"
  echo "  -> ${name}.zip"
}

# Only the server needs generated templ code; bongo-import does not.
if [ -n "${PLATFORMS}" ]; then
  echo "Generating templ..."
  templ generate >/dev/null
fi

# go build accepts -X for a symbol that does not exist without a word, so a
# wrong VERSION_PKG would ship binaries that all report "dev". Every binary gets
# the same LDFLAGS: build the server once for this machine and check that it
# reports the requested version before packaging anything.
check_dir="$(mktemp -d)"
trap 'rm -rf "${check_dir}"' EXIT
HOST_GOOS="$(go env GOHOSTOS)"
HOST_GOARCH="$(go env GOHOSTARCH)"
check_bin="${check_dir}/bongo$(GOOS="${HOST_GOOS}" go env GOEXE)"
echo "Checking the version baked into the binaries..."
CGO_ENABLED=0 GOOS="${HOST_GOOS}" GOARCH="${HOST_GOARCH}" \
  go build -trimpath -ldflags "${LDFLAGS}" -o "${check_bin}" ./cmd/bongo
reported="$("${check_bin}" version)"
case "${reported}" in
  "bongo ${VERSION} "*) ;;
  *)
    echo "ERROR: a binary built for ${VERSION} reports '${reported}'." >&2
    echo "       Check VERSION_PKG (${VERSION_PKG}) against internal/version." >&2
    exit 1
    ;;
esac

for platform in ${PLATFORMS}; do
  GOOS="${platform%/*}"
  GOARCH="${platform#*/}"
  name="bongo_${VERSION}_${GOOS}_${GOARCH}"
  stage="${DIST}/${name}"
  mkdir -p "${stage}"

  echo "Building ${name}..."
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
    go build -trimpath -ldflags "${LDFLAGS}" -o "${stage}/bongo" ./cmd/bongo
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
    go build -trimpath -ldflags "${LDFLAGS}" -o "${stage}/bongo-import" ./cmd/bongo-import

  # Bundle the operator-facing files.
  cp "${REPO_ROOT}/deploy/bongo.example.hcl" "${stage}/bongo.example.hcl"
  cp "${REPO_ROOT}/deploy/bongo.service"  "${stage}/bongo.service"
  cp "${REPO_ROOT}/docs/install.md"          "${stage}/INSTALL.md"
  # README: what this is, known limitations, how to report problems and the
  # licence. INSTALL.md covers installation only.
  cp "${REPO_ROOT}/deploy/release-README.md" "${stage}/README.md"
  # AGPL-3.0: the licence and third-party notices travel with the binaries.
  cp "${REPO_ROOT}/LICENSE"                  "${stage}/LICENSE"
  cp "${REPO_ROOT}/THIRD_PARTY_NOTICES.md"   "${stage}/THIRD_PARTY_NOTICES.md"

  # The README ships with deliberate placeholders. Building a release with them
  # still in it would hand testers a file telling them to contact
  # FEEDBACK_CONTACT_GOES_HERE, so fail loudly instead. Set ALLOW_PLACEHOLDER_README=1
  # to build a local package while testing the packaging itself.
  if grep -q "GOES_HERE\|REPLACE BEFORE SHARING" "${stage}/README.md"; then
    if [ "${ALLOW_PLACEHOLDER_README:-0}" != "1" ]; then
      echo "ERROR: deploy/release-README.md still contains placeholders." >&2
      echo "       Fill in the contact address and terms, or set" >&2
      echo "       ALLOW_PLACEHOLDER_README=1 to build anyway." >&2
      exit 1
    fi
    echo "  WARNING: packaging with placeholder README (ALLOW_PLACEHOLDER_README=1)"
  fi

  make_zip "${name}"
done

for platform in ${IMPORT_PLATFORMS}; do
  GOOS="${platform%/*}"
  GOARCH="${platform#*/}"
  name="bongo-import_${VERSION}_${GOOS}_${GOARCH}"
  stage="${DIST}/${name}"
  bin="bongo-import"
  if [ "${GOOS}" = "windows" ]; then bin="bongo-import.exe"; fi
  mkdir -p "${stage}"

  echo "Building ${name}..."
  CGO_ENABLED=0 GOOS="${GOOS}" GOARCH="${GOARCH}" \
    go build -trimpath -ldflags "${LDFLAGS}" -o "${stage}/${bin}" ./cmd/bongo-import

  cp "${REPO_ROOT}/LICENSE"                "${stage}/LICENSE"
  cp "${REPO_ROOT}/THIRD_PARTY_NOTICES.md" "${stage}/THIRD_PARTY_NOTICES.md"
  # The install section of the import guide doubles as the zip's README.
  cp "${REPO_ROOT}/docs/importing.md"      "${stage}/README.md"
  make_zip "${name}"
done

echo
echo "Done. Release artifacts:"
ls -1 "${DIST}"
