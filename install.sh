#!/bin/sh
set -eu

REPO="josemussa/outbox-cli"
BIN_NAME="outbox"

# Detect OS
OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$OS" in
  darwin|linux) ;;
  *)
    echo "Unsupported OS: $OS (download manually from https://github.com/$REPO/releases)" >&2
    exit 1
    ;;
esac

# Detect architecture
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *)
    echo "Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

# Resolve latest release tag via redirect (avoids GitHub API rate limits)
if [ -n "${OUTBOX_VERSION:-}" ]; then
  TAG="$OUTBOX_VERSION"
else
  LATEST_URL="$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest")"
  TAG="${LATEST_URL##*/}"
fi

if [ -z "$TAG" ] || [ "$TAG" = "latest" ]; then
  echo "Could not resolve latest release tag for $REPO" >&2
  exit 1
fi

ARCHIVE="${BIN_NAME}_${TAG}_${OS}_${ARCH}.tar.gz"
BASE_URL="https://github.com/$REPO/releases/download/${TAG}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "Downloading ${BIN_NAME} ${TAG} (${OS}/${ARCH})..."
curl -fsSL "${BASE_URL}/${ARCHIVE}" -o "${TMP_DIR}/${ARCHIVE}"
curl -fsSL "${BASE_URL}/checksums.txt" -o "${TMP_DIR}/checksums.txt"

# Verify SHA-256 checksum
EXPECTED="$(grep " ${ARCHIVE}\$" "${TMP_DIR}/checksums.txt" | awk '{print $1}')"
if [ -z "$EXPECTED" ]; then
  echo "Checksum entry not found for ${ARCHIVE}" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE}" | awk '{print $1}')"
else
  echo "Warning: neither sha256sum nor shasum found; skipping checksum verification" >&2
  ACTUAL="$EXPECTED"
fi

if [ "$EXPECTED" != "$ACTUAL" ]; then
  echo "Checksum mismatch for ${ARCHIVE} (expected ${EXPECTED}, got ${ACTUAL})" >&2
  exit 1
fi

tar -xzf "${TMP_DIR}/${ARCHIVE}" -C "${TMP_DIR}"

# Pick install directory
if [ -n "${INSTALL_DIR:-}" ]; then
  DEST_DIR="$INSTALL_DIR"
elif [ -w "/usr/local/bin" ]; then
  DEST_DIR="/usr/local/bin"
else
  DEST_DIR="${HOME}/.local/bin"
fi

mkdir -p "$DEST_DIR"
mv "${TMP_DIR}/${BIN_NAME}" "${DEST_DIR}/${BIN_NAME}"
chmod 755 "${DEST_DIR}/${BIN_NAME}"

echo "Installed ${BIN_NAME} ${TAG} to ${DEST_DIR}/${BIN_NAME}"
case ":${PATH}:" in
  *":${DEST_DIR}:"*) ;;
  *)
    echo "Note: add ${DEST_DIR} to your PATH:"
    echo "  export PATH=\"${DEST_DIR}:\$PATH\""
    ;;
esac
"${DEST_DIR}/${BIN_NAME}" version
