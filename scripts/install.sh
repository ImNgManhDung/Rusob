#!/usr/bin/env sh
set -eu

REPO="${RUSOB_REPO:-ImNgManhDung/Rusob}"
INSTALL_DIR="${RUSOB_INSTALL_DIR:-${HOME}/.local/bin}"
VERSION="${RUSOB_VERSION:-latest}"

log() {
    printf '[rusob-install] %s\n' "$1"
}

fail() {
    printf '[rusob-install] error: %s\n' "$1" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "Required command not found: $1"
}

validate_repo() {
    case "$1" in
        *..*) fail "Invalid RUSOB_REPO: path traversal not allowed" ;;
    esac
    printf '%s' "$1" | LC_ALL=C grep -Eq '^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$' \
        || fail "Invalid RUSOB_REPO '$1': expected '<owner>/<name>'"
}

validate_version() {
    case "$1" in
        *..*) fail "Invalid RUSOB_VERSION: path traversal not allowed" ;;
    esac
    printf '%s' "$1" | LC_ALL=C grep -Eq '^(latest|v?[0-9A-Za-z._-]+)$' \
        || fail "Invalid RUSOB_VERSION '$1': unexpected characters"
}

detect_linux_libc() {
    if [ -n "${RUSOB_LIBC:-}" ]; then
        case "$RUSOB_LIBC" in
            gnu|musl) echo "$RUSOB_LIBC" ;;
            *) fail "Invalid RUSOB_LIBC '$RUSOB_LIBC': expected 'gnu' or 'musl'" ;;
        esac
        return
    fi
    if ls /lib/ld-musl-*.so.1 >/dev/null 2>&1 || (ldd --version 2>&1 | grep -qi musl); then
        echo "musl"
    else
        echo "gnu"
    fi
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)
            libc="$(detect_linux_libc)"
            case "$arch" in
                x86_64|amd64) echo "x86_64-unknown-linux-${libc}" ;;
                aarch64|arm64) echo "aarch64-unknown-linux-${libc}" ;;
                *) fail "Unsupported Linux architecture: $arch" ;;
            esac
            ;;
        Darwin)
            # Detect Apple Silicon even when shell runs under Rosetta 2
            if [ "$arch" = "x86_64" ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || echo 0)" = "1" ]; then
                arch="arm64"
            fi
            case "$arch" in
                x86_64) echo "x86_64-apple-darwin" ;;
                arm64|aarch64) echo "aarch64-apple-darwin" ;;
                *) fail "Unsupported macOS architecture: $arch" ;;
            esac
            ;;
        *)
            fail "Unsupported OS: $os (use install.ps1 on Windows)"
            ;;
    esac
}

verify_sha256() {
    archive_path="$1"
    sums_path="$2"
    archive_name="$(basename "$archive_path")"
    expected="$(awk -v name="$archive_name" '{
        gsub(/\r$/, "");
        f = $2;
        sub(/^\*/, "", f);
        sub(/^\.\//, "", f);
        if (f == name) {
            print tolower($1);
            exit;
        }
    }' "$sums_path")"
    if [ -z "$expected" ]; then
        fail "Checksum entry not found for $archive_name in SHA256SUMS.txt (set RUSOB_SKIP_VERIFY=1 to bypass)"
    fi

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$archive_path" | awk '{print tolower($1)}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$archive_path" | awk '{print tolower($1)}')"
    else
        fail "Neither sha256sum nor shasum found; cannot verify SHA256 checksum (set RUSOB_SKIP_VERIFY=1 to bypass)"
    fi

    [ "$actual" = "$expected" ] || fail "SHA256 mismatch for $archive_name (expected $expected, got $actual)"
    log "Verified SHA256 checksum"
}

need_cmd curl
need_cmd tar
need_cmd uname
need_cmd install

validate_repo "$REPO"
validate_version "$VERSION"

target="$(detect_target)"
if [ "$VERSION" = "latest" ]; then
    effective_url="$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
    VERSION="$(printf '%s' "$effective_url" | sed -n 's#.*/releases/tag/\([^/?#]*\).*#\1#p')"
    [ -n "$VERSION" ] || fail "Could not resolve latest release tag from GitHub repo '${REPO}'"
    validate_version "$VERSION"
fi

pkg_name="rusob-${VERSION}-${target}"
archive_name="${pkg_name}.tar.gz"
base_url="https://github.com/${REPO}/releases/download/${VERSION}"

tmp_dir="$(mktemp -d)"
trap 'rm -rf "$tmp_dir"' EXIT INT TERM

log "Downloading ${archive_name}..."
curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/${archive_name}" -o "${tmp_dir}/${archive_name}"
if [ "${RUSOB_SKIP_VERIFY:-0}" = "1" ]; then
    printf '[rusob-install] WARNING: RUSOB_SKIP_VERIFY=1 set; skipping SHA256 verification!\n' >&2
else
    curl --proto '=https' --tlsv1.2 -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmp_dir}/SHA256SUMS.txt" \
        || fail "Failed to download SHA256SUMS.txt (set RUSOB_SKIP_VERIFY=1 to bypass)"
    verify_sha256 "${tmp_dir}/${archive_name}" "${tmp_dir}/SHA256SUMS.txt"
fi

tar -xzf "${tmp_dir}/${archive_name}" -C "${tmp_dir}"
mkdir -p -- "${INSTALL_DIR}"
install -m 755 -- "${tmp_dir}/${pkg_name}/rust-obfuscator" "${INSTALL_DIR}/rust-obfuscator"
install -m 755 -- "${tmp_dir}/${pkg_name}/cargo-obf" "${INSTALL_DIR}/cargo-obf"

log "Installed rust-obfuscator and cargo-obf to ${INSTALL_DIR}"
case ":${PATH}:" in
    *":${INSTALL_DIR}:"*) ;;
    *) log "Add ${INSTALL_DIR} to your PATH: export PATH=\"${INSTALL_DIR}:\$PATH\"" ;;
esac

