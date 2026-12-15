#!/bin/sh
# Rustsploit one-line installer.
#
#   curl -fsSL https://raw.githubusercontent.com/s-b-repo/rustsploit/main/scripts/install.sh | sh
#
# What it does:
#   1. Installs build dependencies for your distro (apt / dnf / pacman / emerge)
#   2. Installs Rust via rustup if cargo is missing
#   3. Clones (or fast-forward updates) the repo into ~/.local/share/rustsploit/src
#   4. Builds the release binary (cargo build --release --locked)
#   5. Installs it to ~/.local/bin/rustsploit
#
# Overrides (environment):
#   RUSTSPLOIT_SRC       clone location   (default ~/.local/share/rustsploit/src)
#   RUSTSPLOIT_BIN_DIR   install dir      (default ~/.local/bin)
#   RUSTSPLOIT_FEATURES  extra cargo features, e.g. "vendored-openssl" for a
#                        static from-source OpenSSL instead of system libssl,
#                        or "io_uring" for the io_uring connect path.
#                        Empty (default) = default features (bluetooth+desktop).
set -eu

REPO_URL="https://github.com/s-b-repo/rustsploit.git"
SRC_DIR="${RUSTSPLOIT_SRC:-$HOME/.local/share/rustsploit/src}"
BIN_DIR="${RUSTSPLOIT_BIN_DIR:-$HOME/.local/bin}"
EXTRA_FEATURES="${RUSTSPLOIT_FEATURES:-}"

info() { printf '\n==> %s\n' "$*"; }
die() { printf '\nerror: %s\n' "$*" >&2; exit 1; }

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "need root or sudo to install build dependencies (or install them manually — see docs/Getting-Started.md)"
    SUDO="sudo"
fi

install_deps() {
    if command -v apt-get >/dev/null 2>&1; then
        info "Installing build dependencies (apt)"
        $SUDO apt-get update -qq
        # shellcheck disable=SC2086 # word splitting of $SUDO is intentional
        $SUDO apt-get install -y --no-install-recommends \
            build-essential pkg-config libssl-dev libdbus-1-dev cmake git curl
    elif command -v dnf >/dev/null 2>&1; then
        info "Installing build dependencies (dnf)"
        $SUDO dnf install -y gcc make pkgconf-pkg-config openssl-devel dbus-devel cmake git curl
    elif command -v pacman >/dev/null 2>&1; then
        info "Installing build dependencies (pacman)"
        $SUDO pacman -Sy --needed --noconfirm base-devel pkgconf openssl dbus cmake git curl
    elif command -v emerge >/dev/null 2>&1; then
        info "Installing build dependencies (emerge)"
        $SUDO emerge --quiet dev-libs/openssl dev-util/pkgconf sys-apps/dbus dev-build/cmake dev-vcs/git net-misc/curl
    else
        die "no supported package manager found (apt/dnf/pacman/emerge) — install the build deps manually, see docs/Getting-Started.md"
    fi
}

install_deps

if ! command -v cargo >/dev/null 2>&1; then
    info "cargo not found — installing Rust via rustup"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y >/dev/null
fi
# rustup installs into ~/.cargo/bin, which may not be on PATH in this shell.
if [ -f "$HOME/.cargo/env" ]; then
    # shellcheck disable=SC1091,SC1090
    . "$HOME/.cargo/env"
fi
command -v cargo >/dev/null 2>&1 || die "cargo still not on PATH after rustup; open a new shell and re-run"

info "Fetching rustsploit into $SRC_DIR"
if [ -d "$SRC_DIR/.git" ]; then
    git -C "$SRC_DIR" pull --ff-only
elif [ -e "$SRC_DIR" ] && [ -n "$(ls -A "$SRC_DIR" 2>/dev/null)" ]; then
    die "$SRC_DIR exists and is not a rustsploit clone — remove it or set RUSTSPLOIT_SRC to a fresh path"
else
    mkdir -p "$(dirname "$SRC_DIR")"
    git clone --depth 1 "$REPO_URL" "$SRC_DIR"
fi

info "Building release binary (this takes a while on first build — fat LTO)"
cd "$SRC_DIR"
if [ -n "$EXTRA_FEATURES" ]; then
    # shellcheck disable=SC2086 # RUSTSPLOIT_FEATURES is a word list by design
    cargo build --release --locked --features $EXTRA_FEATURES
else
    cargo build --release --locked
fi

info "Installing to $BIN_DIR/rustsploit"
mkdir -p "$BIN_DIR"
install -m 0755 "$SRC_DIR/target/release/rustsploit" "$BIN_DIR/rustsploit"

VER="$("$BIN_DIR/rustsploit" --version 2>/dev/null || echo 'installed ok')"
info "Done: $VER"
case ":$PATH:" in
    *":$BIN_DIR:"*) ;;
    *) printf '\n%s is not on your PATH — add it:\n  export PATH="%s:$PATH"\n' "$BIN_DIR" "$BIN_DIR" ;;
esac
printf '\nGet started:\n  rustsploit          # interactive shell\n  rustsploit --mcp    # MCP server for AI agents (docs/MCP-Integration.md)\n  rustsploit --api    # PQ-encrypted REST/WebSocket API\n'
