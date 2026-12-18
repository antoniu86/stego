#!/bin/bash
# install.sh — Install or update stego system-wide (requires sudo)
# Normal users can run the scripts directly from the cli/ folder without installing.

set -e

INSTALL_DIR="/usr/local/share/stego"
BIN_DIR="/usr/local/bin"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/cli"

# ── Colours ────────────────────────────────────────────────────────────────────
RED='\033[91m'
GREEN='\033[92m'
YELLOW='\033[93m'
BOLD='\033[1m'
RESET='\033[0m'

info()    { echo -e "${GREEN}[+]${RESET} $*"; }
warn()    { echo -e "${YELLOW}[!]${RESET} $*"; }
error()   { echo -e "${RED}[✗]${RESET} $*" >&2; }
section() { echo -e "\n${BOLD}── $* ──${RESET}"; }

# ── Require sudo ───────────────────────────────────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    error "This installer must be run with sudo."
    echo ""
    echo "  sudo bash install.sh"
    echo ""
    echo "To use stego without installing, run scripts directly:"
    echo "  python3 cli/cli.py --help"
    exit 1
fi

# ── Verify source scripts exist ────────────────────────────────────────────────
for f in core.py cli.py __init__.py; do
    if [[ ! -f "${SCRIPT_DIR}/${f}" ]]; then
        error "Missing source file: ${SCRIPT_DIR}/${f}"
        error "Run this script from the root of the stego repository."
        exit 1
    fi
done

# ── Fresh install or update? ───────────────────────────────────────────────────
echo ""
if [[ -f "${BIN_DIR}/stego" ]]; then
    echo -e "${BOLD}Stego — Update${RESET}"
    echo "An existing installation was found at ${INSTALL_DIR}."
    echo ""
    read -r -p "Update stego to the current version? [Y/n] " choice
    choice="${choice:-Y}"
    if [[ ! "$choice" =~ ^[Yy]$ ]]; then
        echo "Aborted."
        exit 0
    fi
    MODE="update"
else
    echo -e "${BOLD}Stego — System Installer${RESET}"
    MODE="install"
fi

echo "Installing to: ${INSTALL_DIR}"
echo "Command:       ${BIN_DIR}/stego"
echo ""

# ── Install system dependencies ────────────────────────────────────────────────
section "Installing dependencies"

# stego 2 needs cryptography 44 or newer (for Argon2id). Debian 12 and
# Ubuntu 24.04 ship older ones, and their pip refuses to install into the
# system Python, so in that case stego gets a private copy in a venv.
has_argon2() {
    "$1" -c 'from cryptography.hazmat.primitives.kdf.argon2 import Argon2id' 2>/dev/null
}

apt-get update -qq

info "Installing python3..."
apt-get install -y python3 -qq

apt-get install -y python3-cryptography -qq 2>/dev/null || true

mkdir -p "${INSTALL_DIR}"
if has_argon2 python3; then
    # An absolute path, so the launcher cannot pick up another python3 from
    # the user's PATH (pyenv, conda, Homebrew) that lacks cryptography 44.
    PYTHON="$(command -v python3)"
    rm -rf "${INSTALL_DIR:?}/venv"
    info "cryptography is new enough; using the system Python."
else
    warn "The system's cryptography is older than 44; installing a private copy for stego..."
    apt-get install -y python3-venv -qq
    rm -rf "${INSTALL_DIR:?}/venv"
    python3 -m venv "${INSTALL_DIR}/venv"
    "${INSTALL_DIR}/venv/bin/pip" install --quiet "cryptography>=44"
    PYTHON="${INSTALL_DIR}/venv/bin/python3"
    if ! has_argon2 "${PYTHON}"; then
        error "Could not install cryptography 44 or newer."
        exit 1
    fi
    info "cryptography installed in ${INSTALL_DIR}/venv."
fi

# ── Copy scripts to system folder ──────────────────────────────────────────────
section "Copying scripts"

mkdir -p "${INSTALL_DIR}"
cp "${SCRIPT_DIR}/core.py"       "${INSTALL_DIR}/core.py"
cp "${SCRIPT_DIR}/cli.py"        "${INSTALL_DIR}/cli.py"
cp "${SCRIPT_DIR}/__init__.py"   "${INSTALL_DIR}/__init__.py"

chmod 755 "${INSTALL_DIR}/cli.py"
chmod 644 "${INSTALL_DIR}/core.py"
chmod 644 "${INSTALL_DIR}/__init__.py"

info "Scripts copied to ${INSTALL_DIR}"

# ── Create launcher command ────────────────────────────────────────────────────
section "Registering command"

cat > "${BIN_DIR}/stego" << EOF
#!/bin/bash
exec ${PYTHON} ${INSTALL_DIR}/cli.py "\$@"
EOF

chmod 755 "${BIN_DIR}/stego"

info "Registered: stego"

# ── Done ───────────────────────────────────────────────────────────────────────
echo ""
if [[ "$MODE" == "update" ]]; then
    echo -e "${GREEN}${BOLD}Update complete!${RESET}"
else
    echo -e "${GREEN}${BOLD}Installation complete!${RESET}"
fi
echo ""
echo "  stego --help"
echo "  stego hide photo.jpg secret.txt -o hidden.jpg"
echo "  stego show hidden.jpg -o recovered/"
echo "  stego scan /path/to/files -r"
echo ""
