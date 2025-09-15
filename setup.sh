#!/usr/bin/env bash

# Exit on error, undefined variable, or failed pipe
set -euo pipefail

# Basic error handler
trap 'echo "[ERROR] at line $LINENO" >&2; exit 1' ERR

# Usage/help function
usage() {
    echo "Usage: $0 [options]"
    echo ""
    echo "Options:"
    echo "  -h, --help     Show this help message and exit"
    exit 0
}

# Parse arguments
for arg in "$@"; do
    case $arg in
        -h|--help)
            usage
            ;;
        *)
            echo "Unknown argument: $arg" >&2
            usage
            ;;
    esac
done

# Ensure virtual environment
ensure_venv() {
    if [ ! -d "venv" ]; then
        echo "[INFO] Creating Python virtual environment..."
        python3 -m venv venv
    else
        echo "[INFO] Virtual environment already exists."
    fi
    # Activate venv automatically
    # shellcheck disable=SC1091
    source venv/bin/activate
    echo "[INFO] Virtual environment activated."
}

# Ensure system update and required packages
install_system_packages() {
    echo "[INFO] Updating system packages..."
    sudo apt-get update -y
    sudo apt-get upgrade -y

    echo "[INFO] Installing required system dependencies..."
    sudo apt-get install -y \
        libssl-dev \
        make \
        libmosquitto-dev \
        git \
        build-essential \
        cmake
}

# Ensure Python packages
install_python_packages() {
    echo "[INFO] Installing required Python packages..."
    pip install -r requirments.txt
}

# Install Charm Crypto from GitHub
install_charm_crypto() {
    echo "[INFO] Installing Charm Crypto..."
    if [ ! -d "charm" ]; then
        git clone https://github.com/JHUISI/charm.git
    fi
    pushd charm >/dev/null
    ./configure.sh
    make
    make install
    popd >/dev/null
    echo "[INFO] Charm Crypto installed."
}

# Main entry
main() {
    echo "[INFO] Running setup..."
    ensure_venv
    install_system_packages
    install_python_packages
    install_charm_crypto
    echo "[INFO] Setup complete."
}

main "$@"
