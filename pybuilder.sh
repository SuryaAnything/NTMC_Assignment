#!/bin/bash

# Exit immediately if a command exits with a non-zero status.
set -e

# --- Configuration ---
# The name of your virtual environment directory.
VENV_DIR="venv"

# --- Script Start ---
echo "🚀 Starting the build and installation script..."

# 1. Check for and activate the virtual environment
if [ ! -d "$VENV_DIR" ]; then
    echo "❌ Error: Virtual environment directory '$VENV_DIR' not found."
    echo "Please create it first by running: python3 -m venv $VENV_DIR"
    exit 1
fi

echo "✅ Activating the virtual environment..."
source "$VENV_DIR/bin/activate"

# 2. Build the package
# This runs the 'setup.py' and creates the 'dist' and 'build' directories.
echo "📦 Building the package using 'python -m build'..."
python -m build

# 3. Install the newly built package
# The wildcard '*.whl' automatically picks the wheel file from the 'dist' directory.
# --force-reinstall ensures that the latest build overwrites any previous installation.
echo "⚙️ Installing the package from the wheel file..."
pip install dist/*.whl --force-reinstall

echo "🎉 Build and installation complete!"
echo "You can now run your Python scripts."