#!/bin/bash
set -e

# Go to project root (directory of this script)
cd "$(dirname "$0")"

# Create build directory if not exists
if [ ! -d build ]; then
  mkdir build
fi

cd build

# Run cmake
cmake ..

# Build with all cores
make -j"$(nproc)"

# Run the program
echo "=== Running auth_demo ==="
./auth_demo
