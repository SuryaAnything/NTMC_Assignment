# ./setup.py

import sys
import os
from setuptools import setup, Extension

try:
    import pybind11
except ImportError:
    print("Error: pybind11 is not installed.", file=sys.stderr)
    print("Please install it using: pip install pybind11", file=sys.stderr)
    sys.exit(1)

# --- Find OpenSSL ---
# Add common paths for different systems (Linux, macOS with Homebrew)
# You may need to add more paths if OpenSSL is installed elsewhere.
include_dirs = [
    'include',
    pybind11.get_include(),
    '/usr/include',
    '/usr/local/include',
    '/opt/homebrew/opt/openssl/include' # For Apple Silicon Macs
]
library_dirs = [
    '/usr/lib',
    '/usr/local/lib',
    '/opt/homebrew/opt/openssl/lib' # For Apple Silicon Macs
]

# Basic check to see if we can find the OpenSSL headers
found_ssl_header = any(os.path.exists(os.path.join(d, 'openssl/ssl.h')) for d in include_dirs)

if not found_ssl_header:
    print("="*60, file=sys.stderr)
    print("Error: OpenSSL headers (openssl/ssl.h) not found.", file=sys.stderr)
    print("Please install the OpenSSL development package for your system:", file=sys.stderr)
    print("  - Debian/Ubuntu: sudo apt-get install libssl-dev", file=sys.stderr)
    print("  - RHEL/CentOS:   sudo yum install openssl-devel", file=sys.stderr)
    print("  - macOS:         brew install openssl", file=sys.stderr)
    print("="*60, file=sys.stderr)
    sys.exit(1)
# --- End Find OpenSSL ---


cpp_args = ['-std=c++17', '-O2']

ext_modules = [
    Extension(
        # This is the name of the final .so or .pyd file
        'crypto_protocol',
        # List of all C++ source files to compile
        [
            'bind/bindings.cpp',
            '_cpp/node.cpp',
            '_cpp/registration_centre.cpp',
            '_cpp/crypto_utils.cpp'
        ],
        include_dirs=include_dirs,
        library_dirs=library_dirs,
        language='c++',
        extra_compile_args=cpp_args,
        libraries=['ssl', 'crypto'],
    ),
]

setup(
    name='crypto_protocol',
    version='0.1.0',
    author="NTMC",
    description='Python bindings for a C++ crypto protocol simulation',
    long_description='This package provides Python bindings for the C++ implementation of a secure communication protocol.',
    ext_modules=ext_modules,
    zip_safe=False,
    python_requires=">=3.7",
)