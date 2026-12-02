#!/bin/sh
# Sigil test runner. Builds the test binary and runs it.
# Exit 0 when every test passes.
set -e
cd "$(dirname "$0")/.."
mkdir -p tests/out
cc -std=c11 -O2 -Wall -Wextra -g -Isrc -Itests \
    tests/test_sigil.c -o tests/out/test_sigil libsigil.a
./tests/out/test_sigil
