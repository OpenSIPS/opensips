#!/bin/sh
set -eu
cd "$(dirname "$0")/../../../.."
out=$(mktemp -d /tmp/ims-ipsec-test.XXXXXX)
trap 'rm -rf "$out"' EXIT HUP INT TERM
for suite in lifecycle callbacks lookups metadata users cleanup; do
${CC:-cc} -g -O1 -DUSE_PTHREAD_MUTEX -DSHM_MMAP -DHAVE_STDATOMIC -DQ_MALLOC -DPREFERRED_MALLOC_Q_MALLOC \
    -ffunction-sections -fdata-sections -Wl,--gc-sections \
    -fsanitize=address,undefined -fno-omit-frame-pointer --param=asan-globals=0 \
    modules/proto_ipsec/test/integration/"$suite".c -lmnl -pthread -o "$out/$suite"
ASAN_OPTIONS=detect_leaks=1 "$out/$suite"
done
