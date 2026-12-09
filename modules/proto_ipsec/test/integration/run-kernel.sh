#!/bin/sh
set -eu
cd "$(dirname "$0")/../../../.."
out=$(mktemp -d /tmp/ims-ipsec-kernel.XXXXXX)
trap 'rm -rf "$out"' EXIT HUP INT TERM
${CC:-cc} -g -O1 -DUSE_PTHREAD_MUTEX -DSHM_MMAP -DHAVE_STDATOMIC -DQ_MALLOC -DPREFERRED_MALLOC_Q_MALLOC \
    -ffunction-sections -fdata-sections -Wl,--gc-sections \
    modules/proto_ipsec/test/integration/kernel.c -lmnl -pthread -o "$out/kernel"
# Send the test executable and its libmnl dependency through stdin. No host
# mounts or host network are exposed to the test container.
python3 modules/proto_ipsec/test/integration/kernel-container.py "$out/kernel"
