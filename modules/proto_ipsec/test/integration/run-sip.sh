#!/bin/sh
set -eu
cd "$(dirname "$0")/../../../.."
make -B -j4 opensips depends= > /tmp/ims-sip-core-build.log 2>&1
make -B -j4 modules 'modules=modules/tm modules/registrar modules/sl modules/signaling modules/usrloc modules/proto_ipsec' depends= > /tmp/ims-sip-modules-build.log 2>&1
python3 modules/proto_ipsec/test/integration/sip-container.py
