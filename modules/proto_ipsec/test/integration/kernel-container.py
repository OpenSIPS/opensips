"""Run the native test in a disposable, network-isolated Docker namespace."""
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

binary = Path(sys.argv[1]).resolve()
dependencies = subprocess.check_output(["ldd", str(binary)], text=True)
match = re.search(r"libmnl\.so\.0 => (\S+)", dependencies)
if not match:
    raise SystemExit("cannot locate the test's libmnl dependency")
payload = io.BytesIO()
with tarfile.open(fileobj=payload, mode="w") as archive:
    archive.add(binary, arcname="kernel")
    archive.add(Path(match[1]).resolve(), arcname="libmnl.so.0")
program = """
import os, sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    archive.extractall('/tmp/ims-ipsec', filter='data')
env = dict(os.environ, IMS_ISOLATED_KERNEL_TEST='1', LD_LIBRARY_PATH='/tmp/ims-ipsec')
os.execve('/tmp/ims-ipsec/kernel', ['kernel'], env)
"""
subprocess.run([
    "docker", "run", "--rm", "--network", "none", "--cap-add", "NET_ADMIN",
    "--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,nodev", "-i",
    os.environ.get("IMS_KERNEL_TEST_IMAGE", "debian-codex:docker-access"),
    "python3", "-c", program,
], input=payload.getvalue(), check=True)
