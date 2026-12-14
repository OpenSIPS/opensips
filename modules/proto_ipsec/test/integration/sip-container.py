"""Package the built P-CSCF and fixtures into a disposable Docker namespace."""
import io
import os
from pathlib import Path
import re
import subprocess
import tarfile

root = Path(__file__).resolve().parents[4]
files = {root / 'opensips': 'opensips'}
for module in ('tm', 'sl', 'signaling', 'registrar', 'usrloc', 'proto_ipsec'):
    files[root / 'modules' / module / (module + '.so')] = 'modules/' + module + '.so'
dependencies = {}
for binary in files:
    for name, path in re.findall(r'(\S+) => (/\S+)', subprocess.check_output(['ldd', str(binary)], text=True)):
        if name not in ('libc.so.6', 'libm.so.6', 'libdl.so.2', 'libpthread.so.0', 'libresolv.so.2'):
            dependencies[Path(path).resolve()] = name
files.update(dependencies)
for filename in ('sip.cfg', 'sip-driver.py'):
    files[Path(__file__).with_name(filename)] = filename
payload = io.BytesIO()
with tarfile.open(fileobj=payload, mode='w') as archive:
    for path, name in files.items():
        archive.add(path, arcname=name)
program = """
import os, sys, tarfile
with tarfile.open(fileobj=sys.stdin.buffer, mode='r|') as archive:
    archive.extractall('/tmp/ims-sip', filter='data')
os.environ['LD_LIBRARY_PATH'] = '/tmp/ims-sip'
os.execve(sys.executable, [sys.executable, '/tmp/ims-sip/sip-driver.py'], os.environ)
"""
subprocess.run([
    'docker', 'run', '--rm', '--network', 'none', '--cap-add', 'NET_ADMIN',
    '--sysctl', 'net.ipv4.conf.lo.disable_xfrm=0',
    '--sysctl', 'net.ipv4.conf.lo.disable_policy=0',
    '--read-only', '--tmpfs', '/tmp:rw,exec,nosuid,nodev', '-i',
    os.environ.get('IMS_KERNEL_TEST_IMAGE', 'debian-codex:docker-access'),
    'python3', '-c', program,
], input=payload.getvalue(), check=True)
