"""Local P-CSCF/S-CSCF/UE fixture; run only inside the isolated container."""
import os
import re
import select
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time

ROOT = Path('/tmp/ims-sip')
P, UE, UE2 = '198.18.0.1', '198.18.0.2', '198.18.0.3'

def scscf(sock):
    while True:
        data, peer = sock.recvfrom(65535)
        lines = data.decode().split('\r\n')
        print('S-CSCF received:', next(line for line in lines if line.startswith('CSeq:')), flush=True)
        wanted = ('via:', 'from:', 'to:', 'call-id:', 'cseq:', 'x-test-replace:')
        headers = [line for line in lines if line.lower().startswith(wanted)]
        headers = [line + ';tag=scscf' if line.lower().startswith('to:') else line
                   for line in headers]
        authenticated = 'response="00000000000000000000000000000000"' in data.decode()
        if authenticated:
            assert 'integrity-protected=yes' in data.decode(), data.decode()
        response = ['SIP/2.0 200 OK' if authenticated else 'SIP/2.0 401 Unauthorized', *headers]
        if authenticated:
            suffix = '2' if 'To: <sip:imsi2@ims.test>' in lines else ''
            response += [next(line for line in lines if line.startswith('Contact:')),
                         f'P-Associated-URI: <sip:imsi{suffix}@ims.test>, <sip:number{suffix}@ims.test>']
        else:
            response += [
                    'WWW-Authenticate: Digest realm="ims.test", nonce="YWJjZGVmZ2hpamtsbW5vcA==", '
                    'algorithm=AKAv1-MD5, ck="00000000000000000000000000000000", '
                    'ik="00000000000000000000000000000000"']
        response += ['Content-Length: 0', '', '']
        sock.sendto('\r\n'.join(response).encode(), peer)

def register(cseq=1, port=5062, verify=None, generation=0, challenge=False,
             ue_addr=UE, suffix='', contact_user='uuid', replace=False):
    lines = ['REGISTER sip:ims.test SIP/2.0',
             f'Via: SIP/2.0/UDP {ue_addr}:{port};branch=z9hG4bK-ims{suffix}-{cseq};rport',
             f'From: <sip:imsi{suffix}@ims.test>;tag=ue', f'To: <sip:imsi{suffix}@ims.test>',
             f'Call-ID: ims-kernel-registration{suffix}', f'CSeq: {cseq} REGISTER', 'Max-Forwards: 70',
             f'Contact: <sip:{contact_user}@{ue_addr}:41348>;expires=300',
             f'Authorization: Digest username="private{suffix}@ims.test", realm="ims.test", nonce="", '
             'uri="sip:ims.test", response="", algorithm=AKAv1-MD5',
             'Security-Client: ipsec-3gpp;alg=hmac-md5-96;ealg=null;prot=esp;mod=trans;'
             f'spi-c={200000 + generation * 2};spi-s={200001 + generation * 2};'
             f'port-c={42640 + generation};port-s=41348',
             'Supported: sec-agree', 'Content-Length: 0', '', '']
    if verify:
        lines.insert(-3, 'Security-Verify: ' + verify)
        if not challenge:
            lines = [line.replace('response=""', 'response="00000000000000000000000000000000"') for line in lines]
    if replace:
        lines.insert(-3, 'X-Test-Replace: yes')
    return '\r\n'.join(lines).encode()

def peer_policies(parameters, generation=0, ue_addr=UE):
    client_port = 42640 + generation
    pc, ps = int(parameters['port-c']), int(parameters['port-s'])
    flows = [('out', ue_addr, client_port, P, ps, int(parameters['spi-s'])),
             ('out', ue_addr, 41348, P, pc, int(parameters['spi-c'])),
             ('in', P, ps, ue_addr, client_port, 200000 + generation * 2),
             ('in', P, pc, ue_addr, 41348, 200001 + generation * 2)]
    for direction, src, sport, dst, dport, spi in flows:
        subprocess.run(['ip', 'xfrm', 'policy', 'add', 'dir', direction,
                        'src', src + '/32', 'dst', dst + '/32', 'proto', 'udp',
                        'sport', str(sport), 'dport', str(dport),
                        'tmpl', 'src', src, 'dst', dst, 'proto', 'esp',
                        'spi', str(spi), 'mode', 'transport', 'reqid', str(socket.htonl(spi))], check=True)
    return flows

def remove_peer_policies(flows):
    for direction, src, sport, dst, dport, _ in flows:
        subprocess.run(['ip', 'xfrm', 'policy', 'delete', 'dir', direction,
                        'src', src + '/32', 'dst', dst + '/32', 'proto', 'udp',
                        'sport', str(sport), 'dport', str(dport)], check=True)

def receive(sockets, with_peer=False):
    readable, _, _ = select.select(sockets, [], [], 4)
    assert readable, 'UE timed out waiting for protected SIP response'
    data, peer = readable[0].recvfrom(65535)
    return (data.decode(), readable[0], peer) if with_peer else data.decode()

def control(method, serial, extra=None, ue_addr=UE):
    lines = [f'{method} sip:number@ims.test SIP/2.0',
             f'Via: SIP/2.0/UDP {ue_addr}:5062;branch=z9hG4bK-control-{serial};rport',
             'From: <sip:tester@ims.test>;tag=test', 'To: <sip:number@ims.test>',
             f'Call-ID: control-{serial}', f'CSeq: {serial} {method}', 'Max-Forwards: 70']
    return '\r\n'.join(lines + ([extra] if extra else []) + ['Content-Length: 0', '', '']).encode()

def state_count():
    return sum(line.startswith('src ') for line in
               subprocess.check_output(['ip', 'xfrm', 'state'], text=True).splitlines())

def settle(expected):
    deadline = time.monotonic() + 10
    while state_count() != expected and time.monotonic() < deadline:
        time.sleep(.1)
    assert state_count() == expected, f'expected {expected} settled kernel SAs'

def security_server(response):
    verify = re.search(r'^Security-Server:\s*(.+)', response, re.I | re.M).group(1).strip()
    return verify, dict(re.findall(r'([\w-]+)=([^;\s]+)', verify))

def probe(ue, protected_server, serial, aor='number'):
    ue.sendto(control('OPTIONS', serial, f'X-Test-Aor: {aor}', ue.getsockname()[0]), (P, 5060))
    text, sock, peer = receive([protected_server], with_peer=True)
    assert text.startswith('OPTIONS '), text
    headers = [line for line in text.split('\r\n') if line.lower().startswith(
        ('via:', 'from:', 'to:', 'call-id:', 'cseq:'))]
    reply = '\r\n'.join(['SIP/2.0 200 OK', *headers, 'Content-Length: 0', '', ''])
    sock.sendto(reply.encode(), peer)
    assert receive([ue]).startswith('SIP/2.0 200')

def main():
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    for address in (P, UE, UE2):
        subprocess.run(['ip', 'addr', 'add', address + '/32', 'dev', 'lo'], check=True)
    subprocess.run([str(ROOT / 'opensips'), '-C', '-f', str(ROOT / 'sip.cfg')], check=True)
    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    upstream.bind((P, 6090))
    threading.Thread(target=scscf, args=(upstream,), daemon=True).start()
    log = (ROOT / 'opensips.log').open('w+')
    server = subprocess.Popen([str(ROOT / 'opensips'), '-F', '-f', str(ROOT / 'sip.cfg'),
                               '-m', '64', '-M', '16'], stdout=log, stderr=log,
                              start_new_session=True)
    try:
        time.sleep(1)
        assert server.poll() is None, 'P-CSCF exited during startup'
        ue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        ue.bind((UE, 5062)); ue.settimeout(3)
        ue.sendto(register(), (P, 5060))
        response = ue.recv(65535).decode()
        assert response.startswith('SIP/2.0 401'), response
        assert 'security-server:' in response.lower(), response
        assert 'ck=' not in response.lower() and 'ik=' not in response.lower(), response
        states = [line for line in subprocess.check_output(['ip', 'xfrm', 'state'], text=True).splitlines()
                  if line.startswith('src ')]
        policies = [line for line in subprocess.check_output(['ip', 'xfrm', 'policy'], text=True).splitlines()
                    if line.startswith('src ')]
        assert len(states) == len(policies) == 4, (states, policies)
        print('PASS: running P-CSCF forwards REGISTER/401, removes AKA keys, advertises Security-Server, installs four SAs/policies')
        verify, parameters = security_server(response)
        flows = peer_policies(parameters)
        protected_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        protected_client.bind((UE, 42640))
        protected_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        protected_server.bind((UE, 41348))
        bad_verify = re.sub(r'spi-c=\d+', f"spi-c={int(parameters['spi-c']) + 1}", verify)
        protected_client.sendto(register(2, 42640, bad_verify), (P, int(parameters['port-s'])))
        assert not select.select([protected_client, protected_server], [], [], .3)[0]
        assert state_count() == 4
        protected_client.sendto(register(3, 42640, verify), (P, int(parameters['port-s'])))
        registered = receive([protected_client, protected_server])
        assert registered.startswith('SIP/2.0 200'), registered
        print('PASS: protected REGISTER/Security-Verify completes registration with 200 OK')
        time.sleep(6)  # WT=2 plus timer/delete scheduling; contact owners remain
        assert state_count() == 4
        probe(ue, protected_server, 90, 'imsi')
        probe(ue, protected_server, 91, 'number')
        second_ue = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        second_ue.bind((UE2, 5062)); second_ue.settimeout(3)
        second_ue.sendto(register(ue_addr=UE2, suffix='2'), (P, 5060))
        second_response = receive([second_ue])
        assert second_response.startswith('SIP/2.0 401'), second_response
        second_verify, second_parameters = security_server(second_response)
        second_flows = peer_policies(second_parameters, ue_addr=UE2)
        second_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        second_client.bind((UE2, 42640))
        second_server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        second_server.bind((UE2, 41348))
        second_client.sendto(register(2, 42640, second_verify, ue_addr=UE2, suffix='2'),
                             (P, int(second_parameters['port-s'])))
        assert receive([second_client, second_server]).startswith('SIP/2.0 200')
        time.sleep(6)
        settle(8)
        probe(second_ue, second_server, 92, 'number2')
        print('PASS: second UE registered with an independent tunnel and working OPTIONS route')
        for generation in range(1, 9):
            cseq = generation * 2 + 3
            protected_client.sendto(register(cseq, 42639 + generation, verify,
                                            generation, challenge=True),
                                    (P, int(parameters['port-s'])))
            challenge = receive([protected_client, protected_server])
            assert challenge.startswith('SIP/2.0 401'), challenge
            new_verify, new_parameters = security_server(challenge)
            new_flows = peer_policies(new_parameters, generation)
            new_client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            new_client.bind((UE, 42640 + generation))
            new_client.sendto(register(cseq + 1, 42640 + generation, new_verify, generation),
                              (P, int(new_parameters['port-s'])))
            result = receive([new_client, protected_server])
            assert result.startswith('SIP/2.0 200'), result
            settle(8)
            remove_peer_policies(flows)
            protected_client.close()
            protected_client, verify, parameters, flows = new_client, new_verify, new_parameters, new_flows
            probe(ue, protected_server, 100 + generation)
            print(f'PASS: protected rekey {generation}, unchanged Contact, four settled SAs, working remaining-AOR route', flush=True)
        protected_client.sendto(register(21, 42648, verify, 8),
                                (P, int(parameters['port-s'])))
        assert receive([protected_client, protected_server]).startswith('SIP/2.0 200')
        time.sleep(6)
        assert state_count() == 8
        print('PASS: same-SA refresh preserves the context without accumulating contact owners')
        ue.sendto(control('MESSAGE', 200, 'X-Test-Remove: imsi'), (P, 5060))
        assert ue.recv(65535).startswith(b'SIP/2.0 200')
        assert state_count() == 8
        probe(ue, protected_server, 201)
        print('PASS: first IMPU removal preserves four SAs and delivers SIP OPTIONS through remaining IMPU')
        # Only one AOR remains: force-registration deletes its old Contact
        # before inserting the new Contact on this same SA and transaction.
        protected_client.sendto(register(22, 42648, verify, 8,
                                        contact_user='replacement', replace=True),
                                (P, int(parameters['port-s'])))
        assert receive([protected_client, protected_server]).startswith('SIP/2.0 200')
        time.sleep(6)
        settle(8)
        probe(ue, protected_server, 203)
        print('PASS: same-SA delete/insert replacement remains usable after transaction references drain')
        ue.sendto(control('MESSAGE', 202, 'X-Test-Remove: number'), (P, 5060))
        assert ue.recv(65535).startswith(b'SIP/2.0 200')
        settle(4)
        remove_peer_policies(flows)
        probe(second_ue, second_server, 204, 'number2')
        print('PASS: final first-UE removal preserves the second UE lookup and protected traffic')
        second_ue.sendto(control('MESSAGE', 205, 'X-Test-Remove: imsi2', UE2), (P, 5060))
        assert receive([second_ue]).startswith('SIP/2.0 200')
        settle(4)
        probe(second_ue, second_server, 206, 'number2')
        second_ue.sendto(control('MESSAGE', 207, 'X-Test-Remove: number2', UE2), (P, 5060))
        assert receive([second_ue]).startswith('SIP/2.0 200')
        settle(0)
        remove_peer_policies(second_flows)
        assert not subprocess.check_output(['ip', 'xfrm', 'policy']).strip()
        log.flush()
        diagnostics = (ROOT / 'opensips.log').read_text()
        errors = [line for line in diagnostics.splitlines() if 'ERROR:' in line or 'CRITICAL:' in line]
        assert len(errors) == 1 and 'invalid Security-Verify spi_c' in errors[0], errors
        assert 'invalid ref' not in diagnostics and 'could not find ctx' not in diagnostics
        assert 'could not find SA on port' not in diagnostics
        print('PASS: final IMPU removal reclaims all real kernel SAs')
    except BaseException:
        print(Path('/proc/net/snmp').read_text(), flush=True)
        print(Path('/proc/net/xfrm_stat').read_text(), flush=True)
        print(subprocess.check_output(['ip', '-s', 'xfrm', 'state'], text=True), flush=True)
        print(subprocess.check_output(['ip', '-s', 'xfrm', 'policy'], text=True), flush=True)
        log.flush(); print((ROOT / 'opensips.log').read_text()[-22000:], flush=True)
        raise
    finally:
        try:
            os.killpg(server.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        server.wait(timeout=5)

if __name__ == '__main__':
    main()
