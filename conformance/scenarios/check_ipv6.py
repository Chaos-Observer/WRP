"""Address policy and real IPv6-only loopback transport regression."""
from ipaddress import IPv6Address
from pathlib import Path
import socket
import subprocess
import sys
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from ipv6_transport import endpoint, login, preflight, tcp6


def reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, OSError):
        return
    raise AssertionError('unexpected acceptance')


def run():
    blocked = ('192.168.1.1','10.0.0.1','127.0.0.1','8.8.8.8','::',
               '::1','::ffff:10.0.0.1','fe80::1','fe80::1%3','fd00::1',
               'ff02::1','2001:db8::1','3fff::1','2002::1','2001::1',
               '64:ff9b::c000:201','host.example')
    for value in blocked:
        reject(endpoint,value)
        reject(login,'test@'+value)
    assert login('test@[2606:4700:4700::1111]') == ('test','2606:4700:4700::1111')
    with patch('ipv6_transport.socket.socket') as factory:
        reject(preflight,['test@2606:4700:4700::1111','test@192.168.1.1'])
        factory.assert_not_called()
    for driver in ('ssh_election.py','ssh_quorum.py','peer_recovery.py'):
        result = subprocess.run([sys.executable,str(Path(__file__).resolve().parents[1] / driver),
                                 'test@192.0.2.1','unused','test@192.0.2.2','unused'],
                                capture_output=True,stdin=subprocess.DEVNULL,timeout=10)
        assert result.returncode and b'IPv6 preflight failed' in result.stderr, result.stderr
        assert b'Password' not in result.stderr
    with tcp6() as server, tcp6() as client:
        assert server.getsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY)==1
        server.settimeout(4)
        server.bind((endpoint('::1',local=True),0))
        server.listen(1)
        client.settimeout(4)
        client.connect(server.getsockname())
        accepted,remote=server.accept()
        with accepted:
            assert accepted.family==socket.AF_INET6 and IPv6Address(remote[0]).is_loopback
            accepted.settimeout(4)
            client.sendall(b'6')
            assert accepted.recv(1)==b'6'
    print(f'PASS: IPv6-only loopback TCP, {len(blocked)} rejected remote targets')


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('enable assertions')
    run()
