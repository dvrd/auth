#!/usr/bin/env python3
"""Test proxy identity and actual auth admission over owned Saba sockets."""
import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import queue
import subprocess
import tempfile
import threading


@contextlib.contextmanager
def server(binary, mode):
    env = os.environ.copy()
    env['AUTH_TEST_PROXY'] = mode
    proc = subprocess.Popen([str(binary)], env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    pending = queue.Queue()
    def read():
        for line in proc.stdout:
            pending.put(line)
    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    try:
        line = pending.get(timeout=10)
        assert line.startswith('ready '), line
        port = int(line.split()[1])
        yield port
        proc.stdin.write('s'); proc.stdin.flush()
        proc.wait(timeout=10); reader.join(timeout=2)
        errors = proc.stderr.read()
        assert proc.returncode == 0, errors
        assert 'ERROR: AddressSanitizer' not in errors, errors
    finally:
        if proc.poll() is None:
            proc.kill(); proc.wait(timeout=5)
        for pipe in [proc.stdin, proc.stdout, proc.stderr]:
            pipe.close()


def request(port, fields, method='POST'):
    # Separate sockets still share the same resolved per-peer quota.
    with contextlib.closing(http.client.HTTPConnection('127.0.0.1', port, timeout=8)) as conn:
        path = '/api/v1/accounts' if method == 'POST' else '/api/v1/auth/config'
        conn.putrequest(method, path)
        for name, value in fields:
            conn.putheader(name, value)
        if method == 'POST':
            conn.putheader('Content-Type', 'application/json')
            conn.putheader('Content-Length', '2')
        conn.endheaders(b'{}' if method == 'POST' else None)
        response = conn.getresponse()
        response.read()
        if response.status == 429:
            assert response.getheader('Retry-After') is not None
        return response.status


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--odin', required=True)
    parser.add_argument('--shared')
    parser.add_argument('--sanitize', choices=['address', 'thread', 'none'])
    args = parser.parse_args()
    groups = []
    source = Path(__file__).resolve().parent/'testdata/server'
    with tempfile.TemporaryDirectory(prefix='auth-proxy-') as work:
        binary = Path(work)/'server'
        command = [args.odin, 'build', str(source), '-warnings-as-errors', '-out:'+str(binary)]
        if args.shared:
            command.append('-collection:shared='+args.shared)
        if args.sanitize and args.sanitize != 'none':
            command.append('-sanitize:'+args.sanitize)
        subprocess.run(command, check=True, timeout=60)
        for mode in ['', 'untrusted']:
            with server(binary, mode) as port:
                assert request(port, [('X-Forwarded-For', 'garbage')], 'GET') == 200
                statuses = [request(port, [('X-Forwarded-For', f'192.0.2.{i+1}')]) for i in range(31)]
                assert statuses == [400]*30 + [429], (mode, statuses)
            groups.append('socket peer default/spoof rejection: '+(mode or 'legacy handler'))
        with server(binary, 'trusted') as port:
            statuses = [request(port, [('X-Forwarded-For', f'192.0.2.{i+1}')]) for i in range(40)]
            assert statuses == [400]*40, statuses
        groups.append('trusted loopback proxy selects distinct clients across separate connections')
        with server(binary, 'trusted') as port:
            for i in range(31):
                fields = [('X-Forwarded-For', f'198.51.100.{i+1}, 192.0.2.8'),
                          ('x-forwarded-for', '10.0.0.1')]
                assert request(port, fields) == (400 if i < 30 else 429)
        groups.append('multi-hop repeated fields stop at first untrusted hop and ignore spoofed prefix')
        for equivalents in [('2001:db8::1', '2001:0db8:0000:0000:0000:0000:0000:0001'),
                            ('192.0.2.9', '::ffff:192.0.2.9')]:
            with server(binary, 'trusted') as port:
                for i in range(31):
                    assert request(port, [('X-Forwarded-For', equivalents[i % 2])]) == (400 if i < 30 else 429)
        groups.append('IPv6 spelling and mapped IPv4 aliases share one canonical quota')
        with server(binary, 'trusted') as port:
            for value in ['', 'unknown', '[::1]:80', '127.000.0.1', '192.0.2.1,',
                          '192.0.2.1,,10.0.0.1', '10.0.0.1,'*32+'192.0.2.1', ' '*2049]:
                assert request(port, [('X-Forwarded-For', value)], 'GET') == 400, repr(value)
            assert request(port, [('Forwarded', 'for=192.0.2.99')], 'GET') == 200
            assert request(port, [], 'GET') == 200
        groups.append('trusted malformed/oversized headers fail closed; missing XFF uses socket peer')
    print(json.dumps({'passed': True, 'sanitizer': args.sanitize or 'none', 'groups': groups}, indent=2))


if __name__ == '__main__':
    main()
