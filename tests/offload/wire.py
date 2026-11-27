"""Local Saba-core/auth/SQLite fixture. Owns all server processes and sockets."""
import argparse, base64, hashlib, http.client, json, os, queue, subprocess, tempfile, threading, time
from pathlib import Path
def wait_password_admission(observe, clock=time.monotonic, pause=time.sleep):
    """Observe worker dequeue; submitting four requests does not schedule two workers."""
    started = clock()
    deadline = started + 3
    first = last = None
    samples = 0
    while True:
        remaining = deadline - clock()
        if remaining <= 0:
            raise AssertionError('password admission timeout: expected=(2, 2, 4) '
                f'first={first} last={last} samples={samples} elapsed={clock()-started:.3f}')
        last = observe(remaining)
        samples += 1
        if first is None:
            first = last
        if clock() < deadline and last == (2, 2, 4):
            return dict(state=last, first_state=first, samples=samples,
                        seconds=clock()-started)
        pause(min(.005, max(0, deadline-clock())))


p = argparse.ArgumentParser()
p.add_argument('--odin', required=True)
p.add_argument('--report', required=True, type=Path)
p.add_argument('--shared', required=True)
p.add_argument('--sanitize', choices=['address', 'thread', 'none'], default='address')
a = p.parse_args()
source = Path(__file__).resolve().parent / 'testdata/server'
groups = []
with tempfile.TemporaryDirectory(prefix='auth-wire-', dir=a.report.parent) as temporary:
    binary = Path(temporary) / 'server'
    subprocess.run([a.odin, 'build', str(source), *([] if a.sanitize == 'none' else ['-sanitize:' + a.sanitize]), '-collection:shared=' + a.shared, '-warnings-as-errors', '-out:' + str(binary)], check=True)
    proc = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        pending = queue.Queue()
        lines = []

        def read():
            for line in proc.stdout:
                lines.append(line)
                pending.put(line)
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        ready = pending.get(timeout=10)
        assert ready.startswith('ready '), ready
        conn = http.client.HTTPConnection('127.0.0.1', int(ready.split()[1]), timeout=30)

        def request(method, path, payload=None, cookie=None, chunked=False):
            headers = {}
            body = None
            if payload is not None:
                headers['Content-Type'] = 'application/json'
                body = json.dumps(payload)
            if cookie:
                headers['Cookie'] = cookie
            if chunked:
                body = iter([body[:len(body) // 2].encode(), body[len(body) // 2:].encode()])
            conn.request(method, path, body, headers, encode_chunked=chunked)
            response = conn.getresponse()
            data = response.read()
            fields = dict(response.getheaders())
            assert fields.get('Connection') == 'keep-alive', fields
            return (response.status, fields, json.loads(data) if data else None)
        old = 'a sufficiently long fixture password'
        new = 'a new sufficiently long fixture password'
        status, headers, created = request('POST', '/api/v1/accounts', {'email': 'wire@example.test', 'password': old}, chunked=True)
        assert status == 201, (status, created)
        assert not created['verification_sent']
        groups.append('chunked JSON signup using explicit Service and nil mail')
        status, headers, session = request('POST', '/api/v1/sessions', {'email': 'wire@example.test', 'password': old})
        assert status == 201, (status, session)
        cookie = headers['Set-Cookie'].split(';', 1)[0]
        status, _, current = request('GET', '/api/v1/session', cookie=cookie)
        assert status == 200 and current['id'] == session['id']
        groups.append('login and restore on one persistent socket')
        clients = [http.client.HTTPConnection('127.0.0.1', conn.port, timeout=30) for _ in range(4)]
        payload = json.dumps({'email': 'wire@example.test', 'password': 'an incorrect long fixture password'})
        for client in clients:
            client.request('POST', '/api/v1/sessions', payload, {'Content-Type': 'application/json'})
        probe = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
        def password_stats(remaining):
            probe.timeout = remaining
            if probe.sock is not None:
                probe.sock.settimeout(remaining)
            probe.request('GET', '/stats')
            stats = probe.getresponse()
            assert stats.status == 200, stats.status
            return tuple(map(int, stats.read().split()))
        password_admission = wait_password_admission(password_stats)
        probe.timeout = 5
        probe.sock.settimeout(5)
        probe.request('POST', '/api/v1/sessions', payload, {'Content-Type': 'application/json'})
        overloaded = probe.getresponse()
        overloaded.read()
        assert overloaded.status == 503, overloaded.status
        for _ in range(20):
            started = time.monotonic()
            probe.request('GET', '/cheap')
            cheap = probe.getresponse()
            assert cheap.status == 200 and cheap.read() == b'cheap'
            assert time.monotonic() - started < 0.5
        probe.request('GET', '/api/v1/session', headers={'Cookie': cookie})
        restored = probe.getresponse()
        assert restored.status == 200
        restored.read()
        probe.close()
        for client in clients:
            failed = client.getresponse()
            assert failed.status == 401
            failed.read()
            client.close()
        groups.append('four full-strength password jobs saturate two workers/four slots; overload and cheap/DB routes progress')
        clients = [http.client.HTTPConnection('127.0.0.1', conn.port, timeout=30) for _ in range(2)]
        for client, cookie_value in zip(clients, ['offload-a', 'offload-b']):
            client.request('GET', '/api/v1/oauth/providers/google/callback?state=' + cookie_value + '&code=fixture-code', headers={'Cookie': 'oauth_state=' + cookie_value})
        probe = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
        until = time.monotonic() + 3
        while True:
            probe.request('GET', '/provider-stats')
            stats = probe.getresponse()
            state = tuple(map(int, stats.read().split()))
            if state == (1, 1, 2, 1):
                break
            assert time.monotonic() < until, state
            time.sleep(0.005)
        probe.request('GET', '/api/v1/oauth/providers/google/callback?state=offload-c&code=fixture-code', headers={'Cookie': 'oauth_state=offload-c'})
        overloaded = probe.getresponse()
        overloaded.read()
        assert overloaded.status == 503
        probe.request('GET', '/cheap')
        cheap = probe.getresponse()
        assert cheap.status == 200 and cheap.read() == b'cheap'
        probe.request('GET', '/api/v1/session', headers={'Cookie': cookie})
        restored = probe.getresponse()
        assert restored.status == 200
        restored.read()
        probe.request('GET', '/provider-release')
        released = probe.getresponse()
        released.read()
        for client in clients:
            finished = client.getresponse()
            fields = dict(finished.getheaders())
            finished.read()
            assert finished.status == 302 and 'code=' in fields['Location'], (finished.status, fields)
            client.close()
        probe.request('GET', '/api/v1/oauth/providers/google/callback?state=offload-a&code=fixture-code', headers={'Cookie': 'oauth_state=offload-a'})
        replay = probe.getresponse()
        replay.read()
        assert replay.status == 400
        probe.request('GET', '/provider-stats')
        stats = probe.getresponse()
        assert tuple(map(int, stats.read().split())) == (0, 0, 0, 4)
        probe.close()
        groups.append('bounded provider callbacks use real OAuth/SQLite semantics; cheap/DB routes progress and consumed-state replay makes no HTTP call')

        request('GET', '/mail-hold')
        clients = [http.client.HTTPConnection('127.0.0.1', conn.port, timeout=30) for _ in range(2)]
        for client in clients:
            client.request('POST', '/api/v1/magic-links', json.dumps({'email': 'wire@example.test'}), {'Content-Type': 'application/json'})
        probe = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
        until = time.monotonic() + 3
        while True:
            probe.request('GET', '/mail-stats')
            stats = probe.getresponse()
            state = tuple(map(int, stats.read().split()))
            if state == (1, 1, 2, 1):
                break
            assert time.monotonic() < until, state
            time.sleep(.005)
        probe.request('GET', '/api/v1/session', headers={'Cookie': cookie})
        restored = probe.getresponse()
        assert restored.status == 200
        restored.read()
        probe.request('GET', '/mail-release')
        released = probe.getresponse()
        released.read()
        probe.close()
        for client in clients:
            sent = client.getresponse()
            assert sent.status == 202, (sent.status, sent.read())
            sent.read()
            client.close()
        groups.append('blocked mail callbacks occupy the provider lane while database session lookup progresses')

        def late_stats():
            probe = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
            probe.request('GET', '/late-stats')
            result = probe.getresponse()
            state = tuple(map(int, result.read().split()))
            probe.close()
            return state

        def wait_late(expected):
            # A released job still finishes its full-strength password hash, which
            # takes several seconds on a loaded machine.
            until = time.monotonic() + 30
            while True:
                state = late_stats()
                if state == expected:
                    return
                assert time.monotonic() < until, (state, expected)
                time.sleep(0.005)
        payload = json.dumps({'email': 'late@example.test', 'password': 'a sufficiently long fixture password'})
        late = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
        late.request('POST', '/api/v1/sessions?lifetime=peer', payload, {'Content-Type': 'application/json'})
        wait_late((1, 0, 1, 1))
        late.close()
        wait_late((1, 1, 1, 1))
        request('GET', '/late-release')
        wait_late((1, 1, 0, 0))
        late = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
        late.request('POST', '/api/v1/sessions?lifetime=deadline', payload, {'Content-Type': 'application/json'})
        expired = late.getresponse()
        # saba answers a job that ran out of time 504: it may already have taken effect.
        assert expired.status == 504, expired.status
        expired.read()
        late.close()
        wait_late((2, 2, 1, 1))
        request('GET', '/late-release')
        wait_late((2, 2, 0, 0))
        groups.append('real auth snapshots survive peer-close and deadline arena retirement while a SQLite-port call remains blocked')
        for _ in range(3):
            status, _, account = request('GET', '/api/v1/account', cookie=cookie)
            assert status == 200 and account['email'] == 'wire@example.test'
        groups.append('request arena reuse preserves no stale user/body/header state')
        status, _, _ = request('PATCH', '/api/v1/account/password', {'password': old, 'new_password': new}, cookie)
        assert status == 204
        status, _, _ = request('GET', '/api/v1/session', cookie=cookie)
        assert status == 401
        status, headers, _ = request('POST', '/api/v1/sessions', {'email': 'wire@example.test', 'password': new})
        assert status == 201
        cookie = headers['Set-Cookie'].split(';', 1)[0]
        groups.append('password change revokes old sessions')
        for _ in range(2):
            status, _, _ = request('DELETE', '/api/v1/session', cookie=cookie)
            assert status == 204
        groups.append('logout is idempotent')
        conn.close()
        late = http.client.HTTPConnection('127.0.0.1', conn.port, timeout=5)
        late.request('POST', '/api/v1/sessions?lifetime=stop', payload, {'Content-Type': 'application/json'})
        wait_late((3, 2, 1, 1))
        proc.stdin.write('s')
        proc.stdin.flush()
        retired = pending.get(timeout=5)
        assert retired.strip() == 'retired 3', retired
        late.close()
        proc.stdin.write('r')
        proc.stdin.flush()
        proc.wait(timeout=20)
        reader.join(timeout=2)
        groups.append('actual auth job resumes after its connection and server runtime have been freed')
        error = proc.stderr.read()
        assert proc.returncode == 0, error
        assert 'Sanitizer' not in error, error
        encoded = next((line.strip()[5:] for line in lines if line.startswith('hash ')))
        kind, iterations, salt, digest = encoded.split('$')
        assert kind == 'pbkdf2-sha256' and iterations == '600000'
        decode = lambda value: base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
        salt, digest = (decode(salt), decode(digest))
        assert len(salt) == 16 and len(digest) == 32
        assert hashlib.pbkdf2_hmac('sha256', new.encode(), salt, 600000) == digest
        groups.append('independent Python PBKDF2 verification of stored 600000-iteration password hash')
        a.report.write_text(json.dumps({'passed': True, 'groups': groups, 'count': len(groups),
            'sanitizer': a.sanitize, 'password_admission': password_admission}, indent=2) + '\n')
        print(str(len(groups)) + ' offload wire groups passed')
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        for pipe in [proc.stdin, proc.stdout, proc.stderr]:
            pipe.close()
