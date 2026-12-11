#!/usr/bin/env python3
"""Check direct-peer controls using the panel API on an isolated NAT fixture."""
import json
import os
from pathlib import Path
import secrets
import signal
import sys
import tempfile
import time

from p2p_profile_auto_nat import NatFixture
from p2p_profile_auto_netns import RELAY_PORT, run, wait

HTTP = '''import json, sys, urllib.error, urllib.request
method, path, cookie, body = sys.argv[1:]
url = 'http://127.0.0.1:48913'
headers = {'Origin':url, 'Content-Type':'application/json'}
if cookie: headers['Cookie'] = cookie
request = urllib.request.Request(url + path, data=body.encode() if body else None, method=method, headers=headers)
try:
    response = urllib.request.urlopen(request, timeout=4)
except urllib.error.HTTPError as error:
    response = error
with response:
    raw = response.read().decode()
    try: value = json.loads(raw)
    except ValueError: value = {}
    print(json.dumps([response.status, value, response.headers.get('Set-Cookie','').split(';',1)[0]]))
'''


class PanelFixture(NatFixture):
    def __init__(self, work, binary, primary, legacy=None):
        super().__init__(work, binary, primary, True)
        self.legacy = legacy

    def start(self, node, label, *args, **env):
        if label == 'server':
            config = self.work/'server.conf'
            config.write_text(config.read_text().replace('[web]\nenabled = false',
                '[web]\nenabled = true\nbind = 127.0.0.1\nport = 48913\ntls = false\nsecure_cookie = false'))
            self.password = secrets.token_hex(18)
            run(self.binary, 'set-web-password', '--username', 'admin', '--password', self.password, '--config', str(config))
        if label == 'b' and self.legacy is not None:
            args = (self.legacy, *args[1:])
        process = super().start(node, label, *args, **env)
        if label == 'server':
            self.supervisor = process
        return process

    def request(self, path, method='GET', value=None, auth=True):
        proc = run(*self.ns('s', sys.executable, '-c', HTTP, method, path,
                            self.cookie if auth else '', json.dumps(value) if value is not None else ''))
        return json.loads(proc.stdout)

    def get(self, offset=0):
        status, response, _ = self.request(f'/api/transport/peers?profile=pair&offset={offset}')
        assert status == 200 and response['ok'], response
        return response['status']

    def pair(self, user='b'):
        return next((row for row in self.get()['pairs'] if {e['user'] for e in row['endpoints']} == {'a', user}), None)

    def direct(self, path):
        row = self.pair()
        if not row:
            return None
        for endpoint in row['endpoints']:
            if self.legacy is not None and endpoint['user'] == 'b':
                assert not endpoint['telemetry_supported'] and endpoint['report'] is None, endpoint
                continue
            report = endpoint['report']
            if not report or report['path'] != path or report['stale']:
                return None
        return row

    def direct_pairs_count(self):
        status, response, _ = self.request('/api/transport/health')
        assert status == 200 and response['ok'], response
        profile = next(profile for profile in response['profiles'] if profile['name'] == 'pair')
        return profile['direct_pairs']

    def pending(self):
        return next((entry[3] for entry in self.get()['paused'] if entry[:2] == ['a', 'b']), None)

    def drop_worker_to_peer(self, enabled, peer="b"):
        if enabled:
            run(*self.ns('s', 'nft', '-f', '-'), input=f'''
table ip peer_pause_test {{
    chain output {{ type filter hook output priority -100; policy accept;
        ip daddr {self.ips[peer]} udp sport {RELAY_PORT} counter drop;
    }}
}}
''')
        else:
            run(*self.ns('s', 'nft', 'delete', 'table', 'ip', 'peer_pause_test'))

    def verify_rejected_reload(self, policy_url):
        worker, = run('ps', '-o', 'pid=', '--ppid', str(self.supervisor.pid)).stdout.split()
        worker = int(worker)
        config = self.work / 'server.conf'
        original = config.read_text()
        try:
            config.write_text(original + '\nrouting.peer_direct = invalid-reload-test\n')
            os.kill(worker, signal.SIGHUP)
            reply = wait(lambda: data if (data := self.request(policy_url)[1]).get('last_reload_failed') else None,
                         12, 'panel cannot see the worker rejected reload')
            assert reply['saved_disabled'] is None, reply
            assert reply['effective_disabled'] is False, reply
        finally:
            config.write_text(original)
            os.kill(worker, signal.SIGHUP)
        wait(lambda: self.request(policy_url)[1].get('last_reload_failed') is False,
             12, 'worker did not accept restored configuration')

    def verify_panel(self):
        paths = self.verify()
        self.cookie = ''
        assert self.request('/api/transport/peers?profile=pair', auth=False)[0] == 401
        _, response, self.cookie = self.request('/api/login', 'POST', {'username':'admin','password':self.password}, auth=False)
        assert response.get('ok') and self.cookie, response
        snapshot = self.get()
        assert snapshot['enabled'] and snapshot['observer_ready']
        assert snapshot['policy_revoking_secs'] == 0
        assert self.get(999999)['pairs'] == []
        row = wait(lambda: self.direct('udp'), 20, 'new clients report both UDP directions through panel')
        assert all(e['report']['udp_bytes'] for e in row['endpoints'] if e['telemetry_supported'])
        assert row['status'] == 'authorized'
        if self.legacy is None:
            assert all(e['report']['udp_cipher'] == 'chacha20_poly1305' for e in row['endpoints'])
        assert all(role['vpn_address'].startswith('10.77.0.') for role in row['endpoints'])
        if self.legacy is None:
            wait(lambda: self.direct_pairs_count() == 2, 10, 'profile counts each direct pair once')
        self.cut('udp', True)
        tcp = wait(lambda: self.direct('tcp'), 30, 'panel shows TCP fallback')
        assert all(e['report']['reason'] == 'udp_unavailable'
                   for e in tcp['endpoints'] if e['telemetry_supported'])
        self.cut('tcp', True)
        wait(lambda: self.direct('server'), 30, 'panel shows relayed fallback')
        if self.legacy is None:
            wait(lambda: self.direct_pairs_count() == 1, 10, 'profile excludes the relayed pair')
        self.cut('udp', False)
        self.cut('tcp', False)
        wait(lambda: self.direct('udp'), 30, 'panel shows restored UDP')

        initial = self.flow('b')
        a = self.identity('a')
        b = self.identity('b')
        command = {'profile':'pair', 'first':'b', 'second':'a', 'seconds':60}
        assert self.request('/api/transport/peers', 'POST', command, auth=False)[0] == 401
        assert not self.request('/api/transport/peers', 'POST', dict(command, seconds=1))[1]['ok']
        drop_revoke = self.primary == 'udp' and self.legacy is None
        if drop_revoke:
            self.drop_worker_to_peer(True)
        try:
            assert self.request('/api/transport/peers', 'POST', command)[1]['ok']
            if drop_revoke or self.legacy is not None:
                assert (self.pending() or 0) > 0, 'unacknowledged revocation disappeared from the panel'
            if drop_revoke:
                time.sleep(1.25)
                assert (self.pending() or 0) > 0
                records = json.loads(run(*self.ns('s', 'nft', '-j', 'list',
                                                  'table', 'ip', 'peer_pause_test')).stdout)
                assert any(expr.get('counter', {}).get('packets', 0) for record in records['nftables']
                           for expr in record.get('rule', {}).get('expr', [])), records
        finally:
            if drop_revoke:
                self.drop_worker_to_peer(False)
        wait(lambda: self.pair() is None and self.peers('a').get(b[0], {}).get('path') == 'server'
             and self.flow('b')['seq'] > initial['seq'] + 10, 20, 'paused pair revokes the grant and traffic continues')
        wait(lambda: self.pending() == 0, 32 if self.legacy is not None else 12,
             'wait for acknowledgments or the legacy grant expiry')
        assert self.pair('c') is not None
        assert self.request('/api/transport/peers', 'POST', dict(command, seconds=0))[1]['ok']
        wait(lambda: self.direct('udp'), 48, 'pair can negotiate again after resume')

        assert not self.request('/api/users/b', 'PUT', {'peer_direct_disabled':'true'})[1]['ok']
        policy_url = '/api/users/b/peer-policy'
        assert self.request(policy_url, auth=False)[0] == 401
        if drop_revoke:
            self.drop_worker_to_peer(True)
        try:
            applied = self.request('/api/users/b', 'PUT', {'peer_direct_disabled': True})[1]
            assert applied['ok'] and applied['reload_requested'], applied
            wait(lambda: self.request(policy_url)[1].get('effective_disabled') is True,
                 15, 'worker confirms the saved account policy')
            if drop_revoke:
                assert self.get()['policy_revoking_secs'] > 0
        finally:
            if drop_revoke:
                self.drop_worker_to_peer(False)
        wait(lambda: self.get()['policy_revoking_secs'] == 0,
             12 if self.legacy is None else 32, 'account revocation acknowledged or expired')
        wait(lambda: self.pair() is None and self.peers('a').get(b[0], {}).get('path') == 'server',
             20, 'persistent account policy revokes the live pair')
        assert 'peer_direct_disabled = true' in (self.work/'users.conf').read_text()
        assert self.request('/api/users/b', 'PUT', {'peer_direct_disabled':False})[1]['ok']
        wait(lambda: self.request(policy_url)[1].get('effective_disabled') is False,
             15, 'worker confirms the restored account policy')
        wait(lambda: self.direct('udp'), 48, 'account can negotiate after restoring permission')
        if self.legacy is None:
            self.verify_rejected_reload(policy_url)
        assert self.identity('a') == a and self.identity('b') == b
        assert self.flow('b')['port'] == initial['port']
        retired_retried = False
        if drop_revoke:
            wait(lambda: (self.pair() or {}).get('remaining_secs', 0) > 15,
                 25, 'use a fresh grant to distinguish retry from expiry')
            self.drop_worker_to_peer(True, 'a')
            try:
                kicked = self.request('/api/clients/b/kick', 'POST', {'profile':'pair'})[1]
                assert kicked['ok'], kicked
                assert self.pair() is None
                assert self.get()['policy_revoking_secs'] > 10
            finally:
                self.drop_worker_to_peer(False)
            wait(lambda: self.get()['policy_revoking_secs'] == 0, 7,
                 'survivor acknowledged a retried revoke before expiry')
            assert self.identity('a') == a
            assert self.pair('c') is not None
            retired_retried = True
        return {'primary':self.primary, 'paths':paths['stages'], 'report_paths':['udp','tcp','server','udp'],
                'policy_pause_resume':True, 'user_policy_persistent':True,
                'worker_reload_rejection_checked':self.legacy is None,
                'lost_revocation_retried':drop_revoke, 'account_revocation_retried':drop_revoke, 'legacy_peer_without_telemetry':self.legacy is not None,
                'retired_session_revocation_retried':retired_retried,
                'same_flow':True, 'same_tun':True, 'panel_auth_required':True, 'bad_duration_rejected':True}


def main():
    binary = Path(sys.argv[1]).resolve()
    legacy = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else None
    for transport in (('udp',) if legacy else ('tcp', 'udp')):
        with tempfile.TemporaryDirectory(prefix='qeli-peer-panel-test-') as name:
            fixture = PanelFixture(Path(name), binary, transport, legacy)
            try:
                print(json.dumps(fixture.verify_panel()), flush=True)
            except Exception:
                for path in sorted(Path(name).glob('*.log')):
                    if path.name[0] in 'abs':
                        print(path.name, path.read_text().splitlines()[-7:], file=sys.stderr)
                raise
            finally:
                fixture.close()


if __name__ == '__main__':
    main()
