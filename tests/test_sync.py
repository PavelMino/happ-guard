# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
"""Синтетические записи GeoSite/GeoIP, DNS, обмен снимками и автообновление."""
import contextlib
import io
import ipaddress
import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import happ_guard as g


def var(i):
    if i < 128:
        return bytes([i])
    return bytes([128 | (i & 127)]) + var(i >> 7)


def f(i, value):
    if type(value) is int:
        return var(i << 3) + var(value)
    if type(value) is str:
        value = value.encode()
    return var(i << 3 | 2) + var(len(value)) + value


def group(code, *rows):
    return f(1, f(1, code) + b''.join(f(2, r) for r in rows))


def dom(name, typ=2, attr=None):
    return (f(1, typ) if typ else b'') + f(2, name) + (f(3, f(1, attr)) if attr else b'')


def ip(value, mask):
    return f(1, ipaddress.ip_address(value).packed) + f(2, mask)

TAGS = {'NOTES': 'notes.test', 'MEDIA': 'media.test', 'MESSAGES': 'messages.test'}
SITES = ['domain:example.org', 'domain:docs.example', *('geosite:' + tag for tag in TAGS)]
SITE_DB = group('UNRELATED', dom('direct.test')) + b''.join(group(k, dom(v)) for k, v in TAGS.items())
IP_DB = group('OTHER', ip('192.0.2.0', 24)) + group('MESSAGES', ip('198.51.100.0', 25),
        ip('198.51.100.128', 25), ip('198.51.100.32', 28), ip('2001:db8:20::', 48))


class Sync(unittest.TestCase):
    def setUp(self):
        stack = self.stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for name in ['ACTIVE', 'BIND', 'STATE', 'LEARNED', 'SYNC_SERVICE', 'EXE', 'CONF']:
            stack.enter_context(patch.object(g, name, base / name))
        g.CONF.write_text(g.SAMPLE)
        d = base / 'run'
        d.mkdir(mode=0o711)
        stack.enter_context(patch.object(g, 'FEED', d / 'current.sock'))
        self.nft = stack.enter_context(patch.object(g, 'nft'))
        stack.enter_context(patch.object(g, 'resolved_uid', return_value=101))
        self.config, self.a, self.b = g.files_for(base, 42)
        self.config.parent.mkdir(parents=True)
        self.a.parent.mkdir(parents=True)
        self.a.write_bytes(SITE_DB)
        self.b.write_bytes(IP_DB)
        self.p = dict(name='selective-guard VPN', subscriptionId=42, globalProxy=False, fakeDns=False,
                geoFilesError=0, notAvailable=False, geoIpFailed=False, geoSiteFailed=False,
                proxySites=SITES.copy(), proxyIp=['geoip:MESSAGES'],
                directIp=['10.0.0.0/8'], directSites=['domain:direct.test'], blockSites=['geosite:OTHER'],
                locationAssetPath=str(self.a.parent), defaultSnapshot='private-data-not-for-guard',
                dnsHosts={'something': '8.8.8.8'}, remoteDnsIp='1.1.1.1')
        self.sub = dict(subscriptionId=42, selectedProfile='selective-guard VPN', enabled=True, ignoreProfile=False)
        self.all = dict(routings=[self.p], subConfigs=[self.sub], activeRoutingName='')
        self.initial = self.read()

    def read(self, expected=None):
        self.config.write_text(json.dumps(self.all))
        return g.collect(self.base, expected)[0]

    def test_scoped(self):
        doc = self.initial
        self.assertEqual(len(doc['sites']), len(SITES))
        self.assertEqual(len(doc['ips']), 1)
        for word in ('private-data', 'direct.test', '10.0.0.0', '8.8.8.8', '1.1.1.1', 'dnsHosts'):
            self.assertNotIn(word, g.encode(doc))
        m = g.Matcher(doc)
        for host in ['www.example.org', 'notes.test', 'www.media.test', 'web.messages.test', 'docs.example']:
            self.assertTrue(g.protected(host, m))
        self.assertFalse(g.protected('notexample.org', m))
        self.assertFalse(g.protected('www.direct.test', m))
        self.assertEqual({str(x) for x in m.nets}, {'198.51.100.0/24', '2001:db8:20::/48'})
        self.assertEqual(g.sample_hosts(m)[0], 'example.org')

    def test_rule_types(self):
        self.a.write_bytes(group('TEST', dom('exact.test', 3), dom('needle', 0),
                                 dom(r'^ww\d+\.special\.example$', 1), dom('group.test', 2, 'cn')))
        self.p['proxySites'] = ['gEoSite:test', 'domain:n.example', 'full:one.example']
        m = g.Matcher(self.read())
        self.assertFalse(m.match('x.exact.test'))
        for name in ['exact.test', 'testneedle.test', 'ww5.special.example', 'group.test', 'a.n.example', 'one.example']:
            self.assertTrue(m.match(name))
        self.assertFalse(m.match('www.one.example'))
        self.p['proxySites'] = ['geosite:test@cn']
        m = g.Matcher(self.read())
        self.assertTrue(m.match('x.group.test'))
        self.assertFalse(m.match('exact.test'))
        self.p['proxySites'] = ['geosite:test@missing']
        with self.assertRaises(g.SyncError):
            self.read()

    def test_no_other(self):
        self.all['routings'].insert(0, dict(self.p, subscriptionId=10))
        self.assertEqual(self.read(), self.initial)
        self.all['subConfigs'].append(dict(self.sub, subscriptionId=10))
        with self.assertRaises(g.SyncError):
            self.read()
        self.assertEqual(self.read(42), self.initial)
        with self.assertRaises(g.SyncError):
            self.read(99)

    def test_bad_profile(self):
        for k, v in [('geoFilesError', 1), ('globalProxy', True), ('fakeDns', True), ('locationAssetPath', '/tmp'),
                   ('proxySites', ['geosite:missing']), ('proxySites', ['ext:abc']),
                   ('proxyIp', ['geoip:!foo']), ('proxyIp', ['geoip:missing']), ('proxyIp', ['1.1.1.1; drop'])]:
            old = self.p[k]
            self.p[k] = v
            with self.subTest(k=k), self.assertRaises(g.SyncError):
                self.read()
            self.p[k] = old
        self.sub['enabled'] = False
        with self.assertRaises(g.SyncError):
            self.read()

    def test_empty(self):
        self.p['proxySites'] = []
        self.p['proxyIp'] = []
        with self.assertRaises(g.SyncError):
            self.read()

    def test_bad_regex(self):
        self.p['proxySites'] = ['regexp:(*ACCEPT)']
        with self.assertRaises(g.SyncError):
            g.Matcher(self.read())
        self.p['proxySites'] = ['regexp:[']
        with self.assertRaises(g.SyncError):
            g.Matcher(self.read())

    def test_ipv4_and_v6(self):
        self.p['proxySites'] = []
        self.p['proxyIp'] = ['2001:db8::1', '203.0.113.1', '198.51.100.32/28']
        m = g.Matcher(self.read())
        self.assertFalse(g.sample_hosts(m))
        self.assertEqual(len(m.nets), 3)
        rules = g.rules(set(), 101, m.nets)
        self.assertIn('geo6 { 2001:db8::1/128', rules)
        self.assertIn('geo4 { 198.51.100.32/28', rules)
        self.assertTrue(rules.index('oifname "happ-xray"') < rules.index('@geo4'))
        self.assertNotIn('flush ruleset', rules)

    def test_invalid_net(self):
        for x in ['0.0.0.0/0', '::/0', '127.0.0.0/8', '::1', '2001:db8::%en0', '192.0.2.1 ; bad']:
            with self.assertRaises(g.SyncError):
                g.network(x)

    def test_malformed_dat(self):
        for data in [SITE_DB[:-1], b"\x00", b'\x80'*13, b'\x0a\x7f', b'\x01', group('NOTES', dom('foo', 15))]:
            self.a.write_bytes(data)
            with self.assertRaises(g.SyncError):
                self.read()
        self.a.write_bytes(SITE_DB)
        for data in [IP_DB[:-1], group('MESSAGES', ip('10.0.0.1', 33)), f(1, f(1, 'MESSAGES') + f(2, ip('10.0.0.0', 24)) + f(3, 1))]:
            self.b.write_bytes(data)
            with self.assertRaises(g.SyncError):
                self.read()

    def test_symlink(self):
        self.a.rename(self.base / 'x')
        self.a.symlink_to(self.base / 'x')
        with self.assertRaises(OSError):
            self.read()

    def test_dns_paths(self):
        m = g.Matcher(self.initial)
        registry = g.Registry(m)
        resolver = g.Resolver(m, registry)
        q = g.wire('www.media.test')
        with patch.object(g, 'tun_present', return_value=False), patch.object(g, 'plain') as plain:
            self.assertEqual(g.parse_answers(q, resolver.answer(q, False)), (5, []))
            plain.assert_not_called()
        addr = ipaddress.ip_address('1.1.1.1')
        with patch.object(g, 'tun_present', return_value=True), patch.object(g, 'protected_doh',
                side_effect=lambda q, d:g.reply(q, addresses=[addr])):
            self.assertEqual(g.parse_answers(q, resolver.answer(q, False))[1][0][3], addr)
            self.assertIn(addr, registry.addresses)
            self.assertNotIn('media', g.LEARNED.read_text())

    def test_change_and_reboot(self):
        g.STATE.write_text('1.0.0.1\n')
        old = g.active_names()
        r = g.Resolver(old, g.Registry(old))
        m = g.Matcher(self.initial)
        r.registry.replace(m, r)
        addr = ipaddress.ip_address('1.1.1.1')
        r.registry.store([addr], m, m.match('docs.example'))
        self.assertIn(addr, g.known())
        self.assertEqual(g.Registry(g.active_names()).addresses, g.known())
        self.p['proxySites'].remove('domain:docs.example')
        self.p['proxySites'].append('domain:added.test')
        self.p['proxyIp'] = ['192.0.2.0/24']
        n = g.Matcher(self.read())
        r.registry.replace(n, r)
        self.assertEqual(g.known(), {ipaddress.ip_address('1.0.0.1')})
        self.assertTrue(g.active_names().match('a.added.test'))
        self.assertFalse(g.active_names().match('docs.example'))
        with self.assertRaises(RuntimeError):
            r.registry.store([addr], m, m.match('docs.example'))
        self.assertIn('192.0.2.0/24', self.nft.call_args.args[0])
        self.assertNotIn('198.51.100.0', self.nft.call_args.args[0])
        self.a.unlink()
        self.assertEqual(g.Registry(g.active_names()).addresses, g.known())
        self.assertEqual(g.ACTIVE.stat().st_mode & 0o777, 0o600)

    def test_rollback_on_nft_error(self):
        old = g.active_names()
        r = g.Resolver(old, g.Registry(old))
        self.nft.side_effect = [None, RuntimeError('test')]
        with self.assertRaises(RuntimeError):
            r.registry.replace(g.Matcher(self.initial), r)
        self.assertIs(r.names, old)
        self.assertFalse(g.ACTIVE.exists())

    def test_rollback_on_disk_error(self):
        old = g.active_names()
        r = g.Resolver(old, g.Registry(old))
        with patch.object(g, 'atomic', side_effect=OSError('out of space')):
            with self.assertRaises(OSError):
                r.registry.replace(g.Matcher(self.initial), r)
        self.assertIs(r.names, old)
        self.assertNotIn('198.51.100.0', self.nft.call_args.args[0])
        self.assertFalse(g.ACTIVE.exists())

    def test_ip_injection(self):
        self.initial['nets'].append('198.51.100.1 }\nflush ruleset')
        with self.assertRaises(g.SyncError):
            g.Matcher(self.initial)

    def test_duplicate_key(self):
        with self.assertRaises(g.SyncError):
            g.decode('{"a":1,"a":2}')

    def test_socket(self):
        payload = g.encode(self.initial).encode()
        with contextlib.ExitStack() as stack:
            a, b = socket.socketpair()
            stack.enter_context(a)
            stack.enter_context(b)
            self.assertEqual(g.peer_uid(a), os.getuid())
            self.assertEqual(g.peer_uid(b), os.getuid())
            server = Mock()
            server.accept.return_value = (a, None)
            real = g.peer_uid
            def identities(sock):
                self.assertEqual(real(sock), os.getuid())
                return 0 if sock == a else os.getuid()
            with patch.object(g, 'peer_uid', side_effect=identities):
                t = threading.Thread(target=g.send_snapshot, args=(server, payload, 3))
                t.start()
                m = g.read_snapshot(b, os.getuid(), 42)
                t.join()
                self.assertEqual(m.doc, self.initial)

    def test_socket_deny(self):
        a, b = socket.socketpair()
        with a, b, patch.object(g, 'peer_uid', return_value=9999):
            b.settimeout(1)
            server = Mock()
            server.accept.return_value = (a, None)
            g.send_snapshot(server, b'private', 1)
            self.assertEqual(b.recv(4), b'')

    def test_wrong_user(self):
        a, b = socket.socketpair()
        with a, b:
            with self.assertRaises(g.SyncError):
                g.read_snapshot(a, os.getuid() + 1, 42)

    def test_frame(self):
        for frame in [b'\x00\x00\x00\x01', b'\xff'*4, b'\x00'*4]:
            a, b = socket.socketpair()
            with a, b:
                b.sendall(frame)
                b.shutdown(socket.SHUT_WR)
                with self.assertRaises((g.SyncError, ConnectionError)):
                    g.read_snapshot(a, os.getuid(), 42)

    def test_no_churn(self):
        old = g.active_names()
        r = g.Resolver(old, g.Registry(old))
        g.BIND.write_text(g.encode({'uid': os.getuid() or 1, 'sid': 42}))
        g.FEED.touch()
        with patch.object(g, 'feed', return_value=g.Matcher(self.initial)) as feed:
            token = g.polling(r, None)
            count = self.nft.call_count
            self.assertTrue(token)
            self.assertEqual(g.polling(r, token), token)
            feed.assert_called_once()
            g.polling(r, None)
            self.assertEqual(count, self.nft.call_count)
        self.assertEqual(g.active_names().doc, self.initial)

    def test_unit(self):
        g.SYNC_SERVICE.write_text(g.sync_unit(1000, 42))
        self.assertEqual(g.current_sync_unit(), g.SYNC_SERVICE.read_text())
        g.SYNC_SERVICE.write_text(g.sync_unit(1000, 42) + 'Environment=HACK\n')
        with self.assertRaises(g.SyncError):
            g.current_sync_unit()

    def test_link_sync_unlink(self):
        uid = os.getuid() or 1
        g.FEED.touch()
        service_state = {'active': False}
        old = g.active_names()
        r = g.Resolver(old, g.Registry(old))
        def fake_systemctl(action, *args, **kw):
            if action in ('start', 'restart'):
                self.assertIn('User=' + str(uid), g.SYNC_SERVICE.read_text())
                service_state['active'] = True
            elif action == 'disable':
                service_state['active'] = False
        def fake_feed(uid, sid=None):
            self.assertTrue(service_state['active'])
            return g.Matcher(self.read(sid))
        def advance(_):
            g.polling(r, None)
        with patch.object(g, 'systemctl', side_effect=fake_systemctl), patch.object(g, 'run'), \
             patch.object(g, 'feed', side_effect=fake_feed), patch.object(g, 'table_exists', return_value=True), \
             patch.dict(os.environ, {'SUDO_UID': str(uid)}), patch.object(g.time, 'sleep', side_effect=advance), \
             contextlib.redirect_stdout(io.StringIO()):
            g.link_or_sync(True)
            self.assertTrue(g.BIND.exists())
            self.assertEqual(g.binding(), {'uid': uid, 'sid': 42})
            self.assertEqual(g.SYNC_SERVICE.read_text(), g.sync_unit(uid, 42))
            self.assertEqual(g.active_names().doc, self.initial)
            self.p['proxySites'].append('domain:test.local')
            g.link_or_sync(False)
            self.assertTrue(r.names.match('test.local'))
            snapshot = g.ACTIVE.read_bytes()
            g.stop_sync()
            self.assertFalse(g.BIND.exists())
            self.assertFalse(g.SYNC_SERVICE.exists())
            self.assertFalse(service_state['active'])
            self.assertEqual(snapshot, g.ACTIVE.read_bytes())
            with self.assertRaises(g.SyncError):
                g.link_or_sync(False)

    def test_fail_link(self):
        with patch.object(g, 'systemctl'), patch.object(g, 'run'), \
             patch.object(g, 'feed', side_effect=g.SyncError('bad')), patch.object(g, 'table_exists', return_value=True), \
             patch.dict(os.environ, {'SUDO_UID': '1000'}), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(g.SyncError):
                g.link_or_sync(True)
            self.assertFalse(g.BIND.exists())
            self.assertFalse(g.SYNC_SERVICE.exists())
            self.assertFalse(g.ACTIVE.exists())
            self.assertEqual(g.active_names(), g.domains(g.SAMPLE))

    def test_watcher(self):
        class End(Exception):
            pass
        clock = [0]
        batches = []
        def advance(server, payload, timeout):
            clock[0] += timeout
            batches.append(g.decode(payload))
            if len(batches) == 1:
                self.p['proxySites'].append('domain:local.example')
                self.config.write_text(g.encode(self.all))
            if len(batches) == 3:
                self.a.write_bytes(SITE_DB.replace(b'media.test', b'other.test'))
            if len(batches) == 5:
                self.b.write_bytes(group('MESSAGES', ip('203.0.113.0', 24)))
            if len(batches) >= 7:
                raise End()
        with patch.object(g.pwd, 'getpwuid', return_value=Mock(pw_dir=str(self.base))), \
            patch.object(g, 'publish', side_effect=lambda:Mock()), patch.object(g, 'notify'), \
            patch.object(g, 'send_snapshot', side_effect=advance), patch.object(g.os, 'geteuid', return_value=1000), \
            patch.object(g.time, 'monotonic', side_effect=lambda:clock[0]):
            with self.assertRaises(End):
                g.watch(42)
        self.assertEqual(batches[0], self.initial)
        self.assertEqual(batches[1], self.initial)
        self.assertIn('local.example', batches[2]['rules']['domain'])
        self.assertIn('other.test', batches[4]['rules']['domain'])
        self.assertEqual(batches[6]['nets'], ['203.0.113.0/24'])

    def test_bad_feed_preserve(self):
        old = g.active_names()
        r = g.Resolver(old, g.Registry(old))
        g.BIND.write_text(g.encode({'uid': os.getuid() or 1, 'sid': 42}))
        g.FEED.touch()
        with patch.object(g, 'feed', side_effect=g.SyncError('bad')), contextlib.redirect_stderr(io.StringIO()):
            g.polling(r, None)
            self.assertIs(r.names, old)
            self.assertFalse(g.ACTIVE.exists())

    def test_prime_limit(self):
        self.p['proxySites'] += ['domain:test' + str(x) + '.example' for x in range(5000)]
        m = g.Matcher(self.read())
        self.assertLessEqual(len(g.sample_hosts(m)), 24)
        self.assertTrue(m.match('deep.test4999.example'))

if __name__ == '__main__':
    unittest.main()
