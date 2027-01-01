# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
"""Офлайн-проверки. Не требуют sudo и не меняют сетевые настройки."""
import contextlib
import io
import ipaddress
import random
import socket
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

import happ_guard as g


def ip(value):
    return ipaddress.ip_address(value)


V4 = ip('1.1.1.1')
V6 = ip('2606:4700:4700::1111')


def good(query):
    return g.reply(query, addresses=[V4 if g.question(query)[3] == 1 else V6])


def alias(query, target, with_ip=True):
    alias_wire = g.wire(target)[12:-4]
    rr = struct.pack('!HHHIH', 0xc00c, 5, 1, 25, len(alias_wire)) + alias_wire
    second = alias_wire + struct.pack('!HHIH', 1, 1, 28, 4) + V4.packed
    base = g.reply(query)
    return (base[:6] + struct.pack('!H', 2 if with_ip else 1) + base[8:] + rr +
            (second if with_ip else b''))


class TestGuard(unittest.TestCase):
    def setUp(self):
        self.names = g.domains(g.SAMPLE)
        self.store = Mock()
        self.resolver = g.Resolver(self.names, self.store)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.present = self.stack.enter_context(patch.object(g, 'tun_present', return_value=True))
        self.doh = Mock(side_effect=good)
        self.stack.enter_context(patch.object(g, 'tunnel_doh', new=lambda q, **kwargs: self.doh(q)))
        self.plain = self.stack.enter_context(patch.object(g, 'plain',
                                                        side_effect=lambda q, tcp: good(q)))

    def resolve(self, host='www.example.org', kind=1, tcp=False):
        q = g.wire(host, kind)
        with contextlib.redirect_stderr(io.StringIO()):
            ans = self.resolver.answer(q, tcp)
        return g.parse_answers(q, ans)

    def test_domain_boundaries(self):
        for name in ['example.org', 'old.example.org', 'a.b.example.org', 'EXAMPLE.ORG']:
            self.assertTrue(g.protected(name.lower(), self.names))
        for name in ['notexample.org', 'example.org.invalid', 'xexample.org']:
            self.assertFalse(g.protected(name, self.names))
        self.assertEqual(g.domains(' # notes\n*.Example.ORG. # comments'), {'example.org'})
        for value in ['https://example.org', 'evil.test; cmd', '1.2.3.4', '.com', 'x..com', '']:
            with self.assertRaises(ValueError):
                g.domains(value)

    def test_offline(self):
        self.present.return_value = False
        for kind in (1, 28, 65, 64, 255):
            self.assertEqual(self.resolve('API.example.org', kind), (5, []))
        self.doh.assert_not_called()
        self.plain.assert_not_called()
        self.store.store.assert_not_called()

    def test_regular(self):
        self.present.return_value = False
        self.assertEqual(self.resolve('fauxexample.org')[1][0][3], V4)
        self.plain.assert_called_once()
        self.doh.assert_not_called()

    def test_both_families(self):
        for k, address in [(1, V4), (28, V6)]:
            self.assertEqual(self.resolve(kind=k)[1][0][3], address)
            self.store.store.assert_called_with([address])
        self.plain.assert_not_called()

    def test_no_ip_hints(self):
        for kind in (65, 64, 255, 16, 5):
            self.assertEqual(self.resolve(kind=kind), (0, []))
        self.doh.assert_not_called()

    def test_no_fallback(self):
        self.doh.side_effect = TimeoutError()
        self.assertEqual(self.resolve(), (2, []))
        self.plain.assert_not_called()

    def test_registry_failure(self):
        self.store.store.side_effect = RuntimeError('nft')
        self.assertEqual(self.resolve(), (2, []))
        self.plain.assert_not_called()

    def test_tunnel_vanishes(self):
        self.present.side_effect = [True, False]
        self.assertEqual(self.resolve(), (5, []))
        self.store.store.assert_called_once_with([V4])

    def test_no_nonpublic(self):
        self.doh.side_effect = lambda q: g.reply(q, addresses=[ip('127.0.0.1')])
        self.assertEqual(self.resolve(), (2, []))
        self.store.store.assert_not_called()

    def test_compressed_cname(self):
        self.doh.side_effect = lambda q: alias(q, 'cdn.example.net')
        self.assertEqual(self.resolve(), (0, [('www.example.org', 1, 25, V4)]))

    def test_cname_requires_new_query(self):
        self.doh.side_effect = lambda q: (good(q) if g.question(q)[2] == 'cdn.test'
                                          else alias(q, 'cdn.test', False))
        self.assertEqual(self.resolve()[1][0][3], V4)
        self.assertEqual(self.doh.call_count, 2)

    def test_cname_into_protected_domain(self):
        self.plain.side_effect = lambda q, tcp: alias(q, 'www.example.org')
        self.present.return_value = False
        self.assertEqual(self.resolve('other.example.net'), (5, []))

    def test_pointer_cycle(self):
        with self.assertRaises(ValueError):
            g.read_name(b'\xc0\x00', 0)

    def test_bad_reply(self):
        self.doh.side_effect = lambda q: good(g.wire('wrong.test', 1, g.question(q)[0]))
        self.assertEqual(self.resolve(), (2, []))
        self.doh.side_effect = lambda q: good(q)[:-1]
        self.assertEqual(self.resolve(), (2, []))

    def test_empty_reply(self):
        self.doh.side_effect = lambda q: g.reply(q, 3)
        self.assertEqual(self.resolve(), (3, []))

    def test_truncation(self):
        self.doh.side_effect = lambda q: g.reply(q, addresses=[V6 + i for i in range(32)])
        q = g.wire('example.org', 28)
        self.assertTrue(g.question(self.resolver.lookup(q, False))[1] & 0x200)
        self.assertEqual(len(self.resolve(kind=28, tcp=True)[1]), 32)

    def test_fuzz_bad_packets(self):
        rng = random.Random(7)
        with contextlib.redirect_stderr(io.StringIO()):
            for _ in range(600):
                self.resolver.answer(rng.randbytes(rng.randrange(0, 100)), False)

    def test_rules(self):
        s = g.rules({V4, V6}, 101)
        self.assertNotIn('flush ruleset', s)
        self.assertNotIn('ct state established', s)
        self.assertIn('oifname "happ-xray" return', s)
        self.assertIn('ip6 daddr @vpn6 counter drop', s)
        self.assertIn('ip daddr @vpn4 counter drop', s)
        self.assertIn('vpn4 { ' + str(V4), s)
        self.assertIn('vpn6 { ' + str(V6), s)

    def test_registry_persistence(self):
        with tempfile.TemporaryDirectory() as testdir, patch.object(g, 'STATE', Path(testdir) / 'ips'), \
                patch.object(g, 'ACTIVE', Path(testdir) / 'active'), \
                patch.object(g, 'LEARNED', Path(testdir) / 'learned'), \
                patch.object(g, 'nft') as nft, patch.object(g, 'resolved_uid', return_value=101):
            r = g.Registry()
            r.store([V4])
            r.store([V6])
            self.assertEqual(g.known(), {V4, V6})
            g.Registry()
            self.assertIn(str(V4), nft.call_args.args[0])
            self.assertIn(str(V6), nft.call_args.args[0])
            self.assertEqual(g.STATE.stat().st_mode & 0o777, 0o600)

    def test_only_local_dns(self):
        self.assertEqual(self.resolve(g.PROBE)[1][0][3], ip('192.0.2.79'))
        self.doh.assert_not_called()
        self.plain.assert_not_called()

    def test_tunnel_socket_never_falls_back(self):
        with patch.object(g.socket, 'socket') as create:
            stream = create.return_value.__enter__.return_value
            stream.connect.side_effect = TimeoutError()
            with self.assertRaises(TimeoutError):
                original_doh(g.wire('example.org'))
            stream.setsockopt.assert_called_once_with(socket.SOL_SOCKET,
                                                     socket.SO_BINDTODEVICE, b'happ-xray\0')
            stream.connect.assert_called_once_with(('1.1.1.1', 443))
            create.assert_called_once()


original_doh = g.tunnel_doh


class LocalNetwork(unittest.TestCase):
    def test_udp_tcp_local(self):
        with contextlib.ExitStack() as stack:
            pool = stack.enter_context(g.concurrent.futures.ThreadPoolExecutor(max_workers=4))
            r = g.Resolver(g.domains(g.SAMPLE), Mock())
            for cls in (g.UDP, g.TCP):
                server = stack.enter_context(cls(('127.0.0.1', 0), g.DNSHandler))
                server.resolver = r
                server.pool, server.capacity = pool, threading.BoundedSemaphore(10)
                threading.Thread(target=server.serve_forever, args=(.03,), daemon=True).start()
                stack.callback(server.shutdown)
                for qtype in (1, 28):
                    with patch.object(g, 'tun_present', return_value=False):
                        query = g.wire('old.example.org', qtype)
                        data = g.plain(query, cls is g.TCP, server.server_address, marked=False)
                        self.assertEqual(g.parse_answers(query, data), (5, []))
                    with patch.object(g, 'tun_present', return_value=True), \
                            patch.object(g, 'tunnel_doh', side_effect=lambda q, **kwargs: good(q)):
                        data = g.plain(query, cls is g.TCP, server.server_address, marked=False)
                        self.assertEqual(g.parse_answers(query, data)[1][0][3],
                                         V4 if qtype == 1 else V6)


class InstallTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for item in ('SERVICE', 'EXE', 'CONF', 'POLICY', 'STATE', 'BIND',
                     'LEARNED', 'ACTIVE', 'SYNC_SERVICE', 'FEED'):
            stack.enter_context(patch.object(g, item, base / item))
        self.sys = stack.enter_context(patch.object(g, 'systemctl', return_value=Mock(returncode=3)))
        self.nft = stack.enter_context(patch.object(g, 'nft'))
        stack.enter_context(patch.object(g, 'preflight'))
        stack.enter_context(patch.object(g, 'run'))
        stack.enter_context(patch.object(g, 'table_exists', return_value=True))
        stack.enter_context(patch.object(g, 'verify_stub'))
        self.ordinary = stack.enter_context(patch.object(g, 'verify_ordinary_dns'))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def test_roundtrip(self):
        g.install()
        self.assertEqual(g.CONF.read_text(), g.SAMPLE)
        self.assertEqual(g.SERVICE.read_text(), g.UNIT_TEXT)
        self.assertEqual(g.EXE.stat().st_mode & 0o777, 0o755)
        self.assertEqual(g.POLICY.read_text(), g.CHROME)
        g.remove()
        self.nft.assert_called_once_with('delete table inet happ_guard')
        self.assertFalse(any(x.exists() for x in (g.EXE, g.CONF, g.SERVICE, g.POLICY)))

    def test_rollback_dns(self):
        self.ordinary.side_effect = RuntimeError('DNS error')
        with self.assertRaises(RuntimeError):
            g.install()
        self.nft.assert_called_once_with('delete table inet happ_guard')
        self.assertFalse(any(x.exists() for x in (g.EXE, g.CONF, g.SERVICE, g.POLICY)))

    def test_custom_lists_survive_removal(self):
        g.install()
        g.CONF.write_text('foo.example\n')
        g.POLICY.write_text('{}')
        g.remove()
        self.assertEqual(g.CONF.read_text(), 'foo.example\n')
        self.assertEqual(g.POLICY.read_text(), '{}')

    def test_rollback_before_install(self):
        g.preflight.side_effect = RuntimeError('preflight')
        with self.assertRaises(RuntimeError):
            g.install()
        self.sys.assert_not_called()
        self.nft.assert_not_called()
        self.assertFalse(g.EXE.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
