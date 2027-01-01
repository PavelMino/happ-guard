# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
import unittest
from unittest.mock import patch, Mock
import contextlib
import hashlib
import io
import os
import ssl
import tempfile
import time
from pathlib import Path
import ipaddress

import happ_guard as g


class RetryTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        self.tun = stack.enter_context(patch.object(g, 'tun_present', return_value=True))
        self.udp = stack.enter_context(patch.object(g, 'plain'))
        self.doh = stack.enter_context(patch.object(g, 'tunnel_doh'))
        stack.enter_context(patch.object(g.time, 'sleep'))
        self.err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.registry = Mock()
        self.r = g.Resolver(g.domains(g.SAMPLE), self.registry)
        self.query = g.wire('www.example.org')

    def test_timeout_once(self):
        def fail_then_work(buf, deadline):
            if self.doh.call_count == 1:
                raise g.DoHTimeout('TLS')
            return g.reply(buf, addresses=[ipaddress.ip_address('1.0.0.1')])
        self.doh.side_effect = fail_then_work
        code, rows = g.parse_answers(self.query, self.r.answer(self.query, True))
        self.assertEqual(code, 0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(self.doh.call_count, 2)
        self.assertEqual(self.doh.call_args_list[0], self.doh.call_args_list[1])
        self.assertIn('TLS', self.err.getvalue())
        self.udp.assert_not_called()
        self.registry.store.assert_called_once()

    def test_timeout_twice(self):
        self.doh.side_effect = g.DoHTimeout('TLS')
        self.assertEqual(g.parse_answers(self.query, self.r.answer(self.query, True)), (2, []))
        self.assertEqual(self.doh.call_count, 2)
        self.udp.assert_not_called()
        self.registry.store.assert_not_called()

    def test_disconnect_prevents_retry(self):
        self.tun.side_effect = [True, True, False]
        self.doh.side_effect = TimeoutError()
        self.assertEqual(g.parse_answers(self.query, self.r.answer(self.query, True)), (2, []))
        self.doh.assert_called_once()
        self.udp.assert_not_called()

    def test_bad_certificate(self):
        self.doh.side_effect = ssl.SSLCertVerificationError('bad certificate')
        self.assertEqual(g.parse_answers(self.query, self.r.answer(self.query, False)), (2, []))
        self.doh.assert_called_once()
        self.udp.assert_not_called()

    def test_nodata(self):
        self.udp.side_effect = lambda q, **kwargs: g.reply(q)
        self.assertEqual(g.diagnose_dns('www.example.org', 28), ('NODATA', set()))

    def test_distinguishes_errors(self):
        for code, label in [(2, 'SERVFAIL'), (3, 'NXDOMAIN'), (5, 'REFUSED')]:
            self.udp.side_effect = lambda q, **kwargs: g.reply(q, code)
            self.assertEqual(g.diagnose_dns('www.example.org', 1)[0], label)
        self.udp.side_effect = TimeoutError()
        self.assertEqual(g.diagnose_dns('www.example.org', 1)[0], 'TIMEOUT')

    def test_expired_budget(self):
        self.doh.side_effect = TimeoutError()
        with self.assertRaises(TimeoutError):
            g.protected_doh(self.query, time.monotonic() - 0.1)
        self.doh.assert_called_once()
        self.udp.assert_not_called()


class UpdateTests(unittest.TestCase):
    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        for item in ('SERVICE', 'EXE', 'CONF', 'POLICY', 'STATE', 'ACTIVE', 'BIND', 'LEARNED', 'SYNC_SERVICE'):
            stack.enter_context(patch.object(g, item, base / item))
        # Исторические дистрибутивы не входят в репозиторий. Имитируем только
        # содержимое старого файла и его локальную контрольную сумму.
        self.original = b'# synthetic previous release for migration tests\n'
        self.digest = hashlib.sha256(self.original).hexdigest()
        stack.enter_context(patch.dict(g.PREVIOUS_RELEASES, {self.digest: '1.2'}))
        g.EXE.write_bytes(self.original)
        g.SERVICE.write_text(g.UNIT_TEXT)
        g.CONF.write_text('example.org\n')
        g.STATE.write_text('1.0.0.1\n')
        self.files = [(path, path.read_bytes()) for path in (g.CONF, g.STATE, g.SERVICE)]
        original_stat = Path.stat
        def stat(path, *args, **kwargs):
            result = original_stat(path, *args, **kwargs)
            if path == g.EXE:
                l = list(result)
                l[4] = 0
                return os.stat_result(l)
            return result
        stack.enter_context(patch.object(Path, 'stat', stat))
        self.sys = stack.enter_context(patch.object(g, 'systemctl'))
        self.nft = stack.enter_context(patch.object(g, 'nft'))
        stack.enter_context(patch.object(g, 'smoke'))
        self.probe = stack.enter_context(patch.object(g, 'verify_ordinary_dns'))
        for method, value in [('check_system', True), ('verify_stub', None), ('table_exists', True), ('resolved_uid', 101)]:
            stack.enter_context(patch.object(g, method, return_value=value))
        stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
        stack.enter_context(contextlib.redirect_stderr(io.StringIO()))

    def tearDown(self):
        for path, data in self.files:
            self.assertEqual(path.read_bytes(), data)
        self.assertFalse(g.POLICY.exists())

    def test_success_and_repeat(self):
        g.upgrade()
        self.assertEqual(g.EXE.read_bytes(), Path(g.__file__).read_bytes())
        self.assertEqual(g.EXE.stat().st_mode & 0o777, 0o755)
        g.upgrade()
        self.assertEqual(self.sys.call_count, 2)
        self.nft.assert_called_once()
        self.assertTrue(self.nft.call_args.kwargs['dry'])

    def test_changed(self):
        g.EXE.write_bytes(b'changed')
        with self.assertRaises(RuntimeError):
            g.upgrade()
        self.sys.assert_not_called()
        self.assertEqual(g.EXE.read_bytes(), b'changed')

    def test_rollback(self):
        self.probe.side_effect = [None, RuntimeError("dns down"), None]
        with self.assertRaisesRegex(RuntimeError, 'Восстановлена'):
            g.upgrade()
        self.assertEqual(self.sys.call_count, 3)
        self.assertEqual(g.EXE.read_bytes(), self.original)

    def test_restart_failure(self):
        self.sys.side_effect = [None, RuntimeError('systemctl'), None]
        with self.assertRaisesRegex(RuntimeError, 'Восстановлена'):
            g.upgrade()
        self.assertEqual(g.EXE.read_bytes(), self.original)


class RealTLSStage(unittest.TestCase):
    def test_ssl_failure(self):
        with patch.object(g.socket, 'socket') as s, patch.object(g, 'ssl_context') as ctx:
            sock = s.return_value.__enter__.return_value
            ctx.return_value.wrap_socket.side_effect = TimeoutError('handshake timed out')
            with self.assertRaisesRegex(g.DoHTimeout, 'TLS'):
                g.tunnel_doh(g.wire('www.example.org'))
            sock.setsockopt.assert_called_once_with(g.socket.SOL_SOCKET, g.socket.SO_BINDTODEVICE, b'happ-xray\0')
            sock.connect.assert_called_once_with(('1.1.1.1', 443))

if __name__ == '__main__':
    unittest.main()
