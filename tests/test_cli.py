# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
"""Проверки команд без root, доступа к внешней сети и чтения профиля пользователя."""
import contextlib
import io
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

import happ_guard as g


class PublicCommands(unittest.TestCase):
    def run_script(self, *args):
        return subprocess.run(
            [sys.executable, '-I', str(Path(g.__file__).resolve()), *args],
            text=True, capture_output=True, timeout=10,
        )

    def test_version(self):
        result = self.run_script('--version')
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), 'Happ Guard ' + g.VERSION)

    def test_preview(self):
        result = self.run_script('preview')
        self.assertEqual(result.returncode, 0)
        self.assertIn('table inet happ_guard', result.stdout)
        self.assertNotIn('flush ruleset', result.stdout)

    def test_explicit_target(self):
        names = g.domains(g.SAMPLE)
        self.assertEqual(g.check_target(names, 'WWW.Example.org.'), 'www.example.org')
        for host in ('example.net', 'noexample.org', 'https://example.org', g.PROBE):
            with self.subTest(host=host), self.assertRaises(g.SyncError):
                g.check_target(names, host)

    def test_no_queries_outside_policy(self):
        names = g.domains('safe.test')
        with contextlib.ExitStack() as stack:
            for fn in ('check_system', 'systemctl', 'verify_stub', 'verify_ordinary_dns'):
                stack.enter_context(patch.object(g, fn))
            stack.enter_context(patch.object(g, 'active_names', return_value=names))
            stack.enter_context(patch.object(g, 'BIND'))
            g.BIND.exists.return_value = False
            probe = stack.enter_context(patch.object(g, 'diagnose_dns'))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            with self.assertRaises(g.SyncError):
                g.check('unselected.test')
            probe.assert_not_called()

    def test_default_and_bounded_selection(self):
        self.assertEqual(g.sample_hosts(g.domains(g.SAMPLE)), ['example.org'])
        many = g.domains(''.join(f'm{i}.example\n' for i in range(50)))
        self.assertEqual(len(g.sample_hosts(many)), 24)
        self.assertTrue(set(g.sample_hosts(many)) <= many)

    def test_single_file_install_source(self):
        with patch.object(g, 'root'), patch.object(g, 'check') as fn, \
                patch.object(sys, 'argv', ['happ-guard', 'check', 'www.example.org']), \
                patch.object(g.os, 'umask'):
            g.main()
            fn.assert_called_once_with('www.example.org')
