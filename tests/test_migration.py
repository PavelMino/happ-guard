# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
"""Совместимость структуры профиля и снимка при обновлении."""
import contextlib
import unittest
from unittest.mock import patch, call
from pathlib import Path

import happ_guard as g
from tests import test_sync, test_upgrades


class Rename(unittest.TestCase):
    def setUp(self):
        self.fixture = test_sync.Sync()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.p = self.fixture.p
        self.sub = self.fixture.sub

    def test_exact_name(self):
        self.assertEqual(g.PROFILE, 'selective-guard VPN')
        for s in ('Selective VPN', 'Selective-guard VPN', 'selective-guard vpn', 'selective-guard VPN '):
            self.p['name'] = self.sub['selectedProfile'] = s
            with self.assertRaises(g.SyncError):
                self.fixture.read()

    def test_not_selected(self):
        self.sub['selectedProfile'] = 'Selective VPN'
        with self.assertRaises(g.SyncError):
            self.fixture.read()

    def test_both_exist(self):
        self.fixture.all['routings'].insert(0, dict(self.p, name='Selective VPN', proxySites=['domain:wrong.example']))
        names = g.Matcher(self.fixture.read(42))
        self.assertTrue(names.match('www.example.org'))
        self.assertFalse(names.match('wrong.example'))

    def test_old_assets_directory_only_when_explicit(self):
        f = self.fixture
        oldpath = g.files_for(f.base, 42, 'Selective VPN')[1].parent
        f.a.parent.rename(oldpath)
        with self.assertRaises(FileNotFoundError):
            f.read(42)
        self.p['locationAssetPath'] = str(oldpath)
        self.assertEqual(f.read(42), f.initial)
        self.p['locationAssetPath'] = str(g.files_for(f.base, 43, 'Selective VPN')[1].parent)
        with self.assertRaises(g.SyncError):
            f.read(42)

    def test_no_false_success(self):
        doc = dict(self.fixture.initial, profile='Selective VPN')
        with self.assertRaises(g.SyncError):
            g.Matcher(doc)


class Migration(unittest.TestCase):
    def setUp(self):
        self.u = test_upgrades.UpdateTests()
        self.u.setUp()
        self.addCleanup(self.u.doCleanups)
        self.addCleanup(self.u.tearDown)
        self.cfg = {'uid': 1000, 'sid': 42}
        self.unit = g.sync_unit(**self.cfg).replace('selective-guard VPN', 'Selective VPN')
        g.SYNC_SERVICE.write_text(self.unit)
        g.BIND.write_text(g.encode(self.cfg))
        f = test_sync
        domains, ips = g.expand(f.SITES, ['geoip:MESSAGES'], f.SITE_DB, f.IP_DB)
        self.doc = dict(version=1, sid=42, sites=f.SITES, ips=['geoip:MESSAGES'], rules=domains, nets=ips, hashes=['0'*64, '1'*64])
        self.newdoc = dict(self.doc, version=2, profile='selective-guard VPN')
        g.Matcher(self.doc)
        g.ACTIVE.write_text(g.encode(self.doc))
        g.LEARNED.write_text(g.encode({g.rule_key('domain:example.org'):['1.1.1.1']}))
        self.prev = g.active_names()
        self.assertEqual(self.prev.doc, self.doc)
        self.nft_before = g.known()
        self.resolver = g.Resolver(self.prev, g.Registry(self.prev))
        self.u.nft.reset_mock()
        self.s = contextlib.ExitStack()
        self.addCleanup(self.s.close)
        self.s.enter_context(patch.object(g, 'FEED', g.BIND.parent / 'test-socket'))
        g.FEED.touch()
        self.s.enter_context(patch.object(g, 'run'))
        self.feed = self.s.enter_context(patch.object(g, 'feed', return_value=g.Matcher(self.newdoc)))
        self.s.enter_context(patch.object(g.time, 'sleep', side_effect=lambda n:g.polling(self.resolver, None)))

    def test_full_migration(self):
        g.upgrade()
        self.assertEqual(g.binding(), self.cfg)
        self.assertEqual(g.current_sync_unit(), g.sync_unit(**self.cfg))
        self.assertEqual(g.active_names().doc, self.newdoc)
        self.assertEqual(g.known(), self.nft_before)
        self.assertIn('198.51.100.0/24', self.u.nft.call_args_list[0].args[0])
        self.assertIn(call('stop', g.SYNC_UNIT), self.u.sys.call_args_list)
        self.assertIn(call('restart', g.SYNC_UNIT), self.u.sys.call_args_list)
        self.assertNotIn(call('stop', g.UNIT), self.u.sys.call_args_list)
        self.assertTrue(all('delete table inet happ_guard\n' in c.args[0] and 'table inet happ_guard {' in c.args[0] for c in self.u.nft.call_args_list))

    def test_bad_unit_unchanged(self):
        g.SYNC_SERVICE.write_text(self.unit + '#manual\n')
        with self.assertRaises(g.SyncError):
            g.upgrade()
        self.assertEqual(g.EXE.read_bytes(), self.u.original)
        self.assertEqual(g.SYNC_SERVICE.read_text(), self.unit + '#manual\n')
        self.assertEqual(g.active_names().doc, self.doc)
        self.assertNotIn(call('stop', g.SYNC_UNIT), self.u.sys.call_args_list)

    def test_fail_main_rollback(self):
        self.u.probe.side_effect = [None, RuntimeError("dns down"), None]
        with self.assertRaisesRegex(RuntimeError, 'Восстановлена'):
            g.upgrade()
        self.assertEqual(g.EXE.read_bytes(), self.u.original)
        self.assertEqual(g.SYNC_SERVICE.read_text(), self.unit)
        self.assertEqual(g.active_names().doc, self.doc)
        self.assertEqual(g.known(), self.nft_before)

    def test_pending_when_new_profile_missing(self):
        self.feed.side_effect = ConnectionError('not ready')
        with self.assertRaisesRegex(RuntimeError, 'sudo happ-guard sync'):
            g.upgrade()
        self.assertEqual(g.EXE.read_bytes(), Path(g.__file__).read_bytes())
        self.assertEqual(g.SYNC_SERVICE.read_text(), g.sync_unit(**self.cfg))
        self.assertEqual(g.active_names().doc, self.doc)
        self.assertEqual(g.known(), self.nft_before)
        self.feed.side_effect = None
        g.link_or_sync(False)
        self.assertEqual(g.active_names().doc, self.newdoc)
        self.assertEqual(g.known(), self.nft_before)

    def test_from_121(self):
        g.PREVIOUS_RELEASES[self.u.digest] = '1.2.1'
        g.SYNC_SERVICE.write_text(g.sync_unit(**self.cfg))
        g.ACTIVE.write_text(g.encode(self.newdoc))
        g.upgrade()
        self.assertEqual(g.binding(), self.cfg)
        self.assertEqual(g.active_names().doc, self.newdoc)
        self.assertEqual(g.known(), self.nft_before)
        self.assertEqual(g.current_sync_unit(), g.sync_unit(**self.cfg))
