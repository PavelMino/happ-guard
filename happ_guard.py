#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Happ Guard contributors
"""Выборочная защита соединений для Happ в режиме TUN на Ubuntu.
Перед установкой выполните /usr/bin/python3 -I happ_guard.py inspect без sudo.
Инструкция, ограничения и восстановление сети описаны в README.md."""
import argparse
import concurrent.futures
import contextlib
import ctypes as C
import functools
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import socket
import socketserver
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import weakref

VERSION = '1.2.2'
NAME = 'happ-guard'
UNIT = NAME + '.service'
EXE = Path('/usr/local/sbin/happ-guard')
SERVICE = Path('/etc/systemd/system') / UNIT
CONF = Path('/etc/happ-guard/domains.txt')
STATE = Path('/var/lib/happ-guard/addresses.txt')
POLICY = Path('/etc/opt/chrome/policies/managed/happ-guard-dns.json')
CHROME = '{"DnsOverHttpsMode":"off"}\n'
NFT = '/usr/sbin/nft'
IP = '/usr/sbin/ip'
TABLE = 'inet happ_guard'
TUN = 'happ-xray'
STUB = ('127.0.0.53', 53)
PORT = 753
# Только точные копии опубликованных скриптов можно обновлять автоматически.
PREVIOUS_RELEASES = {
    '89840762d23fb28b44314ce5a84dedeaa04783dddffda3c8abe91349bb55012e': '1.2',
    'f86680b03b59820812e6dafee8bb3ec65c51136fd1ae77f13e3a9102eb7a5dcf': '1.2.1',
}
DOH_BUDGET = 13.0
CHECK_TIMEOUT = 17.0
MARK = 0x48475053
DOH_IP = '1.1.1.1'
DOH_NAME = 'cloudflare-dns.com'
PROBE = 'probe.happ-guard.invalid'
SAMPLE = """# По одному домену в строке, включая поддомены. Имя без https:// и путей.
# Демонстрационное правило действует в ручном режиме. Замените своим.
example.org
"""
UNIT_TEXT = """[Unit]
Description=Happ Guard for happ-xray
DefaultDependencies=no
After=local-fs.target systemd-modules-load.service nftables.service ufw.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
StartLimitIntervalSec=0

[Service]
Type=notify
ExecStart=/usr/bin/python3 -I /usr/local/sbin/happ-guard serve
Restart=always
RestartSec=2
TimeoutStartSec=25
TimeoutStopSec=6
StateDirectory=happ-guard
StateDirectoryMode=0700
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def run(*argv, data=None, check=True, timeout=12):
    result = subprocess.run(argv, input=data, text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{' '.join(argv)} — {result.stderr.strip() or result.stdout.strip()}")
    return result


def nft(text, dry=False):
    return run(NFT, *(['-c'] if dry else []), '-f', '-', data=text + '\n').stdout


def systemctl(*args, check=True):
    return run('/usr/bin/systemctl', *args, check=check, timeout=40)


def atomic(path, text, mode=0o644):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', encoding='utf-8', dir=path.parent, delete=False) as tmp:
        try:
            tmp.write(text)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
            fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def domains(text):
    result = set()
    for line in text.splitlines():
        name = line.partition('#')[0].strip().lower().removeprefix('*.').removesuffix('.')
        if not name:
            continue
        parts = name.split('.')
        if (len(name) > 253 or len(parts) < 2 or parts[-1].isdigit()
                or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p)
                           for p in parts)):
            raise ValueError(f'Некорректный домен {name!r}. Для IDN используйте Punycode.')
        result.add(name)
    if not result:
        raise ValueError('Список доменов пуст.')
    return frozenset(result)


# Режим синхронизации с локальным профилем Happ для Linux.
PROFILE = 'selective-guard VPN'
OLD_PROFILE = 'Selective VPN'  # Только для совместимости при обновлении с 1.2.
FEED = Path('/run/happ-guard-sync/current.sock')
SYNC_UNIT = 'happ-guard-sync.service'
SYNC_SERVICE = SERVICE.with_name(SYNC_UNIT)
BIND = STATE.with_name('source.json')
ACTIVE = STATE.with_name('active.json')
LEARNED = STATE.with_name('by-rule.json')
LIMIT = 8 * 1024 * 1024
KINDS = ('keyword', 'regexp', 'domain', 'full')


class SyncError(ValueError):
    """Сообщение без содержимого профиля."""


def require(condition, message='Некорректные данные маршрутизации.'):
    if not condition:
        raise SyncError(message)


def encode(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n'


def unique_keys(items):
    result = {}
    for key, value in items:
        require(key not in result, 'Повторяющийся ключ JSON.')
        result[key] = value
    return result


def decode(raw):
    try:
        return json.loads(raw, object_pairs_hook=unique_keys)
    except (ValueError, RecursionError):
        raise SyncError('Повреждён JSON или запись ещё не закончена.') from None


def identity(st):
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def regular(path, cap):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as f:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and 0 < st.st_size <= cap, 'Тип или размер файла не подходит.')
        data = f.read(cap + 1)
        require(len(data) == st.st_size and identity(os.fstat(fd)) == identity(st),
                'Файл обновляется. Повторите синхронизацию.')
        return data


def varint(buf, pos):
    n = 0
    for bit in range(0, 70, 7):
        require(pos < len(buf), 'Обрыв varint в .dat.')
        b = buf[pos]
        pos += 1
        require(bit != 63 or b <= 1, 'Переполнение varint.')
        n |= (b & 127) << bit
        if b < 128:
            return n, pos
    raise SyncError('Повреждён varint.')


def fields(buf):
    # Нужны только varint и length-delimited из схемы Xray router.
    pos = 0
    while pos < len(buf):
        key, pos = varint(buf, pos)
        index, kind = key >> 3, key & 7
        require(0 < index < 2**29 and kind in (0, 2), 'Неизвестный формат Geo-базы.')
        value, pos = varint(buf, pos)
        if kind == 2:
            end = pos + value
            require(end <= len(buf), 'Geo-база оборвана.')
            value, pos = buf[pos:end], end
        yield index, value


def text_field(value):
    require(isinstance(value, memoryview) and 0 < len(value) <= 1024, 'Ошибка поля Geo-базы.')
    try:
        return bytes(value).decode('utf-8')
    except UnicodeError:
        raise SyncError('Ошибка кодировки Geo-базы.') from None


def geo_records(data, wanted):
    found = set()
    for field, entry in fields(memoryview(data)):
        require(field == 1 and isinstance(entry, memoryview), 'Некорректный Geo-список.')
        # В стандартных .dat код группы идёт первым. Остальные группы пропускаем целиком.
        code = next((text_field(x).upper() for i, x in fields(entry) if i == 1), None)
        require(code, 'Группа без имени в Geo-базе.')
        if code not in wanted:
            continue
        require(code not in found, 'Повторяющаяся группа в Geo-базе.')
        found.add(code)
        count = keys = 0
        for num, obj in fields(entry):
            if num == 1:
                keys += 1
            elif num == 2:
                require(isinstance(obj, memoryview) and 0 < len(obj) <= 65536)
                count += 1
                yield code, obj
            else:
                require(num == 3 and obj == 0, 'Обратные или нестандартные Geo-правила не поддержаны.')
        require(keys == 1 and count, 'Пустая или неоднозначная Geo-группа.')
    if found != set(wanted):
        raise SyncError('В базе нет группы ' + ', '.join(sorted(set(wanted) - found))[:160])


def geo_domain(obj):
    typ, value, attrs = 0, None, set()
    for k, v in fields(obj):
        if k == 1:
            typ = v
        elif k == 2:
            value = text_field(v)
        elif k == 3:
            require(isinstance(v, memoryview))
            attrs.update(text_field(a).lower() for i, a in fields(v) if i == 1)
        else:
            raise SyncError('Неподдерживаемое поле GeoSite.')
    require(isinstance(typ, int) and 0 <= typ < 4 and value, 'Неизвестный тип GeoSite.')
    return KINDS[typ], value, attrs


def geo_cidr(obj):
    pair = dict(fields(obj))
    addr, prefix = pair.get(1), pair.get(2, 0)
    require(set(pair) <= {1, 2} and isinstance(addr, memoryview) and len(addr) in (4, 16)
            and type(prefix) is int and 0 < prefix <= 8 * len(addr), 'Ошибка адреса GeoIP.')
    return str(ipaddress.ip_network((bytes(addr), prefix), strict=False))


def domain_value(kind, value):
    require(isinstance(value, str) and value and len(value) <= 512 and value.isascii()
            and value.isprintable() and value.strip() == value, 'Некорректное значение GeoSite.')
    if kind == 'regexp':
        return value
    if kind == 'keyword':
        require(re.fullmatch(r'[A-Za-z0-9._-]+', value), 'Неизвестный формат keyword.')
        return value.lower()
    name = value.lower().removesuffix('.')
    require(kind in ('domain', 'full') and 0 < len(name) <= 253 and
            all(re.fullmatch(r'[a-z0-9_-]{1,63}', x) for x in name.split('.')),
            'Ошибка доменного правила.')
    return name


def network(value):
    require(isinstance(value, str) and len(value) <= 64 and
            re.fullmatch(r'[a-fA-F0-9.:]+(?:/[0-9]{1,3})?', value), 'Некорректный IP или CIDR.')
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise SyncError('Ошибка в IP или CIDR.') from None
    require(net.prefixlen > 0 and not net.overlaps(ipaddress.ip_network(
        '127.0.0.0/8' if net.version == 4 else '::1/128')), 'Недопустимый диапазон с loopback.')
    return net


def group_code(value):
    require(isinstance(value, str) and re.fullmatch(r'[a-zA-Z0-9._-]{1,90}', value),
            'Некорректное имя группы или неподдерживаемое исключение.')
    return value.upper()


def expand(sites, ips, site_data, ip_data):
    require(type(sites) is list and type(ips) is list and 0 < len(sites) + len(ips) <= 8192,
            'Список Proxy пуст или слишком велик.')
    out = {k: set() for k in KINDS}
    cidrs, groups, geoips = set(), {}, set()
    for raw in sites:
        require(isinstance(raw, str) and len(raw) <= 1024)
        line = raw.strip()
        key, sep, body = line.partition(':')
        key = key.lower()
        if not sep:
            # Строка без префикса в routing.rules.domain Xray означает подстроку.
            key, body = 'keyword', line
        if key == 'geosite':
            code, *attrs = body.split('@')
            attrs = frozenset(group_code(a).lower() for a in attrs)
            groups.setdefault(group_code(code), set()).add(attrs)
        else:
            require(key in KINDS, 'Неподдерживаемое правило в proxySites.')
            out[key].add(domain_value(key, body))
    for raw in ips:
        require(isinstance(raw, str))
        line = raw.strip()
        if line.lower().startswith('geoip:'):
            geoips.add(group_code(line[6:]))
        else:
            cidrs.add(str(network(line)))
    if groups:
        hits = set()
        for code, obj in geo_records(site_data, groups):
            kind, value, attrs = geo_domain(obj)
            for needed in groups[code]:
                if needed <= attrs:
                    hits.add((code, needed))
                    out[kind].add(domain_value(kind, value))
        require(len(hits) == sum(map(len, groups.values())), 'Пустой результат фильтра GeoSite.')
    if geoips:
        for code, obj in geo_records(ip_data, geoips):
            cidrs.add(geo_cidr(obj))
    return {k: sorted(v) for k, v in out.items()}, sorted(cidrs)


def select_profile(config, expected=None):
    require(type(config) is dict and type(config.get('routings')) is list
            and type(config.get('subConfigs')) is list, 'Формат routing.json изменился.')
    enabled = [s.get('subscriptionId') for s in config['subConfigs'] if type(s) is dict
               and s.get('selectedProfile') == PROFILE and s.get('enabled') is True
               and s.get('ignoreProfile') is False]
    matches = [p for p in config['routings'] if type(p) is dict and p.get('name') == PROFILE
               and p.get('subscriptionId') in enabled
               and (expected is None or expected == p.get('subscriptionId'))]
    require(len(matches) == 1, f'Нужен один выбранный и включённый профиль «{PROFILE}».')
    p = matches[0]
    sid = p.get('subscriptionId')
    require(type(sid) is int and 0 < sid < 2**63 and enabled.count(sid) == 1)
    require(p.get('globalProxy') is False and p.get('fakeDns') is False,
            'Для этого режима отключите глобальный прокси и Fake DNS в Happ.')
    require(p.get('geoFilesError') == 0 and all(p.get(k) is False for k in
            ('notAvailable', 'geoIpFailed', 'geoSiteFailed')), 'Happ сообщает об ошибке профиля или баз.')
    require('proxySites' in p and 'proxyIp' in p, 'Отсутствуют поля Proxy.')
    return p


def files_for(home, sid, folder=PROFILE):
    require(folder in (PROFILE, OLD_PROFILE))
    base = home/'.local/share/Happ/routing'/str(sid)/folder
    return home/'.config/Happ/routing.json', base/'geosite.dat', base/'geoip.dat'


def stamp(paths):
    return tuple(identity(path.lstat()) for path in paths)


def collect(home, expected=None):
    config = home/'.config/Happ/routing.json'
    first = identity(config.lstat())
    p = select_profile(decode(regular(config, LIMIT)), expected)
    sid = p['subscriptionId']
    # После переименования Happ может сохранить прежнее имя каталога.
    # Используем только явно указанный каталог уже выбранного нового профиля.
    require(isinstance(p.get('locationAssetPath'), str), 'Не указан каталог геобаз.')
    assets = Path(p['locationAssetPath'])
    paths = files_for(home, sid, assets.name)
    require(assets == paths[1].parent, 'Каталог геобаз не совпал с профилем.')
    before = stamp(paths)
    require(first == before[0], 'Happ обновляет настройки.')
    a, b = [regular(path, 96 * 1024 * 1024) for path in paths[1:]]
    sites, ips = p['proxySites'], p['proxyIp']
    ruleset, nets = expand(sites, ips, a, b)
    doc = dict(version=2, profile=PROFILE, sid=sid, rules=ruleset, nets=nets, sites=sites, ips=ips,
               hashes=[hashlib.sha256(data).hexdigest() for data in (a, b)])
    require(stamp(paths) == before, 'Happ обновляет файлы. Повторите проверку.')
    require(len(encode(doc)) <= LIMIT, 'Снимок слишком большой.')
    return doc, (paths, before)


@functools.lru_cache(maxsize=1)
def pcre():
    # Системная библиотека Ubuntu. Все указатели явно описаны для 64-разрядного ABI.
    lib = C.CDLL('libpcre2-8.so.0')
    ptr, sz, u32 = C.c_void_p, C.c_size_t, C.c_uint32
    for func, restype, args in (
            ('compile', ptr, [C.c_char_p, sz, u32, C.POINTER(C.c_int), C.POINTER(sz), ptr]),
            ('code_free', None, [ptr]),
            ('match_data_create', ptr, [u32, ptr]),
            ('match_data_free', None, [ptr]),
            ('match', C.c_int, [ptr, C.c_char_p, sz, sz, u32, ptr, ptr])):
        method = getattr(lib, 'pcre2_' + func + '_8')
        method.argtypes, method.restype = args, restype
    return lib


class Pattern:
    def __init__(self, value):
        require('(*' not in value and '(?C' not in value, 'Неподдерживаемое расширение regexp.')
        self.lib = lib = pcre()
        data = b'(*LIMIT_MATCH=100000)(*LIMIT_DEPTH=256)(*LIMIT_HEAP=1024)' + value.encode('ascii')
        err, offset = C.c_int(), C.c_size_t()
        self.code = lib.pcre2_compile_8(data, len(data), 0, C.byref(err), C.byref(offset), None)
        require(self.code, 'Не удалось скомпилировать regexp из профиля.')
        weakref.finalize(self, lib.pcre2_code_free_8, self.code)

    def matches(self, name):
        raw = name.encode('ascii')
        slot = self.lib.pcre2_match_data_create_8(1, None)
        require(slot, 'Ошибка памяти regexp.')
        try:
            rc = self.lib.pcre2_match_8(self.code, raw, len(raw), 0, 0, slot, None)
            require(rc >= -1, 'Лимит или ошибка regexp. Запрос отклонён.')
            return rc >= 0
        finally:
            self.lib.pcre2_match_data_free_8(slot)


class Matcher:
    def __init__(self, doc):
        keys = {'version', 'sid', 'rules', 'nets', 'sites', 'ips', 'hashes'}
        require(type(doc) is dict and type(doc.get('sid')) is int and 0 < doc['sid'] < 2**63)
        require((doc.get('version') == 1 and set(doc) == keys) or
                (doc.get('version') == 2 and set(doc) == keys | {'profile'} and
                 doc['profile'] == PROFILE), 'Неизвестный профиль или формат снимка.')
        self.doc = doc
        hashes = doc['hashes']
        require(type(hashes) is list and len(hashes) == 2 and
                all(isinstance(s, str) and re.fullmatch('[a-f0-9]{64}', s) for s in hashes))
        for key in ('sites', 'ips', 'nets'):
            values = doc[key]
            require(type(values) is list and len(values) <= 65536 and
                    all(isinstance(x, str) and 0 < len(x) <= 1024 and x.isascii()
                        and x.isprintable() for x in values))
        require(0 < len(doc['sites']) + len(doc['ips']) <= 8192)
        data = doc['rules']
        require(type(data) is dict and set(data) == set(KINDS))
        limits = {'domain': 120000, 'full': 120000, 'keyword': 3000, 'regexp': 256}
        cooked = {}
        for kind in KINDS:
            require(type(data[kind]) is list and len(data[kind]) <= limits[kind],
                    'Слишком большая группа правил.')
            cooked[kind] = frozenset(domain_value(kind, x) for x in data[kind])
        self.suffix = cooked['domain']
        self.full = cooked['full']
        self.keywords = sorted(cooked['keyword'])
        self.patterns = [(s, Pattern(s)) for s in sorted(cooked['regexp'])]
        self.keys = {rule_key(k + ':' + name) for k in KINDS for name in cooked[k]}
        nets = [network(x) for x in doc['nets']]
        self.nets = tuple(n for ver in (4, 6) for n in ipaddress.collapse_addresses(
            a for a in nets if a.version == ver))
        require(bool(self.keys) == bool(doc['sites']) and bool(nets) == bool(doc['ips']),
                'Списки до и после раскрытия групп не согласованы.')
        require(len(self.nets) <= 32768, 'Слишком много диапазонов для фильтра.')

    def match(self, name):
        if name in self.full:
            return 'full:' + name
        current = name
        while current:
            if current in self.suffix:
                return 'domain:' + current
            current = current.partition('.')[2]
        for word in self.keywords:
            if word in name:
                return 'keyword:' + word
        for source, pattern in self.patterns:
            if pattern.matches(name):
                return 'regexp:' + source
        return None

    def summary(self):
        doc = self.doc
        source = doc.get('profile', OLD_PROFILE + ' (сохранённый снимок 1.2)')
        print(f"{source} — proxySites {len(doc['sites'])}, proxyIp {len(doc['ips'])}")
        print('После раскрытия GeoSite —', ', '.join(f"{k} {len(doc['rules'][k])}" for k in KINDS))
        print('Подсети IPv4 / IPv6 —', ' / '.join(str(sum(n.version == v for n in self.nets))
                                               for v in (4, 6)))
        print('SHA-256 GeoSite / GeoIP —', ' / '.join(x[:16] for x in doc['hashes']))


def rule_key(rule):
    return hashlib.sha256(rule.encode('ascii')).hexdigest()


def inspect_profile():
    if os.geteuid() == 0:
        raise SyncError('Запустите inspect от пользователя Happ, без sudo.')
    doc, _ = collect(Path.home())
    names = Matcher(doc)
    names.summary()
    print('Группы —', ', '.join(x for x in doc['sites'] + doc['ips'] if
                                   x.lower().startswith(('geosite:', 'geoip:'))) or 'нет')
    if CONF.is_file() and os.access(CONF, os.R_OK):
        before = domains(CONF.read_text())
        removed = sorted(x for x in before if not names.match(x))
        print('Домены прежнего списка вне Proxy —', ', '.join(removed) or 'нет')
    print('Проверено локально. Файлы Happ и сетевые правила не менялись.')


def describe(value, names):
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        host = value.lower().removesuffix('.')
        domain_value('domain', host)
        why = names.match(host) if isinstance(names, Matcher) else (
            'ручной список' if protected(host, names) else None)
        print(host, '—', why or 'вне списка доменов')
    else:
        subnets = names.nets if isinstance(names, Matcher) else ()
        why = next((str(n) for n in subnets if addr in n), None)
        print(addr, '—', why or ('запомнен DNS-фильтром' if addr in known() else 'вне сохранённых IP'))


def sync_unit(uid, sid=0):
    require(type(uid) is int and 0 < uid < 2**32-1 and type(sid) is int and 0 <= sid < 2**63)
    return f"""[Unit]
Description=Read Happ {PROFILE} routing rules for Happ Guard
After=local-fs.target
StartLimitIntervalSec=0

[Service]
Type=notify
User={uid}
ExecStart=/usr/bin/python3 -I /usr/local/sbin/happ-guard _watch {sid}
Restart=always
RestartSec=15
TimeoutStartSec=30
TimeoutStopSec=5
RuntimeDirectory=happ-guard-sync
RuntimeDirectoryMode=0711
CapabilityBoundingSet=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
MemoryMax=512M
UMask=0077

[Install]
WantedBy=multi-user.target
"""


def peer_uid(sock):
    creds = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize('3i'))
    return struct.unpack('3i', creds)[1]


def publish(path=None):
    path = path or FEED
    # Новая запись каталога служит сигналом для перечитывания. Данные не лежат в /run.
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    tmp = path.with_name('temp-' + secrets.token_hex(8))
    try:
        server.bind(str(tmp))
        server.listen(8)
        os.chmod(tmp, 0o622)
        os.replace(tmp, path)
        return server
    except BaseException:
        server.close()
        raise


def test_exchange():
    # Только короткий служебный пакет между процессами root в закрытом каталоге.
    with tempfile.TemporaryDirectory(dir='/run', prefix='hg-probe-') as td:
        path = Path(td)/'exchange.sock'
        with publish(path) as server, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(3)
            conn.connect(str(path))
            require(peer_uid(conn) == 0)
            send_snapshot(server, b'guard', 2)
            require(recv_exact(conn, 9) == struct.pack('!I', 5) + b'guard',
                    'Ошибка проверки локальной передачи правил.')


def send_snapshot(server, payload, timeout):
    server.settimeout(max(0.01, timeout))
    try:
        client, _ = server.accept()
        with client:
            client.settimeout(3)
            if peer_uid(client) == 0:
                client.sendall(struct.pack('!I', len(payload)) + payload)
    except (TimeoutError, BrokenPipeError, ConnectionResetError):
        pass


def watch(sid):
    require(os.geteuid() > 0, 'Чтение Happ от root запрещено.')
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    doc, (paths, old) = collect(home, sid or None)
    Matcher(doc)
    payload = encode(doc).encode('ascii')
    server = publish()
    try:
        notify()
        check_at = time.monotonic() + 5
        pending = None
        while True:
            send_snapshot(server, payload, check_at - time.monotonic())
            if time.monotonic() < check_at:
                continue
            check_at = time.monotonic() + 5
            new = stamp(paths)
            if new == old and FEED.is_socket():
                pending = None
                continue
            if pending != new:
                pending = new
                check_at = time.monotonic() + 1
                continue
            update, (paths, old) = collect(home, doc['sid'])
            Matcher(update)
            if update != doc or not FEED.is_socket():
                replacement = publish()
                server.close()
                server = replacement
                doc = update
                payload = encode(doc).encode('ascii')
            pending = None
    finally:
        server.close()


def binding():
    conf = decode(BIND.read_bytes())
    require(type(conf) is dict and set(conf) == {'uid', 'sid'})
    sync_unit(conf['uid'], conf['sid'])
    require(conf['sid'] > 0)
    return conf


def feed(uid, sid=None):
    info = FEED.parent.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and not info.st_mode & 0o022,
            'Каталог обмена имеет неверного владельца или права.')
    fi = FEED.lstat()
    require(stat.S_ISSOCK(fi.st_mode) and fi.st_uid == uid, 'Недопустимый сокет обмена.')
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(3)
        conn.connect(str(FEED))
        return read_snapshot(conn, uid, sid)


def read_snapshot(conn, uid, sid):
    require(peer_uid(conn) == uid, 'Неверный пользователь службы синхронизации.')
    try:
        size, = struct.unpack('!I', recv_exact(conn, 4))
        require(0 < size <= LIMIT, 'Недопустимый размер обновления.')
        doc = decode(recv_exact(conn, size))
    except EOFError:
        raise ConnectionError('Синхронизация прервана.') from None
    result = Matcher(doc)
    require(doc.get('profile') == PROFILE, 'Служба синхронизации использует прежний профиль.')
    require(not sid or doc['sid'] == sid, 'Подписка профиля изменилась.')
    return result


def active_names():
    if ACTIVE.exists():
        return Matcher(decode(regular(ACTIVE, LIMIT)))
    return domains(CONF.read_text())


def current_sync_unit():
    if SYNC_SERVICE.is_symlink():
        raise SyncError('Обнаружена нестандартная ссылка службы синхронизации.')
    if not SYNC_SERVICE.exists():
        return None
    data = SYNC_SERVICE.read_text()
    m = re.search(r'^User=(\d+)$', data, re.M)
    n = re.search(r' _watch (\d+)$', data, re.M)
    require(m and n and data == sync_unit(int(m[1]), int(n[1])),
            'Служба синхронизации была изменена вручную.')
    return data


def stop_sync():
    if current_sync_unit() is not None:
        systemctl('disable', '--now', SYNC_UNIT)
        SYNC_SERVICE.unlink()
        systemctl('daemon-reload')
    BIND.unlink(missing_ok=True)
    print('Автосинхронизация отключена. Последние принятые правила продолжают действовать.')


def wait_applied(doc):
    for _ in range(80):
        if ACTIVE.exists() and decode(ACTIVE.read_bytes()) == doc:
            return
        time.sleep(0.25)
    raise SyncError('Guard не подтвердил обновление. Проверьте sudo journalctl -u happ-guard -n 12.')


def link_or_sync(start):
    systemctl('is-active', UNIT)
    require(table_exists(), 'Нет таблицы Guard.')
    if BIND.exists():
        b = binding()
        uid = b['uid']
        require(current_sync_unit() == sync_unit(**b), 'Изменилась служба синхронизации.')
        if start:
            require(int(os.getenv('SUDO_UID', 0)) == uid, 'Уже подключён другой пользователь.')
            systemctl('enable', SYNC_UNIT)
        systemctl('restart', SYNC_UNIT)
        profile = feed(**b)
    else:
        require(start, 'Сначала выполните sudo happ-guard link.')
        uid = int(os.getenv('SUDO_UID', 0))
        require(uid > 0, 'Запустите sudo happ-guard link из сеанса пользователя Happ.')
        require(current_sync_unit() is None, 'Сначала выполните sudo happ-guard unlink.')
        try:
            # При первом запуске определяем ID только по выбранному профилю.
            atomic(SYNC_SERVICE, sync_unit(uid))
            systemctl('daemon-reload')
            systemctl('start', SYNC_UNIT)
            initial = feed(uid)
            b = dict(uid=uid, sid=initial.doc['sid'])
            atomic(SYNC_SERVICE, sync_unit(**b))
            systemctl('daemon-reload')
            systemctl('restart', SYNC_UNIT)
            profile = feed(**b)
            require(initial.doc == profile.doc, 'Happ меняет правила. Повторите link.')
            nft(rules(known(), resolved_uid(), profile.nets), dry=True)
            systemctl('enable', SYNC_UNIT)
            atomic(BIND, encode(b), 0o600)
        except BaseException:
            if SYNC_SERVICE.is_file() and not BIND.exists():
                stop_sync()
            raise
    wait_applied(profile.doc)
    run('/usr/bin/resolvectl', 'flush-caches', check=False)
    profile.summary()
    print('Правила приняты. Изменения этого профиля и его .dat отслеживаются автоматически.')
    print('Перезапустите приложения с сохранёнными IP ранее открытых сайтов.')


def sync_status():
    if BIND.exists():
        print('Синхронизация —', systemctl('is-active', SYNC_UNIT, check=False).stdout.strip())
        try:
            latest = feed(**binding())
            if not ACTIVE.exists() or latest.doc != decode(ACTIVE.read_bytes()):
                print('ВНИМАНИЕ. Последние входящие правила ещё не применены.')
        except (OSError, ValueError):
            print('Нет корректного нового снимка. Сохраняются предыдущие правила.')
    elif ACTIVE.exists():
        print('Синхронизация отключена, действует сохранённый снимок.')
    if ACTIVE.exists():
        print('Снимок от', time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ACTIVE.stat().st_mtime)))
        active_names().summary()
    elif CONF.exists():
        print('Ручные домены —', ', '.join(sorted(domains(CONF.read_text()))))


def polling(resolver, last):
    if not BIND.exists() or not FEED.exists():
        return None
    signature = stamp([BIND, FEED])
    if last == signature:
        return last
    try:
        candidate = feed(**binding())
        if not isinstance(resolver.names, Matcher) or candidate.doc != resolver.names.doc:
            if signature != stamp([BIND, FEED]):
                return None
            resolver.registry.replace(candidate, resolver)
            print('Снимок Happ применён.', flush=True)
        return signature
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError) as err:
        print('Отклонены правила Happ —', str(err) if isinstance(err, SyncError) else type(err).__name__,
              file=sys.stderr, flush=True)
        return signature



def protected(name, names):
    if isinstance(names, Matcher):
        return bool(names.match(name))
    return any(name == d or name.endswith('.' + d) for d in names)


def elements(ips):
    lines = []
    for version in (4, 6):
        group = sorted(str(a) for a in ips if a.version == version)
        for i in range(0, len(group), 200):
            lines.append('add element %s vpn%d { %s }' %
                         (TABLE, version, ', '.join(group[i:i+200])))
    return '\n'.join(lines)


def geo_elements(nets):
    # Никаких строк профиля в командах nft. Только проверенные объекты ipaddress.
    lines = []
    for version in (4, 6):
        group = [str(n) for n in nets if n.version == version]
        for i in range(0, len(group), 200):
            lines.append('add element %s geo%d { %s }' %
                         (TABLE, version, ', '.join(group[i:i+200])))
    return '\n'.join(lines)


def rules(ips, uid, nets=()):
    # NAT применяется к локальным запросам DNS. Отдельная цепочка postrouting
    # проверяет каждый пакет после выбора выходного интерфейса, включая established.
    return f"""add table {TABLE}
delete table {TABLE}
table {TABLE} {{
    set vpn4 {{ type ipv4_addr; }}
    set vpn6 {{ type ipv6_addr; }}
    set geo4 {{ type ipv4_addr; flags interval; auto-merge; }}
    set geo6 {{ type ipv6_addr; flags interval; auto-merge; }}
    chain stub {{
        type nat hook output priority -105; policy accept;
        meta mark {MARK} return
        ip daddr 127.0.0.53 udp dport 53 counter redirect to :{PORT}
        ip daddr 127.0.0.53 tcp dport 53 counter redirect to :{PORT}
    }}
    chain dns_guard {{
        type filter hook output priority 5; policy accept;
        oifname "lo" return
        meta skuid {int(uid)} return
        udp dport {{ 53, 853 }} counter reject
        tcp dport {{ 53, 853 }} counter reject
    }}
    chain hg_egress {{
        type filter hook postrouting priority 110; policy accept;
        oifname "{TUN}" return
        ip daddr @vpn4 counter drop
        ip6 daddr @vpn6 counter drop
        ip daddr @geo4 counter drop
        ip6 daddr @geo6 counter drop
    }}
}}
{elements(ips)}
{geo_elements(nets)}"""


def resolved_uid():
    return pwd.getpwnam('systemd-resolve').pw_uid


def legacy():
    return {ipaddress.ip_address(x) for x in STATE.read_text().split()} if STATE.exists() else set()


def learned():
    if not LEARNED.exists():
        return {}
    return {k: {ipaddress.ip_address(x) for x in v} for k, v in decode(LEARNED.read_bytes()).items()}


def known():
    result = legacy()
    if ACTIVE.exists():
        keys = active_names().keys
        for key, group in learned().items():
            if key in keys:
                result.update(group)
    return result


def table_exists():
    return ('table ' + TABLE) in run(NFT, 'list', 'tables').stdout.splitlines()


def save_map(db):
    atomic(LEARNED, encode({k: sorted(map(str, v)) for k, v in db.items()}), 0o600)


class Registry:
    def __init__(self, names=None):
        self.lock = threading.Lock()
        self.addresses = legacy()
        self.tags = {}
        self.current = names
        intervals = ()
        if isinstance(names, Matcher):
            intervals = names.nets
            self.tags = {k: v for k, v in learned().items() if k in names.keys}
            for values in self.tags.values():
                self.addresses.update(values)
        batch = rules(self.addresses, resolved_uid(), intervals)
        nft(batch, dry=True)
        nft(batch)

    def store(self, addresses, generation=None, rule=None):
        with self.lock:
            if generation is not None and generation is not self.current:
                raise RuntimeError('Правила изменились за время DNS-запроса.')
            updated = self.addresses | set(addresses)
            if len(updated) > 32768:
                raise RuntimeError('Переполнен список адресов')
            if isinstance(self.current, Matcher):
                require(rule and rule_key(rule) in self.current.keys, 'Неизвестное правило DNS.')
                key = rule_key(rule)
                group = self.tags.get(key, set())
                if not set(addresses) <= group:
                    new = dict(self.tags)
                    new[key] = group | set(addresses)
                    require(sum(map(len, new.values())) <= 100000, 'Переполнена база связей с IP.')
                    save_map(new)
                    self.tags = new
            elif updated != self.addresses:
                atomic(STATE, ''.join(s + '\n' for s in sorted(map(str, updated))), 0o600)
            nft(elements(set(addresses)))
            self.addresses = updated

    def replace(self, candidate, resolver):
        # Одна транзакция nft. Старые DNS-запросы не могут записать IP под новым правилом.
        with self.lock:
            tags = {k: v for k, v in self.tags.items() if k in candidate.keys}
            addresses = legacy()
            for group in tags.values():
                addresses.update(group)
            batch = rules(addresses, resolved_uid(), candidate.nets)
            nft(batch, dry=True)
            nft(batch)
            try:
                atomic(ACTIVE, encode(candidate.doc), 0o600)
            except BaseException:
                old = self.current.nets if isinstance(self.current, Matcher) else ()
                nft(rules(self.addresses, resolved_uid(), old))
                raise
            self.current = resolver.names = candidate
            self.addresses, self.tags = addresses, tags
            if LEARNED.exists():
                save_map(tags)


def read_name(buf, offset):
    """Имя из DNS с ограничением на длину и обратные указатели RFC 1035."""
    labels = []
    end = None
    size = 1
    for _ in range(160):
        if offset >= len(buf):
            break
        length = buf[offset]
        if length == 0:
            return b'.'.join(labels).decode('ascii').lower(), end or offset + 1
        if length & 0xc0 == 0xc0:
            ptr = struct.unpack_from('!H', buf, offset)[0] & 0x3fff
            if ptr >= offset:
                break
            if end is None:
                end = offset + 2
            offset = ptr
            continue
        size += 1 + length
        if length > 63 or size > 255 or offset + length + 1 > len(buf):
            break
        label = buf[offset+1:offset+1+length]
        if b'.' in label or b'\0' in label:
            break
        labels.append(label)
        offset += length + 1
    raise ValueError('Некорректное имя DNS')


def question(buf):
    ident, flags, qd, an, ns, ar = struct.unpack_from('!6H', buf)
    if qd != 1 or flags & 0x7800:
        raise ValueError('Ожидался один вопрос DNS')
    name, end = read_name(buf, 12)
    kind, cls = struct.unpack_from('!HH', buf, end)
    return ident, flags, name, kind, cls, end+4


def wire(name, kind=1, ident=None):
    if ident is None:
        ident = secrets.randbelow(65536)
    labels = b''.join(bytes([len(p)]) + p.encode('ascii') for p in name.split('.') if p)
    return struct.pack('!6H', ident, 0x100, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!2H', kind, 1)


def reply(query, code=0, addresses=(), ttl=30, tc=False):
    ident, flags, _, _, _, end = question(query)
    head = struct.pack('!6H', ident, 0x8080 | (flags & 0x0100) | code | (0x0200 if tc else 0),
                       1, len(addresses), 0, 0)
    records = b''.join(struct.pack('!HHHIH', 0xc00c, 1 if a.version == 4 else 28,
                                   1, ttl, len(a.packed)) + a.packed for a in addresses)
    return head + query[12:end] + records


def parse_answers(query, buf):
    q = question(query)
    r = question(buf)
    if r[0] != q[0] or not r[1] & 0x8000 or r[2:5] != q[2:5]:
        raise ValueError('DNS-ответ не соответствует запросу')
    pos = r[5]
    count = struct.unpack_from('!H', buf, 6)[0]
    rows = []
    for _ in range(count):
        name, pos = read_name(buf, pos)
        typ, cls, ttl, length = struct.unpack_from('!HHIH', buf, pos)
        pos += 10
        end = pos + length
        if end > len(buf):
            raise ValueError('Короткий DNS-ответ')
        if cls == 1 and typ == 5:
            alias, stop = read_name(buf, pos)
            if stop != end:
                raise ValueError('Неверный CNAME')
            rows.append((name, typ, ttl, alias))
        elif cls == 1 and typ in (1, 28):
            if length != (4 if typ == 1 else 16):
                raise ValueError('Неверная длина IP')
            rows.append((name, typ, ttl, ipaddress.ip_address(buf[pos:end])))
        pos = end
    return r[1] & 15, rows


def recv_exact(sock, n):
    result = bytearray()
    deadline = time.monotonic() + 4 if sock.family == socket.AF_UNIX else None
    while len(result) < n:
        if deadline:
            sock.settimeout(_remaining(deadline))
        chunk = sock.recv(n - len(result))
        if not chunk:
            raise EOFError
        result.extend(chunk)
    return bytes(result)


def plain(buf, tcp=False, dest=STUB, marked=True):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
        s.settimeout(5.0 if marked else CHECK_TIMEOUT)
        if marked:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_MARK, MARK)
        s.connect(dest)
        if tcp:
            s.sendall(struct.pack('!H', len(buf)) + buf)
            return recv_exact(s, struct.unpack('!H', recv_exact(s, 2))[0])
        s.send(buf)
        return s.recv(65535)


@functools.lru_cache(maxsize=1)
def ssl_context():
    return ssl.create_default_context()


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError('истёк общий срок ожидания DoH')
    return left


class DoHTimeout(TimeoutError):
    """Тайм-аут конкретного этапа защищённого запроса."""


def tunnel_doh(buf, *, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + DOH_BUDGET
    stage = 'TCP'
    try:
        # Все попытки создают новый сокет, привязанный к тому же TUN.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, TUN.encode() + b'\0')
            raw.settimeout(min(4.0, _remaining(deadline)))
            raw.connect((DOH_IP, 443))
            stage = 'TLS'
            raw.settimeout(min(6.0, _remaining(deadline)))
            with ssl_context().wrap_socket(raw, server_hostname=DOH_NAME) as conn:
                stage = 'отправка HTTP'
                headers = ('POST /dns-query HTTP/1.1\r\nHost: ' + DOH_NAME +
                           '\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message'
                           '\r\nConnection: close\r\nContent-Length: ' + str(len(buf)) + '\r\n\r\n')
                conn.settimeout(min(4.0, _remaining(deadline)))
                conn.sendall(headers.encode('ascii') + buf)
                stage = 'заголовки HTTP'
                with http.client.HTTPResponse(conn) as resp:
                    conn.settimeout(min(5.0, _remaining(deadline)))
                    resp.begin()
                    if resp.status != 200 or resp.headers.get_content_type() != 'application/dns-message':
                        raise OSError('DoH HTTP ' + str(resp.status))
                    stage = 'тело HTTP'
                    conn.settimeout(min(5.0, _remaining(deadline)))
                    data = resp.read(65536)
                    _remaining(deadline)
                    if len(data) > 65535:
                        raise ValueError('Слишком длинный ответ DNS')
                    return data
    except TimeoutError as exc:
        raise DoHTimeout(f'DoH {stage}, {DOH_IP}:443 через {TUN}') from exc


def protected_doh(buf, deadline):
    try:
        return tunnel_doh(buf, deadline=deadline)
    except (TimeoutError, ConnectionResetError, ConnectionAbortedError,
            BrokenPipeError, http.client.RemoteDisconnected, http.client.IncompleteRead) as exc:
        if not tun_present() or deadline - time.monotonic() < 0.6:
            raise
        print(f'DNS — {type(exc).__name__} {exc}. Повтор через {TUN}.', file=sys.stderr, flush=True)
    time.sleep(0.15)
    if not tun_present():
        raise OSError('TUN отключён перед повтором DoH')
    _remaining(deadline)
    return tunnel_doh(buf, deadline=deadline)


def tun_present():
    try:
        # Интерфейс TUN обычно имеет состояние UNKNOWN, поэтому проверяем флаг IFF_UP.
        socket.if_nametoindex(TUN)
        path = Path('/sys/class/net') / TUN
        return bool(int((path / 'flags').read_text(), 0) & 1 and
                    int((path / 'tun_flags').read_text(), 0) & 1)
    except (OSError, ValueError):
        return False


class Resolver:
    def __init__(self, names, registry):
        self.names, self.registry = names, registry

    def lookup(self, query, tcp):
        _, flags, name, kind, cls, _ = question(query)
        if flags & 0x8000:
            raise ValueError('Не DNS-вопрос')
        if name == PROBE:
            return reply(query, addresses=[ipaddress.ip_address('192.0.2.79')] if kind == 1 else [])
        names = self.names
        via = name
        if not protected(name, names):
            response = plain(query, tcp)
            if question(response)[1] & 0x200:
                return reply(query, tc=True)
            _, rows = parse_answers(query, response)
            via = next((candidate for owner, typ, _, value in rows
                        for candidate in ((owner, value) if typ == 5 else (owner,))
                        if protected(candidate, names)), None)
            if not via:
                if names is not self.names:
                    return reply(query, code=2)
                return response
        if not tun_present():
            return reply(query, code=5)
        # Не пропускаем IP-подсказки из HTTPS/SVCB и Additional.
        if cls != 1 or kind not in (1, 28):
            return reply(query)
        deadline = time.monotonic() + DOH_BUDGET
        target = name
        lifetime = 60
        visited = set()
        for _ in range(8):
            if not target or target in visited:
                raise ValueError('Цикл CNAME')
            visited.add(target)
            upstream = wire(target, kind)
            answer = protected_doh(upstream, deadline)
            if question(answer)[1] & 0x200:
                raise ValueError('Неполный ответ DoH')
            code, rows = parse_answers(upstream, answer)
            if code:
                return reply(query, code=code)
            aliases = {n: (v, t) for n, k, t, v in rows if k == 5}
            while target in aliases:
                next_target, ttl = aliases.pop(target)
                if next_target in visited:
                    raise ValueError('Цикл CNAME')
                target = next_target
                lifetime = min(lifetime, ttl)
            values = [(v, t) for n, k, t, v in rows if n == target and k == kind]
            if values:
                addresses = list(dict.fromkeys(a for a, _ in values))
                if any(not a.is_global or a.is_multicast or getattr(a, 'ipv4_mapped', None)
                       for a in addresses):
                    raise ValueError('Внешний DoH вернул недопустимый IP')
                if isinstance(names, Matcher):
                    self.registry.store(addresses, names, names.match(via))
                else:
                    self.registry.store(addresses)
                if not tun_present():
                    return reply(query, code=5)
                out = reply(query, addresses=addresses, ttl=min(lifetime, *(t for _, t in values)))
                if not tcp and len(out) > 512:
                    return reply(query, tc=True)
                return out
            if target in visited:
                return reply(query)
        return reply(query, code=2)

    def answer(self, query, tcp):
        try:
            return self.lookup(query, tcp)
        except Exception as exc:
            print('DNS —', type(exc).__name__, str(exc)[:240], file=sys.stderr, flush=True)
            try:
                return reply(query, code=2)
            except Exception:
                return b''


class DNSHandler(socketserver.BaseRequestHandler):
    def handle(self):
        if isinstance(self.request, tuple):
            buf, sock = self.request
            answer = self.server.resolver.answer(buf, False)
            if answer:
                sock.sendto(answer, self.client_address)
            return
        self.request.settimeout(8)
        try:
            for _ in range(32):
                n = struct.unpack('!H', recv_exact(self.request, 2))[0]
                out = self.server.resolver.answer(recv_exact(self.request, n), True)
                if not out:
                    return
                self.request.sendall(struct.pack('!H', len(out)) + out)
        except (OSError, EOFError):
            return


class Bounded:
    allow_reuse_address = False
    request_queue_size = 128

    def process_request(self, request, address):
        if not self.capacity.acquire(blocking=False):
            self.shutdown_request(request)
            return
        self.pool.submit(self.work, request, address)

    def work(self, request, address):
        try:
            self.finish_request(request, address)
        except Exception:
            self.handle_error(request, address)
        finally:
            self.shutdown_request(request)
            self.capacity.release()


class UDP(Bounded, socketserver.UDPServer):
    max_packet_size = 65535


class TCP(Bounded, socketserver.TCPServer):
    allow_reuse_address = True


def notify():
    path = os.environ.get('NOTIFY_SOCKET')
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(b'READY=1', '\0' + path[1:] if path.startswith('@') else path)


def verify_stub():
    for tcp in (False, True):
        q = wire(PROBE)
        code, rows = parse_answers(q, plain(q, tcp, marked=False))
        if code or [str(v) for _, k, _, v in rows if k == 1] != ['192.0.2.79']:
            raise RuntimeError('Не сработал перехват DNS на 127.0.0.53. Проверьте nftables.')


def verify_ordinary_dns():
    # systemd-resolved синтезирует адрес localhost локально.
    for tcp in (False, True):
        q = wire('localhost')
        code, rows = parse_answers(q, plain(q, tcp, marked=False))
        if code or not any(k == 1 and v.is_loopback for _, k, _, v in rows):
            raise RuntimeError('Не прошла контрольная проверка localhost через systemd-resolved.')


def start_dns(stack, resolver):
    pool = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=32))
    capacity = threading.BoundedSemaphore(128)
    servers = [stack.enter_context(cls(('127.0.0.1', PORT), DNSHandler)) for cls in (TCP, UDP)]
    for server in servers:
        server.resolver = resolver
        server.capacity, server.pool = capacity, pool
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)


def serve():
    names = active_names()
    resolver = Resolver(names, Registry(names))
    with contextlib.ExitStack() as stack:
        start_dns(stack, resolver)
        verify_stub()
        notify()
        last = None
        check_at = time.monotonic() + 3
        while True:
            time.sleep(1)
            if time.monotonic() >= check_at:
                if not table_exists():
                    raise RuntimeError('Таблица фильтра удалена извне, требуется восстановление.')
                check_at = time.monotonic() + 3
            try:
                last = polling(resolver, last)
            except FileNotFoundError:
                last = None
            except (OSError, RuntimeError, subprocess.SubprocessError) as err:
                print('Сбой применения правил —', str(err)[:200], file=sys.stderr, flush=True)
                time.sleep(4)


def check_system():
    if not Path(NFT).exists():
        raise RuntimeError('Установите nftables — sudo apt install nftables')
    if not Path(IP).exists():
        raise RuntimeError('Отсутствует iproute2.')
    resolved_uid()
    if systemctl('is-active', 'systemd-resolved', check=False).returncode:
        raise RuntimeError('Ожидается работающий systemd-resolved.')
    ns = re.findall(r'^\s*nameserver\s+(\S+)', Path('/etc/resolv.conf').read_text(), re.M)
    if ns != [STUB[0]]:
        raise RuntimeError('Ожидается единственный nameserver 127.0.0.53 в /etc/resolv.conf.')
    nss = re.search(r'^hosts:.*', Path('/etc/nsswitch.conf').read_text(), re.M)
    if nss and 'resolve' in nss[0].split():
        print('ВНИМАНИЕ. Модуль nss-resolve может обращаться к resolved в обход DNS-порта.')
    return True


def root():
    if os.geteuid() != 0:
        raise RuntimeError('Эта команда требует sudo.')


def status():
    print('Happ Guard', VERSION)
    print('Интерфейс', TUN, 'UP (TUN)' if tun_present() else 'отсутствует или выключен')
    print('resolv.conf →', Path('/etc/resolv.conf').resolve())
    for item in Path('/etc/resolv.conf').read_text().splitlines():
        if item.startswith('nameserver'):
            print(item)
    print('Служба:', systemctl('is-active', UNIT, check=False).stdout.strip() or 'не найдена')
    if os.geteuid() == 0:
        sync_status()
    else:
        print('Для просмотра списков выполните sudo happ-guard status.')
    print('Локальная политика DoH для Chrome:', 'установлена' if POLICY.exists() else 'нет')
    if os.geteuid() == 0 and Path(NFT).exists() and table_exists():
        ips = known()
        print('IP из ручного режима —', len(legacy()))
        print('Запомнено IPv4 / IPv6:', sum(i.version == 4 for i in ips), '/',
              sum(i.version == 6 for i in ips))
        print(run(NFT, 'list', 'chain', 'inet', 'happ_guard', 'hg_egress').stdout.strip())


def diagnose_dns(target, kind):
    q = wire(target, kind)
    try:
        response = plain(q, tcp=True, marked=False)
        code, rows = parse_answers(q, response)
    except TimeoutError:
        return 'TIMEOUT', set()
    except (OSError, EOFError, ValueError, struct.error):
        return 'LOCAL_ERROR', set()
    if code:
        return {2: 'SERVFAIL', 3: 'NXDOMAIN', 5: 'REFUSED'}.get(code, f'RCODE_{code}'), set()
    values = {v for _, k, _, v in rows if k == kind}
    return ('OK' if values else 'NODATA'), values


def sample_hosts(names):
    """Имена для диагностики только из текущих правил, максимум 24."""
    if not isinstance(names, Matcher):
        return sorted(names)[:24]
    concrete = names.suffix | names.full
    result = {}
    # Сначала явные правила пользователя, затем развёрнутые группы GeoSite.
    for rule in names.doc['sites']:
        kind, _, value = rule.strip().partition(':')
        host = value.lower().removesuffix('.')
        if kind.lower() in ('domain', 'full') and host in concrete and '.' in host:
            result[host] = None
    for host in sorted(concrete):
        if len(result) >= 24:
            break
        if '.' in host:
            result[host] = None
    return list(result)[:24]


def check_target(names, value=None):
    if value is None:
        return next(iter(sample_hosts(names)), None)
    host = domain_value('domain', value)
    require('.' in host and host != PROBE and protected(host, names),
            'Укажите полное имя, входящее в действующий список защиты.')
    return host


def check(value=None):
    check_system()
    systemctl('is-active', UNIT)
    verify_stub()
    verify_ordinary_dns()
    print('OK — локальный тест перехвата DNS по UDP и TCP прошёл.', flush=True)
    names = active_names()
    if BIND.exists():
        require(isinstance(names, Matcher), 'Первичная синхронизация не завершена.')
        systemctl('is-active', SYNC_UNIT)
        require(feed(**binding()).doc == names.doc, 'Есть неприменённые изменения Happ.')
    if isinstance(names, Matcher):
        for net in names.nets[:32]:
            nft(f'get element {TABLE} geo{net.version} {{ {net.network_address} }}')
        print('Проверено сетей из Proxy —', min(32, len(names.nets)))
    target = check_target(names, value)
    if not target:
        print('Нет конкретного домена для контрольного DNS-запроса.')
        return
    online = tun_present()
    got = set()
    failed = []
    for kind, label in ((1, 'A'), (28, 'AAAA')):
        start = time.monotonic()
        result, values = diagnose_dns(target, kind)
        print(f'{target} {label} — {result}, адресов {len(values)}, {time.monotonic()-start:.2f} с',
              flush=True)
        if online != tun_present():
            raise RuntimeError('Состояние TUN изменилось при проверке. Повторите check.')
        if result not in (('OK', 'NODATA') if online else ('REFUSED',)):
            failed.append(f'{label} {result}')
        got.update(values)
    if failed:
        raise RuntimeError(', '.join(failed) + '. См. sudo journalctl -u happ-guard -b -n 25 --no-pager')
    if not online:
        print('OK — без TUN DNS отклоняет A и AAAA для', target)
    elif not got:
        raise RuntimeError('TUN включён, но нет ни одного IP для теста.')
    if not table_exists():
        raise RuntimeError('Таблица фильтра отсутствует.')
    cached = known()
    if not got.issubset(cached):
        raise RuntimeError('Полученный адрес не записан на диск.')
    via_tun = False
    for address in sorted(got or cached, key=str)[:64]:
        nft(f'get element {TABLE} vpn{address.version} {{ {address} }}')
        if address in got:
            route = run(IP, '-j', 'route', 'get', str(address), check=False)
            device = json.loads(route.stdout)[0].get('dev') if not route.returncode else None
            via_tun = via_tun or device == TUN
            print(f'{address} → {device or "нет маршрута"}',
                  '(фильтр блокирует)' if device != TUN else '(TUN)')
    if online and got and not via_tun:
        raise RuntimeError('Для тестового домена не найден маршрут через happ-xray.')
    print('OK — проверены наборы nftables.' if cached else 'Сохранённых адресов пока нет.')
    print('Тест не открывает сайт. Маршрут после TUN проверьте по выходу Proxy в журнале Happ.')


def test_in_namespace():
    # Только в созданном unshare изолированном сетевом пространстве, без физической сети.
    if os.stat('/proc/self/ns/net').st_ino == os.stat('/proc/1/ns/net').st_ino:
        raise RuntimeError('Тест не будет выполняться в основной сети.')
    if socket.if_nameindex() != [(1, 'lo')] or table_exists():
        raise RuntimeError('Для теста требуется пустое сетевое пространство.')
    run(IP, 'link', 'set', 'lo', 'up')
    run(IP, 'link', 'add', 'hg-test-wan', 'type', 'dummy')
    run(IP, 'link', 'set', 'hg-test-wan', 'up')
    addresses = {ipaddress.ip_address(a) for a in ('192.0.2.10', '2001:db8:20::10')}
    run(IP, 'address', 'add', '192.0.2.1/24', 'dev', 'hg-test-wan')
    run(IP, '-6', 'address', 'add', '2001:db8:20::1/64', 'dev', 'hg-test-wan', 'nodad')
    nft(rules(set(), resolved_uid()))
    nft(elements(addresses))
    nft(elements(addresses))
    # При пересоздании таблицы должны сохраняться адреса, записанные ранее.
    networks = [ipaddress.ip_network(n) for n in ('192.0.2.128/26', '2001:db8:20::80/122')]
    nft(rules(addresses, resolved_uid(), networks))
    addresses.update(ipaddress.ip_address(a) for a in ('192.0.2.130', '2001:db8:20::82'))
    with contextlib.ExitStack() as stack:
        resolver = Resolver(domains(SAMPLE), None)
        start_dns(stack, resolver)
        verify_stub()
        for kind in (1, 28):
            q = wire('x.example.org', kind)
            if parse_answers(q, plain(q, marked=False))[0] != 5:
                raise RuntimeError('DNS не отказал при отсутствии реального устройства TUN.')

    def send():
        for addr in addresses:
            af = socket.AF_INET if addr.version == 4 else socket.AF_INET6
            with socket.socket(af, socket.SOCK_DGRAM) as sock:
                try:
                    sock.sendto(b'test', (str(addr), 443))
                except PermissionError:
                    pass

    def drops():
        raw = run(NFT, '-j', 'list', 'chain', 'inet', 'happ_guard', 'hg_egress').stdout
        return [expr['counter']['packets'] for obj in json.loads(raw)['nftables']
                for expr in obj.get('rule', {}).get('expr', []) if 'counter' in expr]

    send()
    if drops() != [1, 1, 1, 1]:
        raise RuntimeError('Не сработала блокировка IPv4 или IPv6 вне TUN.')
    run(IP, 'link', 'add', TUN, 'type', 'dummy')
    run(IP, 'link', 'set', TUN, 'up')
    run(IP, 'address', 'add', '198.51.100.1/24', 'dev', TUN)
    run(IP, '-6', 'address', 'add', '2001:db8:30::1/64', 'dev', TUN, 'nodad')
    for addr in addresses:
        run(IP, '-' + str(addr.version), 'route', 'add', str(addr), 'dev', TUN)
    send()
    if drops() != [1, 1, 1, 1]:
        raise RuntimeError('Пакет к интерфейсу happ-xray ошибочно заблокирован.')
    run(IP, 'link', 'del', TUN)
    send()
    if drops() != [2, 2, 2, 2]:
        raise RuntimeError('После удаления интерфейса фильтрация не восстановилась.')


def smoke():
    print('Проверяю правила в изолированной сети без выхода в интернет…', flush=True)
    test_exchange()
    run('/usr/bin/unshare', '--net', '--', '/usr/bin/python3', '-I',
        str(Path(__file__).resolve()), '_nettest', timeout=35)
    print('OK — проверены сокет, DNS, IPv4, IPv6, диапазоны GeoIP и удаление тестового интерфейса.')


def prime():
    if not tun_present():
        raise RuntimeError('Сначала включите Happ в режиме TUN.')
    systemctl('is-active', UNIT)
    verify_stub()
    names = active_names()
    pairs = [(n, k) for n in sample_hosts(names) for k in (1, 28)]
    if not pairs:
        print('Для текущих правил предварительная загрузка DNS не требуется.')
        return
    counts = {}
    failures = []
    print(f'Запросов DNS — {len(pairs)}. Одновременно выполняется не более двух.', flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        for (n, k), (result, _) in zip(pairs, pool.map(lambda pair: diagnose_dns(*pair), pairs)):
            counts[result] = counts.get(result, 0) + 1
            if result not in ('OK', 'NODATA', 'NXDOMAIN'):
                failures.append(f'{n} {"A" if k == 1 else "AAAA"} — {result}')
    print('Итог — ' + ', '.join(f'{key} {counts[key]}' for key in sorted(counts)))
    print('NODATA — нет записи нужного типа. NXDOMAIN — имя не существует.')
    print('Сохранено IP в фильтре —', len(known()))
    for failure in failures:
        print('  ' + failure)
    if failures or not counts.get('OK') or not tun_present():
        raise RuntimeError('Заполнение не завершено полностью. Успешные адреса сохранены. '
                           'Проверьте sudo happ-guard check.')


def preflight():
    check_system()
    if table_exists():
        raise RuntimeError(f'Таблица {TABLE} уже существует. Проверьте sudo happ-guard status.')
    for path in (EXE, SERVICE, CONF, POLICY, STATE, BIND, ACTIVE, SYNC_SERVICE, LEARNED):
        for parent in path.parents:
            if parent.is_symlink() or (parent.exists() and
                    (parent.stat().st_uid != 0 or parent.stat().st_mode & 0o022)):
                raise RuntimeError(f'Проверьте владельца и права доступа к каталогу {parent}.')
        if path.exists() or path.is_symlink():
            raise RuntimeError(f'Уже существует {path}. Перезапись запрещена.')
    if POLICY.parent.exists():
        for other in POLICY.parent.glob('*.json'):
            if '"DnsOverHttpsMode"' in other.read_text(errors='replace'):
                raise RuntimeError(f'Проверьте конфликт политики DNS в {other}.')
    for typ in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        with socket.socket(socket.AF_INET, typ) as s:
            s.bind(('127.0.0.1', PORT))
    nft(rules({ipaddress.ip_address(a) for a in ('192.0.2.1', '2001:db8::1')}, resolved_uid()), dry=True)
    smoke()
    print('Предварительная проверка пройдена. Текущие правила не менялись.')


def remove(created=None):
    if created is None:
        if not SERVICE.exists() or SERVICE.read_text() != UNIT_TEXT:
            raise RuntimeError('Не найден исходный файл службы. Проверьте инструкцию ручного отключения.')
        if BIND.exists() or SYNC_SERVICE.exists():
            stop_sync()
        created = {SERVICE, CONF, EXE, POLICY}
    if SERVICE in created:
        systemctl('disable', '--now', UNIT, check=False)
        systemctl('stop', UNIT, check=False)
        if systemctl('is-active', '--quiet', UNIT, check=False).returncode == 0:
            raise RuntimeError('Не удалось остановить службу. Файлы сохранены.')
        if table_exists():
            nft('delete table ' + TABLE)
    for path in created:
        if path == POLICY and path.exists() and path.read_text() != CHROME:
            print('Изменённая политика оставлена:', path)
            continue
        if path == CONF and path.exists() and path.read_text() != SAMPLE:
            print('Изменённый список сохранён:', path)
            continue
        path.unlink(missing_ok=True)
    if SERVICE in created:
        for saved in (STATE, BIND, LEARNED, ACTIVE):
            saved.unlink(missing_ok=True)
        systemctl('daemon-reload')
    print('Защита снята. Перезапустите Google Chrome.')


def install():
    preflight()
    created = set()
    try:
        for path, data, mode in ((EXE, Path(__file__).read_text(), 0o755),
                                 (CONF, SAMPLE, 0o600), (POLICY, CHROME, 0o644),
                                 (SERVICE, UNIT_TEXT, 0o644)):
            atomic(path, data, mode)
            created.add(path)
        systemctl('daemon-reload')
        systemctl('enable', '--now', UNIT)
        verify_stub()
        verify_ordinary_dns()
        run('/usr/bin/resolvectl', 'flush-caches', check=False)
    except BaseException:
        print('Сбой установки. Откатываю изменения.', file=sys.stderr)
        remove(created)
        raise
    print('Установлен ручной режим с примером example.org. Для синхронизации с Happ '
          'выполните sudo happ-guard link. Перезапустите приложения и проверьте chrome://policy.')
    print('Проверка с включённым и выключенным Happ — sudo happ-guard check')


def upgrade():
    """Обновить установленную исходную версию без удаления фильтра и базы IP."""
    check_system()
    if not SERVICE.is_file() or SERVICE.read_text() != UNIT_TEXT:
        raise RuntimeError('Не найдена стандартная служба Happ Guard. Ничего не изменено.')
    if not EXE.is_file() or EXE.is_symlink() or EXE.stat().st_uid != 0:
        raise RuntimeError('Файл программы отсутствует или нестандартен. Ничего не изменено.')
    original = EXE.read_bytes()
    current = Path(__file__).read_bytes()
    if original == current:
        print(f'Версия {VERSION} уже установлена.')
        return
    previous = PREVIOUS_RELEASES.get(hashlib.sha256(original).hexdigest())
    if previous is None:
        raise RuntimeError('Установленная программа отличается от исходной версии. Сохранена без изменений.')
    systemctl('is-active', UNIT)
    if not table_exists():
        raise RuntimeError('Таблица защиты отсутствует. Обновление не начато.')
    bound = binding() if BIND.exists() else None
    if bound:
        new_unit = sync_unit(**bound)
        old_unit = new_unit
        if previous == '1.2':
            old_unit = new_unit.replace('Read Happ ' + PROFILE + ' routing rules',
                                        'Read Happ ' + OLD_PROFILE + ' routing rules')
        require(not SYNC_SERVICE.is_symlink() and SYNC_SERVICE.is_file() and
                SYNC_SERVICE.read_text() == old_unit,
                f'Служба синхронизации отличается от версии {previous}. Ничего не изменено.')
    else:
        require(not SYNC_SERVICE.exists() and not SYNC_SERVICE.is_symlink(),
                'Обнаружена служба синхронизации без привязки.')
    names = active_names()
    nft(rules(known(), resolved_uid(), names.nets if isinstance(names, Matcher) else ()), dry=True)
    verify_stub()
    verify_ordinary_dns()
    smoke()
    if EXE.read_bytes() != original:
        raise RuntimeError('Файл программы изменился в ходе проверки.')
    # Фильтр остаётся на последнем снимке. Сначала остановим только читатель
    # профиля, чтобы две версии не обменивались снимками разного формата.
    if bound:
        systemctl('stop', SYNC_UNIT)
    try:
        atomic(EXE, current.decode('utf-8'), 0o755)
        if bound:
            atomic(SYNC_SERVICE, new_unit)
            systemctl('daemon-reload')
        systemctl('restart', UNIT)
        verify_stub()
        verify_ordinary_dns()
    except BaseException as exc:
        print('Ошибка обновления. Восстанавливаю предыдущую версию.', file=sys.stderr)
        atomic(EXE, original.decode('utf-8'), 0o755)
        if bound:
            atomic(SYNC_SERVICE, old_unit)
            systemctl('daemon-reload')
        systemctl('restart', UNIT)
        if bound:
            systemctl('start', SYNC_UNIT, check=False)
        verify_stub()
        verify_ordinary_dns()
        raise RuntimeError(f'Восстановлена предыдущая версия. Причина — {exc}') from exc
    print(f'Happ Guard {VERSION} установлен. База IP сохранена.', flush=True)
    if bound:
        try:
            link_or_sync(False)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
            raise RuntimeError(
                f'Обновление установлено. Новая синхронизация не подтверждена. '
                f'Проверьте профиль «{PROFILE}» в той же подписке и выполните '
                f'sudo happ-guard sync. Состояние — sudo happ-guard status. Причина — {exc}'
            ) from exc
    else:
        print(f'Для подключения профиля «{PROFILE}» выполните sudo happ-guard link.')


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, prog='happ-guard',
        epilog='Примеры: happ-guard inspect, sudo happ-guard match example.org, '
               'sudo happ-guard check example.org.')
    parser.add_argument('--version', action='version', version=f'Happ Guard {VERSION}')
    parser.add_argument('action', choices=['preview', 'preflight', 'install', 'status', 'check',
                         'apply', 'happ', 'upgrade', 'prime', 'remove', 'serve', '_nettest',
                         'inspect', 'link', 'sync', 'unlink', 'match', '_watch'])
    parser.add_argument('value', nargs='?')
    args = parser.parse_args()
    cmd = args.action
    if cmd != 'check' and (cmd in ('match', '_watch')) != (args.value is not None):
        parser.error('match требует домен или IP, check принимает необязательное имя домена.')
    if cmd == 'inspect':
        inspect_profile()
        return
    if cmd == '_watch':
        watch(int(args.value))
        return
    if cmd == 'status':
        status()
        return
    if cmd == 'preview':
        try:
            uid = resolved_uid()
        except KeyError:
            uid = 999
            print('# UID systemd-resolve здесь пример. При установке он берётся из системы.')
        print(rules(set(), uid))
        return
    if cmd == 'happ':
        root()
        if ACTIVE.exists():
            profile = active_names()
            print('proxySites')
            print(*profile.doc['sites'], sep='\n')
            print('proxyIp')
            print(*profile.doc['ips'], sep='\n')
            return
        names = domains(CONF.read_text() if CONF.is_file() else SAMPLE)
        print('ProxySites:')
        print('\n'.join('domain:' + d for d in sorted(names | {DOH_NAME})))
        print('ProxyIp:\n' + DOH_IP + '/32')
        return
    root()
    os.umask(0o022)
    if cmd == 'check':
        check(args.value)
    elif cmd == 'match':
        describe(args.value, active_names())
    elif cmd in ('link', 'sync'):
        link_or_sync(cmd == 'link')
    elif cmd == 'unlink':
        stop_sync()
    elif cmd == 'apply':
        require(not BIND.exists(), 'Идёт синхронизация. Для возврата к ручному списку сначала unlink.')
        check_system()
        domains(CONF.read_text())
        nft(rules(known(), resolved_uid()), dry=True)
        old = ACTIVE.read_text() if ACTIVE.exists() else None
        try:
            if old:
                ACTIVE.unlink()
            systemctl('restart', UNIT)
            verify_stub()
            verify_ordinary_dns()
        except BaseException:
            if old:
                atomic(ACTIVE, old, 0o600)
                systemctl('restart', UNIT)
            raise
        run('/usr/bin/resolvectl', 'flush-caches', check=False)
        print('Ручной список применён. Адреса ручного режима сохранены.')
    else:
        {'preflight': preflight, 'install': install, 'serve': serve,
         'prime': prime, 'upgrade': upgrade, '_nettest': test_in_namespace,
         'remove': remove}[cmd]()


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.SubprocessError,
            struct.error, IndexError, EOFError, TypeError, OverflowError) as err:
        if ('_watch' in sys.argv or 'inspect' in sys.argv) and not isinstance(err, SyncError):
            err = type(err).__name__ + ' при чтении файлов Happ.'
        print('Ошибка:', err, file=sys.stderr)
        if 'link' in sys.argv or 'sync' in sys.argv:
            print('Журнал — sudo journalctl -u happ-guard-sync -u happ-guard -b -n 20 --no-pager',
                  file=sys.stderr)
        sys.exit(1)
