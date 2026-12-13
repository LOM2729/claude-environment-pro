"""Opt-in, per-customer Claude IP lock. No controller writes or app launch."""
import asyncio
import base64
import copy
import hashlib
import http.client
import ipaddress
import os
import plistlib
import subprocess
from pathlib import Path
import re
import secrets
import ssl
import sys
import time

import ai_routing
import claude_group

COMMANDS = ('exit-lock-plan', 'exit-lock-run')
MUTATING_COMMANDS = ('exit-lock-run',)
SCHEMA = 'claude-exit-lock/1'
GATE = 'KIT-CLAUDE-LOCK'
INBOUND = 'KIT-CLAUDE-UPLINK'
LOCAL = '127.0.0.1'
TRACE = 'www.cloudflare.com'
DOMAINS = sorted(claude_group.SUFFIXES | {'clau.de'})
INTERVAL, TIMEOUT, MAX_AGE = 15, 6, 23


def register_commands(sub):
    p = sub.add_parser(COMMANDS[0], help='Offline: prepare an opt-in Mihomo IP lock in a NEW private directory')
    p.add_argument('--config', required=True)
    p.add_argument('--group', default=ai_routing.GROUP)
    p.add_argument('--expected-ip-file', required=True)
    p.add_argument('--gate-port', type=int, default=17896)
    p.add_argument('--uplink-port', type=int, default=17897)
    p.add_argument('--desktop', help='Verified exact Claude Desktop executable')
    p.add_argument('--cli', help='Verified exact native claude executable or official npm cli.js')
    p.add_argument('--out', required=True)
    p.add_argument('--login-template', choices=('macos','windows'),
                   help='Also export a private user service template, never register it')
    p = sub.add_parser(COMMANDS[1], help='Run the reviewed network lock, never start Claude')
    p.add_argument('--plan', required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--allow-network', action='store_true')
    p.add_argument('--allow-close-claude', action='store_true')


def check_ip(c, value):
    try:
        ip = ipaddress.IPv4Address(value)
    except (ValueError, TypeError):
        raise c.SetupError('LOCK_PUBLIC_IPV4_REQUIRED') from None
    c.require(str(ip) == value and ip.is_global and not ip.is_multicast, 'LOCK_PUBLIC_IPV4_REQUIRED')
    return value


def ports(c, gate, upstream):
    c.require(all(type(x) is int and 1024 <= x <= 65535 for x in (gate, upstream))
              and gate != upstream, 'LOCK_PORTS_INVALID')


def overlay(c, base, group, gate, uplink, incoming, outgoing):
    """Wrap only first-party domains. Never include broad shared targets like GitHub."""
    ports(c, gate, uplink)
    c.require(base.get('mode', 'rule') == 'rule' and isinstance(base.get('rules'), list)
              and not any(base.get(k) for k in ('script', 'scripts', 'prepend', 'append', 'delete')),
              'LOCK_RULE_PROFILE_REQUIRED')
    groups = base.get('proxy-groups', [])
    nodes = base.get('proxies', [])
    listeners = base.get('listeners', [])
    c.require(all(isinstance(xs, list) and all(isinstance(x, dict) for x in xs)
                  for xs in (nodes, groups, listeners)), 'LOCK_PROFILE_INVALID')
    names = [p.get('name') for p in nodes + groups]
    c.require(all(isinstance(n, str) for n in names) and len(names) == len(set(names))
              and GATE not in names and not any(p.get('name') == INBOUND for p in listeners),
              'LOCK_NAME_CONFLICT')
    for key in ('port', 'mixed-port', 'socks-port', 'redir-port', 'tproxy-port'):
        c.require(str(base.get(key)) not in (str(gate), str(uplink)), 'LOCK_PORT_CONFLICT')
    for item in listeners:
        c.require(str(item.get('port')).isdigit() and int(item['port']) not in (gate, uplink),
                  'LOCK_LISTENER_REVIEW_REQUIRED')
    selected = next((p for p in groups if p['name'] == claude_group.name(group)), {})
    members = selected.get('proxies')
    c.require(isinstance(members, list) and len(members) == 1, 'LOCK_FIXED_GROUP_REQUIRED')
    node = ai_routing.label(c, members[0])
    c.require(selected == ai_routing.expected_group(node, claude_group.name(group)),
              'LOCK_FIXED_GROUP_REQUIRED')
    target = next((p for p in nodes if p['name'] == node), {})
    c.require(target.get('type') in ai_routing.TRANSPORTS
              and not any(k in target for k in ('dialer-proxy', 'detour', 'proxy-chain', 'via', 'underlying-proxy')),
              'LOCK_CONCRETE_NODE_REQUIRED')
    block = claude_group.guarded_rules(ai_routing.catalog(c), 'yaml', group)
    c.require(base['rules'][:len(block)] == block, 'LOCK_VERIFY_DOMESTIC_V4_FIRST')
    result = copy.deepcopy(base)
    # Explicit outbound is critical: the trace host must never follow default/global routing.
    result.setdefault('listeners', []).append({
        'name': INBOUND, 'type': 'http', 'listen': LOCAL, 'port': uplink, 'proxy': node,
        'users': [{'username': 'lock', 'password': outgoing}]})
    result['proxies'].append({'name': GATE, 'type': 'http', 'server': LOCAL, 'port': gate,
                              'username': 'lock', 'password': incoming, 'udp': False})
    rules = []
    for domain in DOMAINS:
        match = 'DOMAIN-SUFFIX,' + domain
        rules.extend(['AND,((' + match + '),(NETWORK,udp)),REJECT', match + ',' + GATE, match + ',REJECT'])
    result['rules'][:0] = rules
    return result


def digest(path):
    sha = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b''):
            sha.update(chunk)
    return sha.hexdigest()


def application(c, role, raw):
    p = Path(raw)
    c.require(p.is_absolute() and p.is_file(), 'LOCK_APP_PATH_REQUIRED')
    p = p.resolve(strict=True)
    if role == 'desktop':
        valid = (p.name == 'Claude' and p.parts[-4:] == ('Claude.app', 'Contents', 'MacOS', 'Claude')
                 if sys.platform == 'darwin' else p.name.lower() == 'claude.exe')
    else:
        versioned = (p.parts[-3:-1] == ('claude', 'versions') and
                     re.fullmatch(r'[0-9]+(?:\.[0-9]+){2}(?:[-+][A-Za-z0-9.-]+)?(?:\.exe)?', p.name))
        valid = (p.name.lower() in ('claude', 'claude.exe') or versioned or
                 p.parts[-3:] == ('@anthropic-ai', 'claude-code', 'cli.js'))
    c.require(valid, 'LOCK_EXACT_CLAUDE_BINARY_REQUIRED')
    return {'role': role, 'path': str(p), 'sha256': digest(p)}


def prepare(c, args):
    if args.login_template:
        c.require((args.login_template, sys.platform) in (('macos', 'darwin'), ('windows', 'win32')),
                  'LOCK_GENERATE_ON_TARGET_OS')
    expected = check_ip(c, c.decode(c.read_bytes(args.expected_ip_file, 80)).strip())
    source = c.read_bytes(args.config)
    fmt = c.config_format(args.config, 'auto')
    c.require(fmt in ('json', 'yaml'), 'LOCK_MIHOMO_ONLY')
    incoming, outgoing, status = [secrets.token_hex(32) for _ in range(3)]
    candidate = overlay(c, c.parse_config(source, fmt), args.group, args.gate_port, args.uplink_port,
                        incoming, outgoing)
    # JSON is also a valid YAML document. Re-parse exactly what the user will import.
    raw = c.encode(candidate)
    c.require(c.parse_config(raw, 'json') == candidate, 'LOCK_ROUNDTRIP_FAILED')
    c.require(len(raw) <= c.MAX_FILE, 'LOCK_PROFILE_TOO_LARGE')
    apps = [application(c, k, getattr(args, k)) for k in ('desktop', 'cli') if getattr(args, k)]
    plan = {'schema': SCHEMA, 'expected': expected, 'gate': args.gate_port, 'uplink': args.uplink_port,
            'incoming': incoming, 'outgoing': outgoing, 'status': status, 'apps': apps,
            'candidate': c.sha(raw), 'original': c.sha(source)}
    out = Path(args.out)
    c.new_dir(out)
    c.write_new(out / 'before.private', source)
    c.write_new(out / 'locked.yaml', raw)
    c.write_new(out / 'plan.private.json', c.encode(plan))
    extension(c, out / 'browser', plan)
    if args.login_template:
        service_template(c, out.resolve(), plan, args.login_template)
    return {'status': 'offline_candidate_only', 'plan_sha256': c.sha(c.encode(plan)),
            'process_scope': [a['role'] for a in apps], 'gate_port': plan['gate'],
            'uplink_port': plan['uplink'], 'installed': False, 'network_requests': 0}


def service_template(c, folder, plan, platform):
    """Only export reviewable templates. Loading a login job is a separate consent step."""
    python = Path(sys.executable).absolute()
    tool = Path(__file__).resolve().with_name('claude_setup.py')
    args = ['-B', '-E', '-s', str(tool), 'exit-lock-run', '--plan', str(folder / 'plan.private.json'),
            '--sha256', c.sha(c.encode(plan)), '--allow-network']
    if plan['apps']:
        args.append('--allow-close-claude')
    if platform == 'macos':
        label = 'local.claude.exit-lock'
        c.write_new(folder / (label + '.plist'), plistlib.dumps({
            'Label': label, 'ProgramArguments': [str(python)] + args,
            'RunAtLoad': True, 'KeepAlive': True, 'ThrottleInterval': 30,
        }))
    else:
        # A JSON argument record, not executable PowerShell. No account, endpoint or token.
        c.write_new(folder / 'windows-task.json', c.encode({
            'name': 'ClaudeExitLock', 'program': str(python.with_name('pythonw.exe')),
            'arguments': subprocess.list2cmdline(args)}))


def authorized(c, args):
    data = c.read_bytes(args.plan, 32768)
    c.require(args.allow_network and secrets.compare_digest(c.sha(data), args.sha256),
              'LOCK_REVIEWED_PLAN_AND_NETWORK_CONSENT_REQUIRED')
    plan = c.load_json(data)
    c.require(plan['schema'] == SCHEMA, 'LOCK_INVALID_PLAN')
    ports(c, plan['gate'], plan['uplink'])
    check_ip(c, plan['expected'])
    for key in ('incoming', 'outgoing', 'status'):
        c.require(isinstance(plan[key], str) and re.fullmatch('[0-9a-f]{64}', plan[key]), 'LOCK_INVALID_PLAN')
    for filename, key in [('locked.yaml', 'candidate'), ('before.private', 'original')]:
        c.require(c.sha(c.read_bytes(Path(args.plan).with_name(filename))) == plan[key], 'LOCK_SOURCE_CHANGED')
    apps = plan['apps']
    c.require(isinstance(apps, list) and len(apps) <= 2 and
              (not apps or args.allow_close_claude), 'LOCK_EXPLICIT_CLOSE_CONSENT_REQUIRED')
    for app in apps:
        c.require(app['role'] in ('desktop', 'cli') and application(c, app['role'], app['path']) == app,
                  'LOCK_APP_CHANGED_REVIEW_REQUIRED')
    return plan


def basic(secret):
    return 'Basic ' + base64.b64encode(('lock:' + secret).encode()).decode()


def probe(plan):
    """Fixed HTTPS origin, verified certificate, no redirect/env proxy/direct retry."""
    client = http.client.HTTPSConnection(LOCAL, plan['uplink'], timeout=4, context=ssl.create_default_context())
    try:
        client.set_tunnel(TRACE, 443, {'Proxy-Authorization': basic(plan['outgoing'])})
        client.request('GET', '/cdn-cgi/trace', headers={'Connection': 'close', 'Cache-Control': 'no-cache'})
        result = client.getresponse()
        raw = result.read(4097)
        if result.status != 200 or len(raw) > 4096:
            return False
        values = [line[3:] for line in raw.decode('ascii').splitlines() if line.startswith('ip=')]
        return values == [plan['expected']]
    finally:
        client.close()


class Guard:
    def __init__(self, plan):
        self.plan = plan
        self.opened = None
        self.blocked = False
        self.active = set()
        self.checking = asyncio.Lock()

    def valid(self):
        if self.opened is None:
            return False
        elapsed = [time.monotonic() - self.opened[0], time.time() - self.opened[1]]
        return all(0 <= t < MAX_AGE for t in elapsed) and abs(elapsed[0] - elapsed[1]) < 2

    def decide(self, allow):
        state = 'allowed' if allow else 'blocked'
        if (self.opened is None and not self.blocked) or self.blocked == allow:
            print('Claude IP lock: ' + state, flush=True)
        self.blocked = not allow
        self.opened = (time.monotonic(), time.time()) if allow else None
        if not allow:
            for job in list(self.active):
                job.cancel()

    async def refresh(self, on_demand=False):
        async with self.checking:
            # Coalesce bursts. Do not let failed requests start a probe loop.
            if on_demand and (not self.valid() or time.monotonic() - self.opened[0] < 3):
                return
            start = time.time()
            try:
                good = await asyncio.wait_for(asyncio.to_thread(probe, self.plan), TIMEOUT)
            except Exception:
                good = False
            self.decide(good and 0 <= time.time() - start <= TIMEOUT)

    async def monitor(self):
        while True:
            await self.refresh()
            await asyncio.sleep(INTERVAL)

    async def check_expiry(self):
        while True:
            if self.opened and not self.valid():
                self.decide(False)
            await asyncio.sleep(.3)

    async def pump(self, source, dest):
        while self.valid():
            data = await source.read(65536)
            if not data or not self.valid():
                return
            dest.write(data)
            await dest.drain()

    async def accept(self, reader, writer):
        remote = None
        current = asyncio.current_task()
        jobs = []
        try:
            head = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 4)
            first, *headers = head.decode('ascii').split('\r\n')
            # Only an extension with this customer's independent read-only key can read the bit.
            if first == 'GET /state HTTP/1.1' and 'x-lock-key: ' + self.plan['status'] in [h.lower() for h in headers]:
                code = '204 No Content' if self.valid() else '403 Forbidden'
                writer.write(('HTTP/1.1 ' + code + '\r\nCache-Control: no-store\r\nContent-Length: 0\r\n\r\n').encode())
                await writer.drain()
                return
            match = re.fullmatch(r'CONNECT ([A-Za-z0-9.-]{1,253}):443 HTTP/1\.[01]', first)
            auth = [h.partition(':')[2].strip() for h in headers if h.partition(':')[0].lower() == 'proxy-authorization']
            host = match[1].lower().rstrip('.') if match else ''
            if (not self.valid() or auth != [basic(self.plan['incoming'])]
                    or not any(host == d or host.endswith('.' + d) for d in DOMAINS)):
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
                return
            await self.refresh(on_demand=True)
            if not self.valid():
                return
            self.active.add(current)
            upstream, remote = await asyncio.wait_for(
                asyncio.open_connection(LOCAL, self.plan['uplink'], limit=8192), TIMEOUT)
            if not self.valid():
                return
            target = host + ':443'
            credentials = basic(self.plan['outgoing'])
            remote.write((f'CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n'
                          f'Proxy-Authorization: {credentials}\r\n\r\n').encode())
            await remote.drain()
            reply = await asyncio.wait_for(upstream.readuntil(b'\r\n\r\n'), TIMEOUT)
            if not re.match(rb'^HTTP/1\.[01] 200[ \r]', reply) or not self.valid():
                return
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()
            jobs = [asyncio.create_task(self.pump(reader, remote)), asyncio.create_task(self.pump(upstream, writer))]
            await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, UnicodeError):
            pass
        finally:
            self.active.discard(current)
            for job in jobs:
                job.cancel()
            if remote:
                remote.transport.abort()
            writer.close()
            await asyncio.gather(*jobs, return_exceptions=True)


def matching_app(proc, apps, owner):
    """Only exact same-user executables or the approved npm script as Node's entrypoint."""
    if proc.pid == os.getpid():
        return None
    exe = Path(proc.exe())
    if not exe.is_absolute() or proc.username() != owner:
        return None
    for app in apps:
        target = Path(app['path'])
        if target.name == 'cli.js':
            if exe.name.lower() not in ('node', 'node.exe'):
                continue
            argv = proc.cmdline()
            if len(argv) < 2 or not Path(argv[1]).is_absolute() or Path(argv[1]).resolve() != target:
                continue
        elif exe != target:
            continue
        return app
    return None


def stop_blocked(ps, guard, owner, verified):
    # No shell commands, basename-only process termination, process groups or child tree kills.
    for proc in ps.process_iter():
        if not guard.blocked:
            return
        try:
            app = matching_app(proc, guard.plan['apps'], owner)
            if not app:
                continue
            path = Path(app['path'])
            st = path.stat()
            key = (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
            if verified.get(path) != key:
                if digest(path) != app['sha256']:
                    print('Claude IP lock: app changed, review required', flush=True)
                    continue
                verified[path] = key
            if (proc.is_running() and matching_app(proc, guard.plan['apps'], owner) == app
                    and guard.blocked):
                proc.terminate()
                print('Claude IP lock: termination requested for ' + app['role'], flush=True)
        except (ps.NoSuchProcess, ps.ZombieProcess):
            continue
        except (ps.AccessDenied, OSError, ValueError, RuntimeError):
            continue


async def watch_processes(ps, guard):
    owner = ps.Process().username()
    verified = {}
    while True:
        if guard.blocked:
            await asyncio.to_thread(stop_blocked, ps, guard, owner, verified)
        await asyncio.sleep(1)


async def serve(plan, ps=None):
    guard = Guard(plan)
    async with await asyncio.start_server(guard.accept, LOCAL, plan['gate'], limit=8192) as server:
        jobs = [server.serve_forever(), guard.monitor(), guard.check_expiry()]
        if ps:
            jobs.append(watch_processes(ps, guard))
        try:
            await asyncio.gather(*jobs)
        finally:
            guard.decide(False)


def run(c, args):
    if args.command == COMMANDS[0]:
        return prepare(c, args)
    plan = authorized(c, args)
    ps = None
    if plan['apps']:
        c.require(sys.platform in ('darwin', 'win32') and
                  (not hasattr(os, 'getuid') or os.getuid() != 0), 'LOCK_STANDARD_MAC_OR_WINDOWS_USER_REQUIRED')
        try:
            import psutil as ps
        except ImportError:
            raise c.SetupError('LOCK_PSUTIL_REQUIRED') from None
    asyncio.run(serve(plan, ps))
    return {'status': 'stopped'}


def extension(c, folder, plan):
    """Generate a local Chromium MV3 add-on. No tab list, telemetry, remote code or history access."""
    c.new_dir(folder)
    hosts = ['https://*.claude.ai/*', 'https://*.claude.com/*', 'https://console.anthropic.com/*']
    manifest = {'manifest_version': 3, 'name': 'Claude 固定出口保护', 'version': '1.0.0',
                'host_permissions': ['http://127.0.0.1/*'],
                'background': {'service_worker': 'check.js'},
                'content_scripts': [{'matches': hosts, 'js': ['gate.js'], 'css': ['gate.css'],
                                     'run_at': 'document_start'}],
                'web_accessible_resources': [{'resources': ['blocked.html'], 'matches': hosts}]}
    c.write_new(folder / 'manifest.json', c.encode(manifest))
    for name in ('check.js', 'gate.js', 'gate.css', 'blocked.html'):
        template = c.read_bytes(Path(__file__).with_name('exit_lock_' + name))
        c.write_new(folder / name, template.replace(b'__PORT__', str(plan['gate']).encode())
                    .replace(b'__KEY__', plan['status'].encode()))
