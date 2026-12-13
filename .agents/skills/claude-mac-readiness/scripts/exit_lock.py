"""Opt-in, per-customer Claude IP lock. No controller writes or app launch."""
import asyncio
from contextlib import AsyncExitStack
import base64
import copy
import hashlib
from functools import lru_cache
import http.client
import ipaddress
import os
import subprocess
from pathlib import Path
import re
import secrets
import json
import ssl
import sys
import time

import ai_routing
import exit_barrier as barrier
import exit_path
import mac_pin
import mac_watch
import claude_group

COMMANDS = ('exit-lock-plan', 'exit-lock-run', 'exit-lock-service', 'mac-pin-plan', 'mac-pin-check')
MUTATING_COMMANDS = ('exit-lock-run', 'exit-lock-service')
SCHEMA = 'claude-exit-lock/2'
GATE = 'KIT-CLAUDE-LOCK'
INBOUND = 'KIT-CLAUDE-UPLINK'
LOCAL = '127.0.0.1'
TRACE = 'www.cloudflare.com'
DOMAINS = sorted(claude_group.SUFFIXES | {
    'clau.de', 'claude.app', 'claude.dev', 'claude.new', 'claude.site',
    'claudemcpclient.com', 'claudepages.dev',
})
INTERVAL, TIMEOUT, MAX_AGE = 15, 6, 23


def register_commands(sub):
    mac_pin.register(sub)
    p = sub.add_parser(COMMANDS[0], help='Offline: prepare an opt-in Mihomo IP lock in a NEW private directory')
    p.add_argument('--config', required=True)
    p.add_argument('--controller-port',type=int,help='Explicit opt-in for a private loopback Mihomo controller')
    p.add_argument('--daily-group',help='Existing audited daily select group, separate from Claude')
    p.add_argument('--group', default=ai_routing.GROUP)
    p.add_argument('--expected-ip-file', required=True)
    p.add_argument('--mac-clash', help='macOS Clash GUI executable. Block and request Claude exit if it quits')
    p.add_argument('--mac-pin-port','--cli-port', type=int, help='Claude Code port owned by the guard')
    p.add_argument('--gate-port', type=int, default=17896)
    p.add_argument('--uplink-port', type=int, default=17897)
    p.add_argument('--desktop', help='Verified exact Claude Desktop executable')
    p.add_argument('--cli', help='Verified exact native claude executable or official npm cli.js')
    p.add_argument('--out', required=True)
    p.add_argument('--login-template', choices=('macos','windows'),
                   help='Also export a private user service template, never register it')
    p.add_argument('--barrier', action='store_true', help='Export narrow per-program firewall rules')
    p.add_argument('--network-only', action='store_true', help='Firewall scope only, never terminate apps')
    p.add_argument('--helper', action='append', default=[], help='Verified Mac Claude app helper executable')
    p.add_argument('--browser-proxy-port', type=int, help='Approved regular Clash HTTP port for a dedicated profile')
    p.add_argument('--web-port', type=int, default=17898)
    p.add_argument('--rebind-from', help='Existing private plan. Export a replacement separately')
    p.add_argument('--previous-sha256')
    p.add_argument('--notify',action='store_true', help='Local notice on outage and recovery')
    service = sub.add_parser(COMMANDS[2], help='Customer-approved service lifecycle only')
    service.add_argument('--action', choices=('install','status','uninstall'), required=True)
    service.add_argument('--plan', required=True)
    service.add_argument('--sha256', required=True)
    service.add_argument('--confirm', action='store_true')
    service.add_argument('--allow-network',action='store_true')
    service.add_argument('--allow-close-claude',action='store_true')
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


def overlay(c, base, group, gate, uplink, incoming, outgoing, daily=None):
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
    exit_path.daily_selector(c, result, group, node, daily)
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
    original = c.parse_config(source, fmt)
    candidate = overlay(c, original, args.group, args.gate_port, args.uplink_port,
                        incoming, outgoing, getattr(args,'daily_group',None))
    extra={'login':args.login_template, 'notify':args.notify, 'gate':args.gate_port, 'uplink':args.uplink_port}
    extra['daily_generated'] = len(candidate['proxy-groups']) > len(original['proxy-groups'])
    if args.browser_proxy_port is not None:
        barrier.reserve_web(c,candidate,extra,args.web_port,args.browser_proxy_port)
    if getattr(args, 'mac_pin_port', None) is not None:
        c.require(args.mac_pin_port not in (args.gate_port, extra.get('web')), 'LOCK_PORT_CONFLICT')
        mac_pin.reserve_port(c, candidate, args.mac_pin_port)
        extra['mac_pin'] = args.mac_pin_port
    exit_path.configure(c, candidate, extra, getattr(args,'controller_port',None), GATE, INBOUND)
    exit_path.validate(c, extra, GATE, INBOUND)
    c.require(not args.helper or args.barrier, 'LOCK_HELPER_REQUIRES_BARRIER')
    # JSON is also a valid YAML document. Re-parse exactly what the user will import.
    raw = c.encode(candidate)
    c.require(c.parse_config(raw, 'json') == candidate, 'LOCK_ROUNDTRIP_FAILED')
    c.require(len(raw) <= c.MAX_FILE, 'LOCK_PROFILE_TOO_LARGE')
    apps = [application(c, k, getattr(args, k)) for k in ('desktop', 'cli') if getattr(args, k)]
    plan = {'schema': SCHEMA, 'expected': expected, 'gate': args.gate_port, 'uplink': args.uplink_port,
            'incoming': incoming, 'outgoing': outgoing, 'status': status, 'apps': apps,
            'candidate': c.sha(raw), 'original': c.sha(source)}
    if getattr(args, 'mac_clash', None):
        c.require(sys.platform == 'darwin' and not args.barrier and not args.network_only,
                  'MAC_WATCH_WITHOUT_FIREWALL_ONLY')
        c.require(not any(Path(a['path']).name == 'cli.js' for a in apps), 'MAC_WATCH_NATIVE_CLI_REQUIRED')
        c.require(apps or args.browser_proxy_port or args.mac_pin_port, 'MAC_WATCH_NO_TARGETS')
        extra['mac_clash'] = mac_watch.clash_path(c, args.mac_clash)
        c.require(all(app['path'] != extra['mac_clash'] for app in apps), 'MAC_WATCH_DUPLICATE_TARGET')
    plan.update(extra)
    c.require(not args.network_only or args.barrier, 'LOCK_NETWORK_ONLY_REQUIRES_BARRIER')
    if args.network_only:
        plan['apps']=[]
    if args.rebind_from:
        old=barrier.read_plan(c,args.rebind_from,args.previous_sha256 or '')
        c.require(old['candidate'] != c.sha(source) and (old['original'] != c.sha(source) or old['expected'] != expected),
                  'LOCK_NEW_AUDITED_NODE_CONFIG_REQUIRED')
        c.require(old['apps']==plan['apps'] and all(old.get(k)==plan.get(k) for k in
                  ('login','web','ordinary','gate','uplink','mac_pin','mac_clash')) and bool(old.get('firewall'))==args.barrier,
                  'LOCK_REBIND_SCOPE_CHANGED')
        plan['previous']=args.previous_sha256
    elif args.previous_sha256:
        raise c.SetupError('LOCK_PREVIOUS_PLAN_REQUIRED')
    if args.barrier:
        platform={'darwin':'macos','win32':'windows'}.get(sys.platform)
        c.require(platform and apps, 'LOCK_BARRIER_NATIVE_APPS_REQUIRED')
        paths=barrier.scoped_paths(c,apps,args.helper)
        if platform=='windows':
            c.require(all(x.name.lower()=='claude.exe' for x in paths), 'LOCK_NATIVE_WINDOWS_EXE_REQUIRED')
        binding=old['binding'] if args.rebind_from else secrets.token_hex(12)
        c.require(re.fullmatch('[0-9a-f]{24}',binding),'LOCK_BAD_BINDING')
        filename, rules=barrier.policy(c,paths,binding,platform,digest)
        plan.update(binding=binding,firewall=c.sha(rules))
        if args.rebind_from:
            c.require(plan['firewall']==old['firewall'],'LOCK_REBIND_FIREWALL_DRIFT')
    out = Path(args.out)
    c.new_dir(out)
    if args.barrier:
        c.write_new(out/filename,rules)
    c.write_new(out / 'before.private', source)
    c.write_new(out / 'locked.yaml', raw)
    c.write_new(out / 'plan.private.json', c.encode(plan))
    extension(c, out / 'browser', plan)
    if args.login_template:
        service_template(c, out.resolve(), plan, args.login_template)
    return {'status': 'offline_candidate_only', 'plan_sha256': c.sha(c.encode(plan)),
            'controller_access':'loopback_read_only_client', 'route_verified':False,
            'daily_group_generated':plan.get('daily_generated',False),
            'guard_owned_ports':[plan[k] for k in ('gate','web','mac_pin') if k in plan],
            'mac_gui_watch':bool(plan.get('mac_clash')), 'mac_cli_port':plan.get('mac_pin'),
            'firewall_sha256':plan.get('firewall'), 'dedicated_browser':bool(plan.get('web')),
            'rebind_candidate':bool(args.rebind_from),'process_scope': [a['role'] for a in plan['apps']], 'gate_port': plan['gate'],
            'uplink_port': plan['uplink'], 'installed': False, 'network_requests': 0}


def service_template(c, folder, plan, platform):
    """Only export reviewable templates. Loading a login job is a separate consent step."""
    filename, data = barrier.service_payload(folder,plan,platform,c.sha(c.encode(plan)))
    c.write_new(folder/filename,data)


def authorized(c, args):
    data = c.read_bytes(args.plan, 32768)
    c.require(args.allow_network and re.fullmatch('[0-9a-f]{64}',args.sha256) and secrets.compare_digest(c.sha(data), args.sha256),
              'LOCK_REVIEWED_PLAN_AND_NETWORK_CONSENT_REQUIRED')
    plan = c.load_json(data)
    c.require(plan['schema'] == SCHEMA and isinstance(plan.get('path'),dict), 'LOCK_REBUILD_PLAN_V2_REQUIRED')
    exit_path.validate(c, plan, GATE, INBOUND)
    ports(c, plan['gate'], plan['uplink'])
    check_ip(c, plan['expected'])
    for key in ('incoming', 'outgoing', 'status'):
        c.require(isinstance(plan[key], str) and re.fullmatch('[0-9a-f]{64}', plan[key]), 'LOCK_INVALID_PLAN')
    for filename, key in [('locked.yaml', 'candidate'), ('before.private', 'original')]:
        c.require(c.sha(c.read_bytes(Path(args.plan).with_name(filename))) == plan[key], 'LOCK_SOURCE_CHANGED')
    if 'mac_clash' in plan:
        c.require(sys.platform=='darwin' and os.getuid()!=0 and
                  mac_watch.clash_path(c,plan['mac_clash']) == plan['mac_clash'], 'MAC_WATCH_REVIEW_REQUIRED')
    apps = plan['apps']
    c.require(isinstance(apps, list) and len(apps) <= 2 and
              (not apps or args.allow_close_claude), 'LOCK_EXPLICIT_CLOSE_CONSENT_REQUIRED')
    for app in apps:
        c.require(app['role'] in ('desktop', 'cli') and application(c, app['role'], app['path']) == app,
                  'LOCK_APP_CHANGED_REVIEW_REQUIRED')
    return plan


def basic(secret):
    return 'Basic ' + base64.b64encode(('lock:' + secret).encode()).decode()


@lru_cache(maxsize=1)
def tls_context():
    return ssl.create_default_context()


def probe(plan):
    """Fixed HTTPS origin, verified certificate, no redirect/env proxy/direct retry."""
    client = http.client.HTTPSConnection(LOCAL, plan['uplink'], timeout=4, context=tls_context())
    try:
        client.set_tunnel(TRACE, 443, {'Proxy-Authorization': basic(plan['outgoing'])})
        if 'path' in plan:
            client.connect()
            if not exit_path.bound_flow(plan,client.sock.getsockname()[1],TRACE):
                return False
        client.request('GET', '/cdn-cgi/trace', headers={'Connection': 'close', 'Cache-Control': 'no-cache'})
        result = client.getresponse()
        raw = result.read(4097)
        if result.status != 200 or len(raw) > 4096:
            return False
        values = [line[3:] for line in raw.decode('ascii').splitlines() if line.startswith('ip=')]
        return values == [plan['expected']]
    finally:
        client.close()


def local_notice(event):
    message = ('出口核验已恢复，可以重新打开 Claude。' if event == 'allowed' else
               '请检查 Clash 规则模式、绑定配置和出口。Claude 保护通道已暂停。')
    try:
        if sys.platform == 'darwin':
            command = ['/usr/bin/osascript','-e','display notification "' + message + '" with title "Claude 固定出口保护"']
        elif sys.platform == 'win32':
            shell = Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
            script = ("Add-Type -AssemblyName System.Windows.Forms; Add-Type -AssemblyName System.Drawing;"
                      "$n=New-Object Windows.Forms.NotifyIcon; $n.Icon=[Drawing.SystemIcons]::Information;"
                      "$n.Visible=$true; $n.ShowBalloonTip(3500,'Claude 固定出口保护','" + message +
                      "','Info'); Start-Sleep 4; $n.Dispose()")
            command = [str(shell),'-NoProfile','-NonInteractive','-WindowStyle','Hidden','-Command',script]
        else:
            return
        subprocess.run(command, timeout=8, capture_output=True,
                       creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
    except (OSError, KeyError, subprocess.SubprocessError):
        pass


class Guard:
    def __init__(self, plan):
        self.plan = plan
        self.opened = None
        self.blocked = False
        self.active = set()
        self.notices = set()
        self.last_notice = {}
        self.checking = asyncio.Lock()
        self.wake = asyncio.Event()
        self.clash = None if plan.get('mac_clash') else True
        self.epoch = 0
        self.route_ok = 'path' not in plan
        self.route_checked = 0.0

    def invalidate(self):
        self.epoch += 1
        self.route_ok = False
        self.decide(False)
        self.wake.set()

    async def inspect_route(self):
        if 'path' not in self.plan:
            return True
        before = self.epoch
        try:
            ready = await asyncio.wait_for(asyncio.to_thread(exit_path.current,self.plan,DOMAINS),2)
        except (OSError,asyncio.TimeoutError):
            ready = False
        if self.epoch != before:
            return False
        if not ready:
            if self.route_ok or not self.blocked:
                self.invalidate()
            return False
        self.route_ok = True
        self.route_checked = time.monotonic()
        return True

    def set_clash(self, alive):
        if self.clash == alive:
            return
        self.clash = alive
        self.epoch += 1
        if not alive:
            self.decide(False)
        self.wake.set()

    def valid(self):
        if 'path' in self.plan and (not self.route_ok or time.monotonic()-self.route_checked > 4):
            return False
        if not self.clash or self.opened is None:
            return False
        elapsed = [time.monotonic() - self.opened[0], time.time() - self.opened[1]]
        # A long idle lease is never sufficient for forwarding a new connection.
        age = MAX_AGE if self.active else 98
        return all(0 <= t < age for t in elapsed) and abs(elapsed[0] - elapsed[1]) < 2

    def notify(self, event):
        if not self.plan.get('notify'):
            return
        now = time.monotonic()
        if now - self.last_notice.get(event, -1e6) < 90:
            return
        self.last_notice[event] = now
        job = asyncio.create_task(asyncio.to_thread(local_notice, event))
        self.notices.add(job)
        job.add_done_callback(self.notices.discard)

    def decide(self, allow):
        allow = bool(allow and self.clash and self.route_ok)
        state = 'allowed' if allow else 'blocked'
        if (self.opened is None and not self.blocked) or self.blocked == allow:
            print('Claude IP lock: ' + state, flush=True)
            if not allow or self.blocked:
                self.notify(state)
        self.blocked = not allow
        self.opened = (time.monotonic(), time.time()) if allow else None
        if not allow:
            for job in list(self.active):
                if job is not asyncio.current_task():
                    job.cancel()

    async def refresh(self, on_demand=False, new_connection=False):
        requested_at = time.monotonic()
        async with self.checking:
            if new_connection and (not self.valid() or self.opened[0] >= requested_at):
                return
            if not self.clash:
                return
            if not await self.inspect_route():
                return
            epoch = self.epoch
            # Coalesce bursts. Do not let failed requests start a probe loop.
            if on_demand and (not self.valid() or time.monotonic() - self.opened[0] < 3):
                return
            start = time.time()
            try:
                good = await asyncio.wait_for(asyncio.to_thread(probe, self.plan), TIMEOUT)
            except Exception:
                good = False
            if good and not await self.inspect_route():
                return
            if epoch == self.epoch:
                self.decide(good and 0 <= time.time() - start <= TIMEOUT)

    async def monitor(self):
        # Always probe at startup and on the timer. Only coalesce wake-ups
        # from a new tunnel that has just verified its own route.
        requested = False
        while True:
            self.wake.clear()
            if not self.clash:
                await self.wake.wait()
                requested = False
                continue
            await self.refresh(on_demand=requested and self.valid())
            requested = False
            if self.wake.is_set():
                continue
            interval = (INTERVAL if self.active else 90) if self.valid() else 10
            try:
                await asyncio.wait_for(self.wake.wait(), interval)
                requested = True
            except asyncio.TimeoutError:
                pass

    async def check_expiry(self):
        beat = 0
        while True:
            beat += 1
            if self.clash and 'path' in self.plan:
                previous = self.route_ok
                if await self.inspect_route() and not previous:
                    self.wake.set()
            if self.valid() and (self.plan.get('mac_clash') or beat % 5 == 0):
                try:
                    _, writer = await asyncio.wait_for(asyncio.open_connection(LOCAL, self.plan['uplink']), 1)
                    writer.close()
                except (OSError, asyncio.TimeoutError):
                    self.invalidate()
            if self.opened and not self.valid():
                self.invalidate()
            await asyncio.sleep(1)

    async def pump(self, source, dest):
        while self.valid():
            data = await source.read(65536)
            if not data or not self.valid():
                return
            dest.write(data)
            await dest.drain()

    async def accept(self, reader, writer, *, pinned_client=False):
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
            if (not self.valid() or auth != ([] if pinned_client else [basic(self.plan['incoming'])])
                    or not any(host == d or host.endswith('.' + d) for d in DOMAINS)):
                writer.write(b'HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                await writer.drain()
                return
            await self.refresh(on_demand='path' not in self.plan, new_connection=True)
            if not self.valid():
                return
            if not self.active:
                self.wake.set()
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
                if 'path' in self.plan and self.valid():
                    self.invalidate()
                return
            if 'path' in self.plan:
                source = remote.get_extra_info('sockname')[1]
                if (not await asyncio.to_thread(exit_path.bound_flow,self.plan,source,host)
                        or not await self.inspect_route() or not self.valid()):
                    self.invalidate()
                    return
            writer.write(b'HTTP/1.1 200 Connection Established\r\n\r\n')
            await writer.drain()
            jobs = [asyncio.create_task(self.pump(reader, remote)), asyncio.create_task(self.pump(upstream, writer))]
            await asyncio.wait(jobs, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, UnicodeError):
            if 'path' in self.plan and current in self.active and not jobs:
                self.invalidate()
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
    names = {Path(app['path']).name.lower() for app in guard.plan['apps']}
    names.update(('claude','claude.exe'))
    if 'cli.js' in names:
        names.update(('node','node.exe'))
    for proc in ps.process_iter():
        if not guard.blocked:
            return
        try:
            if proc.name().lower() not in names:
                continue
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
        await asyncio.sleep(3)


async def serve(plan, ps=None):
    guard = Guard(plan)
    async with AsyncExitStack() as stack:
        for key in ('gate','web','mac_pin'):
            if key not in plan:
                continue
            async def handle(reader,writer,pinned=(key != 'gate')):
                await guard.accept(reader,writer,pinned_client=pinned)
            server = await asyncio.start_server(handle, LOCAL, plan[key], limit=8192)
            await stack.enter_async_context(server)
        jobs = [guard.monitor(), guard.check_expiry()]
        if plan.get('mac_clash'):
            jobs.append(mac_watch.Watch(mac_watch.MacProcesses(),guard,digest).run())
        elif ps:
            jobs.append(watch_processes(ps, guard))
        try:
            await asyncio.gather(*jobs)
        finally:
            for job in list(guard.active):
                job.cancel()


def run(c, args):
    if args.command == COMMANDS[0]:
        return prepare(c, args)
    if args.command == 'mac-pin-plan':
        return mac_pin.prepare(c, args)
    if args.command == 'mac-pin-check':
        return mac_pin.check(c, args)
    if args.command == 'exit-lock-service':
        return barrier.manage(c, args)
    plan = authorized(c, args)
    ps = None
    if plan['apps'] and not plan.get('mac_clash'):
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
    manifest = {'manifest_version': 3, 'name': 'Claude 固定出口保护', 'version': '1.1.0',
                'host_permissions': ['http://127.0.0.1/*'],
                'background': {'service_worker': 'check.js'},
                'content_scripts': [{'matches': hosts, 'js': ['gate.js'], 'css': ['gate.css'],
                                     'run_at': 'document_start'}],
                'web_accessible_resources': [{'resources': ['blocked.html'], 'matches': hosts}]}
    if plan.get('web'):
        manifest['permissions']=['proxy']
        manifest['name']='Claude 固定出口保护（仅限专用资料）'
    c.write_new(folder / 'manifest.json', c.encode(manifest))
    for name in ('check.js', 'gate.js', 'gate.css', 'blocked.html'):
        template = c.read_bytes(Path(__file__).with_name('exit_lock_' + name))
        if name=='check.js' and plan.get('web'):
            js=c.read_bytes(Path(__file__).with_name('exit_lock_proxy.js'))
            template=js.replace(b'__PAC__',json.dumps(barrier.pac(plan,DOMAINS)).encode())+b'\n'+template
        c.write_new(folder / name, template.replace(b'__PORT__', str(plan['gate']).encode())
                    .replace(b'__KEY__', plan['status'].encode()))
