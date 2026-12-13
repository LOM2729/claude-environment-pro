"""Offline application route pins. No PF, global proxy, hosts, login or MDM writes."""
import os
import re
from pathlib import Path

import exit_barrier

LISTENER = 'KIT-MAC-CLAUDE'
LOOPBACK = '127.0.0.1'
LOCAL_ONLY = 'localhost,127.0.0.1,::1'
SCHEMA = 'mac-claude-route/1'
PROXIES = ('HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY')


def register(sub):
    p = sub.add_parser('mac-pin-plan', help='Offline macOS app-specific routes, no system firewall')
    p.add_argument('--config', required=True)
    p.add_argument('--code-settings', required=True, help='Reviewed private copy of user settings.json, or empty JSON object')
    p.add_argument('--lock-plan', required=True, help='Existing exit-lock plan prepared with --mac-pin-port')
    p.add_argument('--lock-sha256', required=True)
    p.add_argument('--out', required=True)
    p = sub.add_parser('mac-pin-check', help='Compare read-back artifacts without opening apps or probing the network')
    p.add_argument('--plan', required=True)
    p.add_argument('--sha256', required=True)
    p.add_argument('--config', required=True)
    p.add_argument('--code-settings', required=True)


def add_listener(c, profile, port, outbound):
    c.require(type(port) is int and 1024 <= port <= 65535, 'MAC_PIN_PORT_INVALID')
    c.require(not profile.get('authentication'), 'MAC_PIN_AUTHENTICATED_CORE_REVIEW')
    for key in ('mixed-port', 'port', 'socks-port', 'redir-port', 'tproxy-port'):
        c.require(str(profile.get(key)) != str(port), 'MAC_PIN_PORT_CONFLICT')
    listeners = profile.setdefault('listeners', [])
    c.require(all(x.get('name') != LISTENER and str(x.get('port')) != str(port) for x in listeners),
              'MAC_PIN_LISTENER_CONFLICT')
    listeners.append({'name': LISTENER, 'type': 'http', 'listen': LOOPBACK,
                      'port': port, 'proxy': outbound})


def code_candidate(c, raw, endpoint):
    settings = c.load_json(raw)
    c.require(isinstance(settings, dict), 'MAC_PIN_INVALID_SETTINGS')
    env = settings.setdefault('env', {})
    c.require(isinstance(env, dict), 'MAC_PIN_INVALID_ENV')
    wanted = {k: (LOCAL_ONLY if k == 'NO_PROXY' else endpoint) for k in PROXIES}
    for key, value in env.items():
        upper = key.upper()
        if upper in wanted:
            c.require(key in (upper, upper.lower()) and value == wanted[upper], 'MAC_PIN_PROXY_CONFLICT')
        elif upper in ('ALL_PROXY', 'ANTHROPIC_BASE_URL', 'CLAUDE_CODE_USE_BEDROCK',
                       'CLAUDE_CODE_USE_VERTEX', 'CLAUDE_CODE_USE_FOUNDRY'):
            c.require(not value, 'MAC_PIN_CUSTOM_ROUTE_REVIEW')
    env.update(wanted)
    env.update({k.lower(): v for k, v in wanted.items()})
    return c.encode(settings)


def prepare(c, args):
    import exit_lock
    lock = exit_barrier.read_plan(c,args.lock_plan,args.lock_sha256)
    source = c.read_bytes(args.config)
    port = lock.get('mac_pin')
    c.require(type(port) is int and 1024 <= port <= 65535 and lock['candidate'] == c.sha(source),
              'MAC_PIN_LOCK_MISMATCH')
    cfg = c.parse_config(source,'json')
    expected = {'name': LISTENER, 'type': 'http', 'listen': LOOPBACK,
                'port': port, 'proxy': exit_lock.GATE}
    c.require([entry for entry in cfg['listeners'] if entry.get('port')==port]==[expected],
              'MAC_PIN_MISSING_BOUND_LISTENER')
    raw = c.read_bytes(args.code_settings)
    candidate = code_candidate(c,raw,'http://127.0.0.1:' + str(port))
    c.require(len(candidate) <= c.MAX_FILE, 'MAC_PIN_TOO_LARGE')
    plan = {'schema':SCHEMA, 'port':port, 'config':c.sha(source), 'before':c.sha(raw),
            'candidate':c.sha(candidate), 'lock':args.lock_sha256}
    out = Path(args.out)
    c.new_dir(out)
    c.write_new(out/'code-before.private',raw)
    c.write_new(out/'code-candidate.json',candidate)
    c.write_new(out/'mac-pin.json',c.encode(plan))
    return {'plan_sha256':c.sha(c.encode(plan)), 'port':port, 'installed':False,
            'network_requests':0, 'scope':'claude_code_user_settings', 'system_firewall':False,
            'status':'offline_candidate_only'}


def check(c, args):
    data = c.read_bytes(args.plan,32768)
    c.require(re.fullmatch('[0-9a-f]{64}',args.sha256) and c.sha(data)==args.sha256, 'MAC_PIN_PLAN_CHANGED')
    plan = c.load_json(data)
    c.require(plan['schema']==SCHEMA, 'MAC_PIN_INVALID_PLAN')
    ok = (c.sha(c.read_bytes(args.config)) == plan['config'] and
          c.sha(c.read_bytes(args.code_settings)) == plan['candidate'])
    conflict = any(k.upper() in (*PROXIES, 'ALL_PROXY', 'ANTHROPIC_BASE_URL','CLAUDE_CONFIG_DIR')
                   for k in os.environ)
    return {'files_match':ok, 'shell_override_review':conflict, 'scope':'claude_code_user_settings',
            'runtime_verified':False, 'system_firewall':False, 'network_requests':0,
            'exit_code':0 if ok and not conflict else 2}
