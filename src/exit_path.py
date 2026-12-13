"""Mihomo read-only path verification. Never log controller replies or send API writes."""
import http.client
import json
import re
import secrets
import time
import ai_routing as ai
import claude_group
import unified_policy

LOCAL = '127.0.0.1'
DAILY = '🌍 日常上网【可切换】'
LIMIT = 4 * 1024 * 1024


def daily_selector(c, profile, group, chosen, daily):
    """Only retarget ordinary rules that the unified policy routed to the base group."""
    start = len(claude_group.guarded_rules(ai.catalog(c), 'yaml', group))
    rules = profile['rules']
    indices = [i for i in range(start,len(rules)) if ai.target(rules[i]) == group]
    if not indices:
        c.require(not daily, 'LOCK_DAILY_RULES_NOT_FOUND')
        return
    selectors = profile['proxy-groups']
    if daily:
        ai.label(c, daily)
        found = next((g for g in selectors if g['name'] == daily), {})
        c.require(daily not in (group, claude_group.name(group)) and found.get('type') == 'select'
                  and isinstance(found.get('proxies'),list) and found['proxies']
                  and all(isinstance(x,str) and x.upper() not in c.BUILTINS for x in found['proxies']),
                  'LOCK_REVIEW_DAILY_SELECTOR')
    else:
        nodes = [chosen] + [p['name'] for p in profile['proxies']
                            if p['name'] != chosen and p.get('type') in ai.TRANSPORTS
                            and p['name'].upper() not in c.BUILTINS]
        if len(nodes) == 1:
            return
        daily = DAILY
        c.require(not any(p['name'] == daily for p in profile['proxies'] + selectors),
                  'LOCK_DAILY_NAME_CONFLICT')
        selectors.append({'type':'select','name':daily,'proxies':nodes})
    for i in indices:
        rules[i] = unified_policy.replace_target(rules[i], daily)


def configure(c, cfg, plan, controller_port, gate, inbound):
    """Only an explicit approval can add an authenticated loopback controller."""
    existing = cfg.get('external-controller')
    if existing:
        m = re.fullmatch(r'127\.0\.0\.1:([0-9]{1,5})', str(existing))
        c.require(m and (controller_port is None or int(m[1]) == controller_port),
                  'LOCK_REQUIRE_LOCAL_CONTROLLER')
        controller_port = int(m[1])
    else:
        c.require(controller_port is not None, 'LOCK_LOCAL_CONTROLLER_OPT_IN_REQUIRED')
        c.require(not any(cfg.get(k) for k in ('external-controller-tls','external-controller-unix',
                  'external-controller-pipe','external-controller-cors','external-ui','external-ui-url')),
                  'LOCK_REVIEW_EXISTING_CONTROLLER')
        cfg['external-controller'] = LOCAL + ':' + str(controller_port)
        if not cfg.get('secret'):
            cfg['secret'] = secrets.token_hex(32)
    secret = cfg.get('secret')
    c.require(isinstance(secret,str) and re.fullmatch(r'[!-~]{16,256}',secret),
              'LOCK_AUTHENTICATED_CONTROLLER_REQUIRED')
    reserved = [plan[k] for k in ('mac_pin','web','gate','uplink') if k in plan]
    reserved += [cfg.get(k) for k in ('port','mixed-port','socks-port','redir-port','tproxy-port')]
    reserved += [item.get('port') for item in cfg['listeners']]
    c.require(type(controller_port) is int and 1024 <= controller_port <= 65535 and
              str(controller_port) not in set(map(str,reserved)), 'LOCK_CONTROLLER_PORT_CONFLICT')
    # Give every activation a unique rule marker and inlet. The marker is never requested.
    tag = secrets.token_hex(12)
    uplink = next(item for item in cfg['listeners'] if item['name'] == inbound)
    uplink['name'] = inbound + '-' + tag
    marker = tag + '.invalid'
    cfg['rules'].insert(0,'DOMAIN,'+marker+',REJECT')
    plan['path'] = {'port':controller_port,'secret':secret,'marker':marker,'gate':gate,
                    'inlet':uplink['name'],'node':uplink['proxy']}


def read(plan, resource):
    if resource not in ('/configs','/rules','/connections'):
        raise ValueError('unsupported read')
    pin = plan['path']
    conn = http.client.HTTPConnection(LOCAL, pin['port'], timeout=0.8)
    try:
        conn.request('GET', resource, headers={'Authorization':'Bearer '+pin['secret'],
                                              'Connection':'close','Accept-Encoding':'identity'})
        resp = conn.getresponse()
        if resp.status != 200:
            raise ValueError('controller unavailable')
        raw = resp.read(LIMIT+1)
        if len(raw) > LIMIT:
            raise ValueError('controller reply too large')
        return json.loads(raw)
    finally:
        conn.close()


def current(plan, domains):
    """Check the running rule mode AND ordered protected prefix, not the group UI."""
    try:
        pin = plan['path']
        if read(plan,'/configs').get('mode') != 'rule':
            return False
        expected = [('Domain',pin['marker'],'REJECT')]
        for host in domains:
            expected.extend([('AND','((DomainSuffix,'+host+') && (Network,udp))','REJECT'),
                             ('DomainSuffix',host,pin['gate']),('DomainSuffix',host,'REJECT')])
        rows = read(plan,'/rules')['rules']
        return all((r['type'],r['payload'],r['proxy']) == want
                   for r,want in zip(rows,expected)) and len(rows) >= len(expected)
    except (OSError, ValueError, KeyError, AttributeError, TypeError, http.client.HTTPException, RecursionError):
        return False


def bound_flow(plan, source, host):
    """A CONNECT reply alone is not evidence. Wait for this exact socket to be tracked."""
    pin = plan['path']
    until = time.monotonic()+1.5
    try:
        while True:
            flows = read(plan, '/connections')['connections'] or []
            for flow in flows:
                meta = flow['metadata']
                if (meta.get('sourceIP') != LOCAL or str(meta.get('sourcePort')) != str(source)
                        or str(meta.get('inboundPort')) != str(plan['uplink'])):
                    continue
                return (meta.get('network') == 'tcp' and meta.get('inboundName') == pin['inlet']
                        and meta.get('host','').lower().rstrip('.') == host
                        and str(meta.get('destinationPort')) == '443' and flow.get('chains') == [pin['node']])
            if time.monotonic() >= until:
                return False
            time.sleep(.045)
    except (OSError, ValueError, KeyError, AttributeError, TypeError, http.client.HTTPException, RecursionError):
        return False


def validate(c, plan, gate, inbound):
    pin = plan['path']
    c.require(pin['gate']==gate and re.fullmatch('[0-9a-f]{24}\\.invalid',pin['marker'])
              and pin['inlet']==inbound+'-'+pin['marker'].split('.')[0]
              and isinstance(pin['secret'],str) and re.fullmatch(r'[!-~]{16,256}',pin['secret']),
              'LOCK_INVALID_CONTROLLER_PIN')
    ai.label(c,pin['node'])
    ports = [pin['port']] + [plan[k] for k in ('gate','uplink','web','ordinary','mac_pin') if k in plan]
    c.require(all(type(p) is int and 1024 <= p <= 65535 for p in ports) and len(ports)==len(set(ports)),
              'LOCK_CONTROLLER_PORT_CONFLICT')
