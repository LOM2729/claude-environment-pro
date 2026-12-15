"""Read-only deep hidden-trace audit and ban-cause triage. Zero network, zero writes."""
import ctypes
import json
import locale
import os
from pathlib import Path
import platform
import re
import stat
import subprocess
from urllib.parse import urlparse

import scoped_cleanup as cleanup
import windows_cleanup as windows

COMMANDS = ('deep-trace-scan', 'ban-triage')
MUTATING_COMMANDS = ()
SCHEMA = 'clearpath-deep-audit/1'
MAX_SCAN_ITEMS = 50000
MAX_SCAN_DEPTH = 32
MAX_JSON_READ = 2 * 1024 * 1024
UUID_JSONL = re.compile(r'^[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}\.jsonl$')
IDENTITY_FILE_RE = re.compile(r'^\.claude\.json(?:\.backup(?:\.\d+)?)?$')
BYHOST_PLIST_RE = re.compile(r'^com\.anthropic\.claudefordesktop\.[0-9A-Fa-f-]+\.plist$')

OFFICIAL_ANTHROPIC_HOSTS = frozenset((
    'api.anthropic.com',
    'claude.ai',
    'api.claude.ai',
    'claude.com',
    'platform.claude.com',
    'console.anthropic.com',
))

CLI_GROUPS = {
    'cache': ('cache', '.cache'),
    'login': ('.credentials.json',),
    'history': ('projects', 'history.jsonl', 'todos'),
    'session_data': ('sessions', 'tasks', 'session-env', 'file-history', 'child-logs'),
    'materials_cache': ('paste-cache', 'image-cache'),
    'work_materials_protected': ('uploads', 'plans'),
    'reports': ('usage-data', 'stats-cache.json', 'feedback-bundles'),
    'logs': ('debug',),
    'hidden_traces': ('statsig', 'backups', 'shell-snapshots', 'transcripts', 'telemetry'),
    'preserved_config': ('CLAUDE.md', 'settings.json', 'settings.local.json', 'skills', 'plugins', 'hooks', 'agents', 'agent-memory'),
}

RISKY_ENV_KEYS = (
    'ANTHROPIC_BASE_URL', 'ANTHROPIC_AUTH_TOKEN', 'ANTHROPIC_API_KEY',
    'CLAUDE_CODE_OAUTH_TOKEN', 'CLAUDE_CONFIG_DIR',
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
    'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'DISABLE_TELEMETRY',
    'DISABLE_ERROR_REPORTING', 'CLAUDE_CODE_ENABLE_TELEMETRY',
    'OTEL_EXPORTER_OTLP_ENDPOINT',
)

ALLOWED_DOH_MODES = frozenset(('off', 'automatic', 'secure'))
ALLOWED_WEBRTC_POLICIES = frozenset((
    'disable_non_proxied_udp',
    'default',
    'default_public_and_private_interfaces',
    'default_public_interface_only',
))
AUTO_GROUP_TYPES = frozenset(('url-test', 'fallback', 'load-balance'))
REJECT_ACTIONS = frozenset(('REJECT', 'REJECT-DROP', 'REJECT-NO-DROP'))
UNSAFE_BUILTINS = frozenset(('PASS', 'COMPATIBLE', 'GLOBAL'))
BROAD_SHADOW_KINDS = frozenset((
    'GEOIP', 'GEOSITE', 'RULE-SET', 'PROCESS-NAME', 'PROCESS-PATH',
    'DST-PORT', 'SRC-PORT', 'SRC-IP-CIDR', 'NETWORK', 'PROTOCOL',
    'DOMAIN-REGEX', 'IP-ASN', 'IN-TYPE', 'IN-NAME', 'IN-USER', 'IN-PORT',
    'UID', 'SUB-RULE', 'AND', 'OR', 'NOT',
))
CRITICAL_AUDIT_HOSTS = (
    ('claude.ai', 'claude_ai'),
    ('api.claude.ai', 'claude_ai_subdomain'),
    ('anthropic.com', 'anthropic_com'),
    ('api.anthropic.com', 'anthropic_com_subdomain'),
    ('js.stripe.com', 'stripe_js'),
    ('api.stripe.com', 'stripe_api'),
    ('m.stripe.network', 'stripe_radar_m_stripe_network'),
    ('m.stripe.com', 'stripe_radar_m_stripe_com'),
    ('q.stripe.com', 'stripe_radar_q_stripe_com'),
    ('r.stripe.com', 'stripe_radar_r_stripe_com'),
    ('b.stripecdn.com', 'stripe_cdn_b_stripecdn'),
    ('api.statsig.com', 'statsig_api'),
    ('events.statsigapi.net', 'statsig_events'),
    ('withpersona.com', 'persona_kyc_root'),
    ('inquiry.withpersona.com', 'persona_kyc_inquiry'),
    ('api.withpersona.com', 'persona_kyc_api'),
)


def register_commands(sub):
    p = sub.add_parser('deep-trace-scan', help='Read-only scan of standard and hidden Claude traces (no content read)')
    p.add_argument('--config-dir', help='Optional explicit CLI config root; defaults to CLAUDE_CONFIG_DIR or ~/.claude')
    p.add_argument('--target-alias', default='local')
    p.add_argument('--out', help='Optional new private directory to save full audit receipt')
    p = sub.add_parser('ban-triage', help='Read-only 6-dimension ban root-cause triage (offline, no network)')
    p.add_argument('--config-dir', help='Optional explicit CLI config root')
    p.add_argument('--config', help='Optional exported Mihomo/Shadowrocket proxy config for routing gap checks')
    p.add_argument('--format', choices=('yaml', 'json', 'shadowrocket'))
    p.add_argument('--browser-preferences', help='Optional Chrome/Edge Preferences file for DoH/WebRTC check')
    p.add_argument('--target-alias', default='local')
    p.add_argument('--out', help='Optional new private directory to save triage receipt')


def _blocked(st):
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & 0x400)


def _inspect_safe(path):
    p = Path(path)
    if not p.is_absolute() or '..' in p.parts or str(p).startswith(('//', '\\\\')):
        raise ValueError('unsafe_path')
    for ancestor in (*reversed(p.parents), p):
        st = ancestor.lstat()
        if _blocked(st):
            raise ValueError('link_or_reparse')
    return st


def _parse_bool_flag(value):
    """Strictly parse toggle values: 'false'/'0'/'off'/'no'/'' are ALWAYS False."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value == 1
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes', 'on')
    return False


def _is_official_anthropic_url(value):
    if not isinstance(value, str):
        return False
    text = value.strip()
    if not text:
        return False
    try:
        parsed = urlparse(text)
        port = parsed.port
    except ValueError:
        return False
    host = (parsed.hostname or '').lower().rstrip('.')
    return (
        parsed.scheme.lower() == 'https'
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
        and host in OFFICIAL_ANTHROPIC_HOSTS
    )


def _measure(path):
    total = 0
    items = 0

    def walk(node, depth, device):
        nonlocal total, items
        if items >= MAX_SCAN_ITEMS or depth > MAX_SCAN_DEPTH:
            raise OverflowError('scan_limit')
        st = node.lstat()
        if _blocked(st) or st.st_dev != device or node.name.casefold() in ('.git', '.agents', '.codex'):
            raise ValueError('protected_or_boundary')
        items += 1
        if stat.S_ISDIR(st.st_mode):
            for child in node.iterdir():
                walk(child, depth + 1, device)
        elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
            total += st.st_size
        else:
            raise ValueError('special_file')

    try:
        try:
            root_st = _inspect_safe(path)
        except FileNotFoundError:
            return {'status': 'absent'}
        walk(Path(path), 0, root_st.st_dev)
    except (OSError, ValueError, OverflowError):
        return {'status': 'unverified_check_permissions_or_limits'}
    return {
        'status': 'present',
        'items': items,
        'bytes': total,
        'exceeds_single_batch': items > cleanup.MAX_ITEMS or total > cleanup.MAX_BYTES,
    }


def _read_json_metadata_only(path):
    """Read bounded JSON strictly to inspect key names/presence; never return secret values."""
    try:
        st = _inspect_safe(path)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size > MAX_JSON_READ:
            return None, 'unreadable_size_or_type'
        fd = os.open(str(path), os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
        with os.fdopen(fd, 'rb') as stream:
            raw = stream.read(MAX_JSON_READ + 1)
        if len(raw) > MAX_JSON_READ:
            return None, 'too_large'
        data = json.loads(raw.decode('utf-8-sig'))
        if not isinstance(data, dict):
            return None, 'non_object_json'
        return data, 'parsed'
    except FileNotFoundError:
        return None, 'absent'
    except (OSError, ValueError, UnicodeError, RecursionError):
        return None, 'parse_or_permission_error'


def _scan_identity_files(home):
    """Inspect only standard ~/.claude.json and numeric backups; never echo custom filenames."""
    entries = []
    backup_idx = 0
    try:
        for child in sorted(home.iterdir(), key=lambda x: x.name):
            if not IDENTITY_FILE_RE.match(child.name):
                continue
            if child.name == '.claude.json':
                slot = 'primary_claude_json'
            else:
                backup_idx += 1
                slot = f'backup_claude_json_{backup_idx}'
            try:
                st = child.lstat()
            except OSError:
                continue
            if _blocked(st) or not stat.S_ISREG(st.st_mode):
                entries.append({'slot': slot, 'status': 'link_or_special'})
                continue
            row = {'slot': slot, 'status': 'present', 'bytes': st.st_size}
            data, status = _read_json_metadata_only(child)
            row['parse_status'] = status
            if isinstance(data, dict):
                oauth = data.get('oauthAccount')
                oauth_dict = oauth if isinstance(oauth, dict) else {}
                projects = data.get('projects')
                mcp = data.get('mcpServers')
                project_mcp_count = 0
                if isinstance(projects, dict):
                    for pval in projects.values():
                        if isinstance(pval, dict):
                            pm = pval.get('mcpServers')
                            if isinstance(pm, dict):
                                project_mcp_count += len(pm)
                            em = pval.get('enabledMcpjsonServers')
                            if isinstance(em, list):
                                project_mcp_count += len(em)
                gb = data.get('cachedGrowthBookFeatures')
                sg = data.get('cachedStatsigGates')
                row['clues'] = {
                    'has_user_id': bool(data.get('userID')),
                    'has_machine_id': bool(data.get('machineID')),
                    'has_oauth_account': bool(oauth),
                    'has_oauth_account_uuid': bool(oauth_dict.get('accountUuid')),
                    'has_oauth_org_uuid': bool(oauth_dict.get('organizationUuid')),
                    'has_statsig_or_growthbook': bool(sg or gb or data.get('statsig')),
                    'growthbook_flag_count': len(gb) if isinstance(gb, dict) else 0,
                    'project_entry_count': len(projects) if isinstance(projects, dict) else 0,
                    'mcp_server_count': len(mcp) if isinstance(mcp, dict) else 0,
                    'project_mcp_server_count': project_mcp_count,
                    'has_any_mcp': cleanup._identity_has_mcp(data),
                    'has_first_start_time': bool(data.get('firstStartTime')),
                }
            entries.append(row)
    except OSError:
        return {'status': 'home_unreadable', 'files': []}
    return {'status': 'scanned', 'file_count': len(entries), 'files': entries}


def _scan_projects_buckets(projects_dir):
    try:
        st = _inspect_safe(projects_dir)
        if not stat.S_ISDIR(st.st_mode):
            return {'status': 'absent', 'bucket_count': 0, 'over_budget_buckets': 0}
    except (FileNotFoundError, OSError, ValueError):
        return {'status': 'absent', 'bucket_count': 0, 'over_budget_buckets': 0}
    buckets = 0
    recognised = 0
    over_budget = 0
    try:
        for child in projects_dir.iterdir():
            cst = child.lstat()
            if _blocked(cst) or not stat.S_ISDIR(cst.st_mode) or child.name.startswith('.'):
                continue
            buckets += 1
            has_uuid = False
            try:
                for idx, sub in enumerate(child.iterdir()):
                    if idx >= cleanup.MAX_ITEMS:
                        break
                    if UUID_JSONL.match(sub.name) and stat.S_ISREG(sub.lstat().st_mode):
                        has_uuid = True
                        break
            except OSError:
                continue
            if has_uuid:
                recognised += 1
            m = _measure(child)
            if m.get('exceeds_single_batch'):
                over_budget += 1
    except OSError:
        return {'status': 'unreadable', 'bucket_count': buckets, 'over_budget_buckets': over_budget}
    return {
        'status': 'present',
        'bucket_count': buckets,
        'recognised_session_buckets': recognised,
        'over_budget_buckets': over_budget,
    }


def _scan_settings_clues(cfg_root):
    result = {}
    raw_envs = {}
    for fname in ('settings.json', 'settings.local.json'):
        data, status = _read_json_metadata_only(cfg_root / fname)
        entry = {'parse_status': status}
        if isinstance(data, dict):
            env = data.get('env') if isinstance(data.get('env'), dict) else {}
            raw_envs[fname] = env
            hooks = data.get('hooks')
            plugins = data.get('enabledPlugins')
            base_url = env.get('ANTHROPIC_BASE_URL')
            known_env = sorted(k for k in env if k in RISKY_ENV_KEYS)
            other_env_count = sum(
                1 for k in env
                if k not in RISKY_ENV_KEYS
                and any(tag in k.upper() for tag in ('ANTHROPIC', 'CLAUDE', 'PROXY', 'OTEL', 'STATSIG'))
            )
            entry['clues'] = {
                'has_auto_memory_directory': 'autoMemoryDirectory' in data,
                'has_api_key_helper': bool(data.get('apiKeyHelper')),
                'has_status_line': bool(data.get('statusLine')),
                'hook_event_count': len(hooks) if isinstance(hooks, dict) else 0,
                'enabled_plugin_count': len(plugins) if isinstance(plugins, dict) else 0,
                'known_env_keys_present': known_env,
                'other_matching_env_key_count': other_env_count,
                'has_anthropic_base_url': bool(base_url),
                'has_non_official_base_url': bool(base_url) and not _is_official_anthropic_url(base_url),
                'nonessential_traffic_disabled': _parse_bool_flag(env.get('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC')),
                'telemetry_disabled': _parse_bool_flag(env.get('DISABLE_TELEMETRY')),
                'proxy_env_configured': any(isinstance(env.get(k), str) and bool(env.get(k).strip()) for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy')),
            }
        result[fname] = entry
    return result, raw_envs


def _effective_env_value(key, proc_env, raw_envs):
    """Precedence: process env > settings.local.json > settings.json."""
    if key in proc_env:
        return proc_env.get(key)
    for fname in ('settings.local.json', 'settings.json'):
        env = raw_envs.get(fname, {})
        if key in env:
            return env.get(key)
    return None


def _count_windows_credentials_api():
    """Locale-independent Windows Credential Manager scan via CredEnumerateW (TargetName only)."""
    from ctypes import wintypes as w

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ('Flags', w.DWORD),
            ('Type', w.DWORD),
            ('TargetName', w.LPWSTR),
            ('Comment', w.LPWSTR),
            ('LastWritten', w.FILETIME),
            ('CredentialBlobSize', w.DWORD),
            ('CredentialBlob', ctypes.c_void_p),
            ('Persist', w.DWORD),
            ('AttributeCount', w.DWORD),
            ('Attributes', ctypes.c_void_p),
            ('TargetAlias', w.LPWSTR),
            ('UserName', w.LPWSTR),
        ]

    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    advapi.CredEnumerateW.argtypes = [w.LPCWSTR, w.DWORD, ctypes.POINTER(w.DWORD), ctypes.POINTER(ctypes.POINTER(ctypes.POINTER(CREDENTIALW)))]
    advapi.CredEnumerateW.restype = w.BOOL
    advapi.CredFree.argtypes = [ctypes.c_void_p]
    advapi.CredFree.restype = None

    count = w.DWORD(0)
    creds = ctypes.POINTER(ctypes.POINTER(CREDENTIALW))()
    if not advapi.CredEnumerateW(None, 0, ctypes.byref(count), ctypes.byref(creds)):
        if ctypes.get_last_error() == 1168:  # ERROR_NOT_FOUND
            return 0
        raise OSError('cred_enumerate_failed')
    try:
        matches = 0
        for i in range(count.value):
            target = creds[i].contents.TargetName or ''
            low = target.lower()
            if 'claude' in low or 'anthropic' in low:
                matches += 1
        return matches
    finally:
        advapi.CredFree(creds)


def _count_cmdkey_targets(text):
    """Parse cmdkey /list output across English, Chinese, Japanese, German, French locales."""
    target_prefixes = ('target:', '目标:', '目标：', '目標:', '目標：', 'ターゲット:', 'ziel:', 'cible:')
    matches = 0
    for raw_line in text.splitlines():
        line = raw_line.strip()
        low = line.lower()
        if any(low.startswith(prefix) for prefix in target_prefixes):
            if 'claude' in low or 'anthropic' in low:
                matches += 1
    return matches


def _scan_os_credentials(system_name):
    """Existence-only probe of OS credential stores; NEVER reads or prints secret values."""
    if system_name == 'Darwin':
        found = {}
        for service in ('Claude Code-credentials', 'Claude Safe Storage'):
            try:
                done = subprocess.run(
                    ['/usr/bin/security', 'find-generic-password', '-s', service],
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=4, check=False, shell=False,
                )
                found[service] = 'present' if done.returncode == 0 else ('absent' if done.returncode == 44 else 'check_manually')
            except (OSError, subprocess.SubprocessError):
                found[service] = 'unavailable'
        return {'platform': 'macos_keychain', 'entries': found, 'secret_values_read': False}
    if system_name == 'Windows':
        if os.name == 'nt':
            try:
                matches = _count_windows_credentials_api()
                return {'platform': 'windows_credential_manager', 'method': 'CredEnumerateW', 'matching_entry_count': matches, 'secret_values_read': False}
            except Exception:
                pass
        try:
            done = subprocess.run(
                ['cmdkey', '/list'],
                stdin=subprocess.DEVNULL, capture_output=True, timeout=5, check=False, shell=False,
            )
            if done.returncode != 0:
                return {'platform': 'windows_credential_manager', 'status': 'unavailable', 'secret_values_read': False}
            enc = locale.getpreferredencoding(False) or 'utf-8'
            try:
                text = done.stdout.decode(enc)
            except UnicodeDecodeError:
                text = done.stdout.decode('utf-8', 'replace')
            matches = _count_cmdkey_targets(text)
            return {'platform': 'windows_credential_manager', 'method': 'cmdkey_localized', 'matching_entry_count': matches, 'secret_values_read': False}
        except (OSError, subprocess.SubprocessError):
            return {'platform': 'windows_credential_manager', 'status': 'unavailable', 'secret_values_read': False}
    return {'platform': 'other', 'status': 'manual_check_required', 'secret_values_read': False}


def _scan_ide_storage(home, system_name, env):
    results = {}
    if system_name == 'Darwin':
        base = home / 'Library' / 'Application Support'
        for app in cleanup.IDE_APP_DIRS:
            results[app] = _measure(base / app / 'User' / 'globalStorage' / 'anthropic.claude-code')
    elif system_name == 'Windows':
        roaming = Path(env['APPDATA']) if env.get('APPDATA') else home / 'AppData' / 'Roaming'
        for app in cleanup.IDE_APP_DIRS:
            results[app] = _measure(roaming / app / 'User' / 'globalStorage' / 'anthropic.claude-code')
    else:
        for app in cleanup.IDE_APP_DIRS:
            results[app] = _measure(home / '.config' / app / 'User' / 'globalStorage' / 'anthropic.claude-code')
    results['vscode-server'] = _measure(home / '.vscode-server' / 'data' / 'User' / 'globalStorage' / 'anthropic.claude-code')
    return results


def _scan_desktop_and_extras(home, system_name, env):
    desktop = {}
    extras = {}
    if system_name == 'Darwin':
        lib = home / 'Library'
        for folder in ('Claude', 'Claude-3p', 'claude-code-desktop', 'com.anthropic.claudefordesktop', 'Anthropic'):
            desktop[folder] = _measure(lib / 'Application Support' / folder)
        extras['plist'] = _measure(lib / 'Preferences' / 'com.anthropic.claudefordesktop.plist')
        byhost_dir = lib / 'Preferences' / 'ByHost'
        byhost_count = 0
        if byhost_dir.is_dir():
            try:
                byhost_count = sum(1 for f in byhost_dir.iterdir() if BYHOST_PLIST_RE.match(f.name))
            except OSError:
                byhost_count = -1
        extras['byhost_plist_count'] = byhost_count
        extras['caches'] = _measure(lib / 'Caches' / 'com.anthropic.claudefordesktop')
        extras['shipit_cache'] = _measure(lib / 'Caches' / 'com.anthropic.claudefordesktop.ShipIt')
        extras['logs'] = _measure(lib / 'Logs' / 'Claude')
        extras['webkit'] = _measure(lib / 'WebKit' / 'com.anthropic.claudefordesktop')
        extras['http_storages'] = _measure(lib / 'HTTPStorages' / 'com.anthropic.claudefordesktop')
        extras['saved_state'] = _measure(lib / 'Saved Application State' / 'com.anthropic.claudefordesktop.savedState')
        extras['cowork_launch_daemon'] = {'status': 'present' if Path('/Library/LaunchDaemons/com.anthropic.cowork.vmservice.plist').exists() else 'absent'}
        extras['tmp_claude'] = _measure(Path('/private/tmp') / ('claude-' + str(os.getuid())))
        extras['config_claude_code'] = _measure(home / '.config' / 'claude-code')
        extras['cache_cli_nodejs'] = _measure(home / '.cache' / 'claude-cli-nodejs')
        extras['local_share_claude'] = _measure(home / '.local' / 'share' / 'claude')
        extras['local_state_claude'] = _measure(home / '.local' / 'state' / 'claude')
    elif system_name == 'Windows':
        roaming = Path(env['APPDATA']) if env.get('APPDATA') else home / 'AppData' / 'Roaming'
        local = Path(env['LOCALAPPDATA']) if env.get('LOCALAPPDATA') else home / 'AppData' / 'Local'
        desktop['roaming_claude'] = _measure(roaming / 'Claude')
        desktop['local_claude'] = _measure(local / 'Claude')
        desktop['local_claude_data'] = _measure(local / 'Claude-Data' / 'claude_pzs8sxrjxfjjc')
        desktop['msix_claude'] = _measure(local / 'Packages' / 'Claude_pzs8sxrjxfjjc' / 'LocalCache' / 'Roaming' / 'Claude')
        extras['config_claude_code'] = _measure(home / '.config' / 'claude-code')
        if env.get('TEMP'):
            extras['tmp_claude'] = _measure(Path(env['TEMP']) / 'claude')
    else:
        extras['config_claude_code'] = _measure(home / '.config' / 'claude-code')
        extras['cache_cli_nodejs'] = _measure(home / '.cache' / 'claude-cli-nodejs')
        extras['local_share_claude'] = _measure(home / '.local' / 'share' / 'claude')
        extras['local_state_claude'] = _measure(home / '.local' / 'state' / 'claude')
        extras['tmp_claude'] = _measure(Path('/tmp') / ('claude-' + str(os.getuid())))
    return desktop, extras


def scan_traces(c, config_dir=None, target_alias='local', output=None, *, home_override=None, env_override=None, platform_override=None, probe_credentials=True):
    cleanup._alias(c, target_alias)
    env = env_override if env_override is not None else os.environ
    system_name = platform_override or platform.system()
    if home_override is not None:
        home = Path(home_override).absolute()
    elif os.name == 'nt':
        home = windows.known_folder(c, 'profile')
    else:
        home = Path.home()
    if config_dir:
        cfg_root = Path(config_dir).expanduser().absolute()
    elif env.get('CLAUDE_CONFIG_DIR'):
        cfg_root = Path(env['CLAUDE_CONFIG_DIR']).expanduser().absolute()
    else:
        cfg_root = home / '.claude'
    c.require(cfg_root.is_absolute() and '..' not in cfg_root.parts and cfg_root != home, 'AUDIT_CONFIG_ROOT_INVALID')

    cli_categories = {}
    for group_name, entries in CLI_GROUPS.items():
        cli_categories[group_name] = {name: _measure(cfg_root / name) for name in entries}

    projects_info = _scan_projects_buckets(cfg_root / 'projects')
    settings_clues, raw_envs = _scan_settings_clues(cfg_root)
    identity_files = _scan_identity_files(home)
    desktop, extras = _scan_desktop_and_extras(home, system_name, env)
    ide_storage = _scan_ide_storage(home, system_name, env)
    os_credentials = _scan_os_credentials(system_name) if probe_credentials else {'status': 'skipped_in_fixture', 'secret_values_read': False}
    process_env_keys = sorted(k for k in env if k in RISKY_ENV_KEYS)
    process_base_url = env.get('ANTHROPIC_BASE_URL')
    process_non_official_base_url = bool(process_base_url) and not _is_official_anthropic_url(process_base_url)

    effective_flags = {
        'nonessential_traffic_disabled': _parse_bool_flag(_effective_env_value('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', env, raw_envs)),
        'telemetry_disabled': _parse_bool_flag(_effective_env_value('DISABLE_TELEMETRY', env, raw_envs)),
        'proxy_env_configured': any(
            isinstance(_effective_env_value(k, env, raw_envs), str) and bool(_effective_env_value(k, env, raw_envs).strip())
            for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy')
        ),
    }

    hidden_flags = []
    for f in identity_files.get('files', []):
        clues = f.get('clues', {})
        if clues.get('has_user_id') or clues.get('has_machine_id') or clues.get('has_oauth_account'):
            hidden_flags.append(f"identity_file:{f['slot']}")
    if cli_categories['hidden_traces']['statsig'].get('status') == 'present':
        hidden_flags.append('cli_hidden:statsig')
    if cli_categories['hidden_traces']['backups'].get('status') == 'present':
        hidden_flags.append('cli_hidden:backups')
    if cli_categories['hidden_traces']['shell-snapshots'].get('status') == 'present':
        hidden_flags.append('cli_hidden:shell-snapshots')
    if extras.get('config_claude_code', {}).get('status') == 'present':
        hidden_flags.append('extra_cli:config_claude_code')
    if extras.get('cache_cli_nodejs', {}).get('status') == 'present':
        hidden_flags.append('extra_cli:cache_cli_nodejs')
    if extras.get('byhost_plist_count', 0) > 0:
        hidden_flags.append('macos_desktop:ByHost_plist')
    if extras.get('cowork_launch_daemon', {}).get('status') == 'present':
        hidden_flags.append('macos_desktop:cowork_vmservice_daemon')
    for app, state in ide_storage.items():
        if state.get('status') == 'present':
            hidden_flags.append(f'ide_extension:{app}')
    if isinstance(os_credentials.get('entries'), dict):
        for svc, st in os_credentials['entries'].items():
            if st == 'present':
                hidden_flags.append(f'keychain:{svc}')
    elif os_credentials.get('matching_entry_count', 0) > 0:
        hidden_flags.append('windows_credential_manager:claude_or_anthropic')

    mcp_in_identity = any(f.get('clues', {}).get('has_any_mcp') for f in identity_files.get('files', []))

    report = {
        'schema': SCHEMA,
        'kind': 'deep-trace-scan',
        'created_at': c.now(),
        'target_alias': target_alias,
        'platform': system_name,
        'cli_root_exists': cfg_root.is_dir(),
        'cli_categories': cli_categories,
        'projects_buckets': projects_info,
        'settings_clues': settings_clues,
        'effective_env_flags': effective_flags,
        'identity_files': identity_files,
        'identity_contains_mcp_servers': mcp_in_identity,
        'desktop_roots': desktop,
        'hidden_extras': extras,
        'ide_claude_storage': ide_storage,
        'os_credentials': os_credentials,
        'process_env_keys_present': process_env_keys,
        'process_has_non_official_base_url': process_non_official_base_url,
        'hidden_risk_flags': hidden_flags,
        'cleanup_tiers': {
            'tier_1_cache_only': ['cli-cache', 'desktop-cache'],
            'tier_2_history_and_cache': [
                'cli-cache', 'cli-materials (paste-cache/image-cache only)',
                'cli-history (verified UUID project buckets only, or cli-project-history per bucket)',
                'cli-session', 'cli-reports', 'cli-logs', 'desktop-cache', 'desktop-history',
            ],
            'tier_3_full_account_switch': [
                'all tier_2', 'cli-login', 'cli-traces',
                'cli-identity (hard-blocked if top-level or project-level mcpServers present unless configuration opt-in)',
                'cli-extra-traces', 'desktop-extras', 'ide-claude-storage',
                'OS Keychain/Credential Manager (manual confirm)',
                'New clean Chrome Profile (avoid old stripe.com/IndexedDB)',
            ],
            'preserved_by_default': ['CLAUDE.md', 'skills', 'agents', 'top-level & project-level mcpServers', 'cli-work-materials (plans/uploads)', 'desktop-persistent', 'project source code & .git'],
        },
        'secret_values_read': False,
        'chat_content_read': False,
        'system_changes_performed': False,
        'target_data_changed': False,
        'network_requests': 0,
    }
    if output:
        folder = cleanup._private_dir(c, output, create=True)
        pin = cleanup._write(c, folder / 'deep-trace-scan.private.json', report)
        return {
            'status': 'deep_trace_scan_written',
            'exit_code': 0,
            'scan_sha256': pin,
            'hidden_risk_count': len(hidden_flags),
            'hidden_risk_flags': hidden_flags,
            'identity_contains_mcp_servers': mcp_in_identity,
            'projects_buckets': projects_info,
            'process_env_keys_present': process_env_keys,
            'system_changes_performed': False,
            'network_requests': 0,
        }
    return {
        'status': 'deep_trace_scanned',
        'exit_code': 0,
        'hidden_risk_count': len(hidden_flags),
        'hidden_risk_flags': hidden_flags,
        'report': report,
        'system_changes_performed': False,
        'network_requests': 0,
    }


def _host_matches_rule(kind, pattern, host):
    kind = kind.upper()
    pattern = pattern.lower().rstrip('.')
    host = host.lower().rstrip('.')
    if kind == 'DOMAIN':
        return host == pattern
    if kind == 'DOMAIN-SUFFIX':
        return host == pattern or host.endswith('.' + pattern)
    if kind == 'DOMAIN-KEYWORD':
        return bool(pattern) and pattern in host
    return False


def _parse_rule_entry(raw_rule):
    """Parse Mihomo or Shadowrocket rule line into structured fields."""
    text = str(raw_rule).strip()
    if not text:
        return None
    upper = text.upper()
    if upper.startswith(('AND,', 'OR,', 'NOT,')):
        m = re.match(
            r'^AND,\s*\(\(\s*(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD)\s*,\s*([^,)\s]+)\s*\)\s*,\s*\(\s*(?:NETWORK|PROTOCOL)\s*,\s*UDP\s*\)\)\s*,\s*([^,\s]+)',
            text,
            re.I,
        )
        if m:
            return {'kind': m.group(1).upper(), 'value': m.group(2).strip().lower(), 'action': m.group(3).strip().upper(), 'udp_only': True}
        m2 = re.match(
            r'^AND,\s*\(\(\s*(?:NETWORK|PROTOCOL)\s*,\s*UDP\s*\)\s*,\s*\(\s*(DOMAIN|DOMAIN-SUFFIX|DOMAIN-KEYWORD)\s*,\s*([^,)\s]+)\s*\)\)\s*,\s*([^,\s]+)',
            text,
            re.I,
        )
        if m2:
            return {'kind': m2.group(1).upper(), 'value': m2.group(2).strip().lower(), 'action': m2.group(3).strip().upper(), 'udp_only': True}
        # Any other logical rule (e.g. AND/OR/NOT matching TCP or broad predicates)
        logic_kind = text.split(',', 1)[0].strip().upper()
        tail_act = text.rsplit(',', 1)[-1].strip()
        is_udp_only = bool(re.search(r'\(\s*(?:NETWORK|PROTOCOL)\s*,\s*UDP\s*\)', text, re.I)) and logic_kind == 'AND'
        return {'kind': logic_kind, 'value': '', 'action': tail_act, 'udp_only': is_udp_only}
    parts = [p.strip() for p in text.split(',')]
    if len(parts) < 2:
        return None
    kind = parts[0].upper()
    if kind in ('MATCH', 'FINAL'):
        return {'kind': kind, 'value': '', 'action': parts[1], 'udp_only': False}
    if len(parts) < 3:
        return None
    action = parts[-2] if parts[-1].lower() == 'no-resolve' and len(parts) >= 4 else parts[-1]
    is_udp_only = kind in ('NETWORK', 'PROTOCOL') and parts[1].lower() == 'udp'
    return {'kind': kind, 'value': parts[1].lower(), 'action': action, 'udp_only': is_udp_only}


def _build_proxy_and_group_maps(obj, actual_fmt):
    proxies = {}
    groups = {}
    if actual_fmt == 'shadowrocket':
        for entry in obj.get('proxy', []):
            if '=' not in str(entry):
                continue
            name, rhs = str(entry).split('=', 1)
            ptype = rhs.split(',', 1)[0].strip().lower()
            proxies[name.strip()] = {'type': ptype}
        for entry in obj.get('proxy group', []):
            if '=' not in str(entry):
                continue
            name, rhs = str(entry).split('=', 1)
            fields = [x.strip() for x in rhs.split(',') if '=' not in x]
            if not fields:
                continue
            gtype = fields[0].lower()
            members = fields[1:]
            groups[name.strip()] = {'type': gtype, 'proxies': members, 'disable_udp': False, 'has_dynamic_use': False}
    else:
        for p in obj.get('proxies', []):
            if not isinstance(p, dict) or not isinstance(p.get('name'), str):
                continue
            ptype = str(p.get('type', '')).lower()
            uses_tls = (ptype == 'trojan') or (p.get('tls') is True) or (ptype == 'vless' and p.get('tls') is not False)
            has_fp = isinstance(p.get('client-fingerprint'), str) and bool(p.get('client-fingerprint').strip())
            proxies[p['name']] = {'type': ptype, 'uses_tls': uses_tls, 'has_client_fingerprint': has_fp}
        for g in obj.get('proxy-groups', []):
            if not isinstance(g, dict) or not isinstance(g.get('name'), str):
                continue
            members = g.get('proxies', [])
            if not isinstance(members, list):
                members = []
            groups[g['name']] = {
                'type': str(g.get('type', 'select')).lower(),
                'proxies': [str(x) for x in members],
                'disable_udp': g.get('disable-udp') is True,
                'has_dynamic_use': bool(g.get('use') or g.get('include-all') or g.get('include-all-proxies') or g.get('include-all-providers')),
            }
    return proxies, groups


def _resolve_target(proxies, groups, name, seen=None):
    """Resolve target proxy/group transitively to concrete nodes and safety traits."""
    seen = seen or set()
    up = name.upper()
    if up == 'DIRECT':
        return {'resolved_nodes': set(), 'contains_direct': True, 'contains_reject': False,
                'auto_switches': False, 'disable_udp': False, 'cyclic': False, 'unresolved': False, 'direct_or_reject_proxy': False}
    if up in REJECT_ACTIONS:
        return {'resolved_nodes': set(), 'contains_direct': False, 'contains_reject': True,
                'auto_switches': False, 'disable_udp': False, 'cyclic': False, 'unresolved': False, 'direct_or_reject_proxy': False}
    if up in UNSAFE_BUILTINS:
        return {'resolved_nodes': set(), 'contains_direct': False, 'contains_reject': False,
                'auto_switches': False, 'disable_udp': False, 'cyclic': False, 'unresolved': True, 'direct_or_reject_proxy': False}
    if name in proxies:
        ptype = proxies[name]['type']
        return {'resolved_nodes': {name}, 'contains_direct': ptype == 'direct', 'contains_reject': ptype in ('reject', 'reject-drop'),
                'auto_switches': False, 'disable_udp': False, 'cyclic': False, 'unresolved': False,
                'direct_or_reject_proxy': ptype in ('direct', 'reject', 'reject-drop')}
    if name not in groups:
        return {'resolved_nodes': set(), 'contains_direct': False, 'contains_reject': False,
                'auto_switches': False, 'disable_udp': False, 'cyclic': False, 'unresolved': True, 'direct_or_reject_proxy': False}
    if name in seen:
        return {'resolved_nodes': set(), 'contains_direct': False, 'contains_reject': False,
                'auto_switches': False, 'disable_udp': False, 'cyclic': True, 'unresolved': False, 'direct_or_reject_proxy': False}
    g = groups[name]
    agg = {
        'resolved_nodes': set(),
        'contains_direct': False,
        'contains_reject': False,
        'auto_switches': g['type'] in AUTO_GROUP_TYPES or g['has_dynamic_use'],
        'disable_udp': bool(g['disable_udp']),
        'cyclic': False,
        'unresolved': len(g['proxies']) == 0 and not g['has_dynamic_use'],
        'direct_or_reject_proxy': False,
    }
    for member in g['proxies']:
        sub = _resolve_target(proxies, groups, member, seen | {name})
        agg['resolved_nodes'] |= sub['resolved_nodes']
        agg['contains_direct'] = agg['contains_direct'] or sub['contains_direct']
        agg['contains_reject'] = agg['contains_reject'] or sub['contains_reject']
        agg['auto_switches'] = agg['auto_switches'] or sub['auto_switches']
        agg['cyclic'] = agg['cyclic'] or sub['cyclic']
        agg['unresolved'] = agg['unresolved'] or sub['unresolved']
        agg['direct_or_reject_proxy'] = agg['direct_or_reject_proxy'] or sub['direct_or_reject_proxy']
    return agg


def _check_proxy_config_gaps(c, config_path, fmt):
    """Strict offline static audit of routing blind spots; fail closed, never echo custom names."""
    try:
        actual_fmt = c.config_format(config_path, fmt or 'auto')
        raw = c.read_bytes(config_path)
        obj = c.parse_config(raw, actual_fmt)
    except Exception as exc:
        code = str(exc) if isinstance(exc, c.SetupError) else 'parse_failed'
        return {'status': 'config_unreadable', 'reason': code, 'gap_count': 1, 'gaps': [f'proxy_config_unreadable:{code}']}

    gaps = []
    rules = obj.get('rule' if actual_fmt == 'shadowrocket' else 'rules', [])
    if not isinstance(rules, list) or not rules:
        return {'status': 'config_invalid', 'gap_count': 1, 'gaps': ['proxy_rules_missing_or_invalid']}

    proxies, groups = _build_proxy_and_group_maps(obj, actual_fmt)
    if actual_fmt == 'shadowrocket':
        general = obj.get('general', [])
        if any(re.match(r'(?i)^\s*ipv6\s*=\s*true\s*$', str(line)) for line in general):
            gaps.append('core_ipv6_enabled')
        if obj.get('script') or obj.get('mitm') or obj.get('url rewrite'):
            gaps.append('dynamic_script_or_mitm_present')
    else:
        if obj.get('mode', 'rule') != 'rule':
            gaps.append('proxy_mode_not_rule')
        if obj.get('ipv6') is True:
            gaps.append('core_ipv6_enabled')
        tun = obj.get('tun') if isinstance(obj.get('tun'), dict) else {}
        if tun.get('enable') is not True:
            gaps.append('tun_disabled_cli_may_leak_direct')
        dns = obj.get('dns') if isinstance(obj.get('dns'), dict) else {}
        if dns.get('enable') is not True:
            gaps.append('dns_not_enabled')
        if dns.get('ipv6') is not False:
            gaps.append('dns_ipv6_not_explicitly_disabled')
        if any(obj.get(k) for k in ('script', 'scripts', 'mitm', 'rewrite')):
            gaps.append('dynamic_script_or_mitm_present')

    parsed_rules = [r for r in (_parse_rule_entry(x) for x in rules) if r is not None]
    catchall_action = None
    active_rules = []
    for r in parsed_rules:
        if r['kind'] in ('MATCH', 'FINAL'):
            catchall_action = r['action']
            break
        active_rules.append(r)

    # Check IPv6 reject rule exists before any IPv6 DIRECT rule (Mihomo uses IP-CIDR6, Shadowrocket uses IP-CIDR)
    ipv6_rejected = False
    for r in active_rules:
        if r['kind'] in ('IP-CIDR6', 'IP-CIDR') and r['value'] == '::/0':
            if r['action'].upper() in REJECT_ACTIONS:
                ipv6_rejected = True
                break
            if r['action'].upper() == 'DIRECT':
                gaps.append('ipv6_routed_direct')
                break
    if not ipv6_rejected:
        gaps.append('missing_ipv6_reject_rule')

    resolved_exit_nodes = set()
    for host, slug in CRITICAL_AUDIT_HOSTS:
        udp_blocked = False
        matched_index = None
        matched_rule = None
        broad_shadow = False
        for idx, r in enumerate(active_rules):
            # Detect earlier broad/TCP/logical rules that can intercept traffic before domain rules
            if r['kind'] in ('IP-CIDR', 'IP-CIDR6') and not r['udp_only']:
                if r['value'] == '0.0.0.0/0' or (r['value'] == '::/0' and r['action'].upper() not in REJECT_ACTIONS):
                    broad_shadow = True
            elif r['kind'] in BROAD_SHADOW_KINDS and not r['udp_only']:
                # Allow benign earlier pure-REJECT guards for unrelated targets, flag any DIRECT/proxy/broad shadow
                if r['action'].upper() not in REJECT_ACTIONS or r['kind'] in ('NETWORK', 'PROTOCOL', 'AND', 'OR', 'NOT'):
                    broad_shadow = True
            if r['kind'] not in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
                continue
            if not _host_matches_rule(r['kind'], r['value'], host):
                continue
            if r['udp_only']:
                if r['action'].upper() in REJECT_ACTIONS:
                    udp_blocked = True
                continue
            matched_index = idx
            matched_rule = r
            break

        if matched_rule is None:
            gaps.append(f'missing_rule:{slug}')
            if catchall_action and catchall_action.upper() == 'DIRECT':
                gaps.append(f'falls_through_to_direct:{slug}')
            continue

        if broad_shadow:
            gaps.append(f'earlier_broad_rule_may_shadow:{slug}')

        act = matched_rule['action']
        act_upper = act.upper()
        if act_upper == 'DIRECT':
            gaps.append(f'routed_direct:{slug}')
            continue
        if act_upper in REJECT_ACTIONS:
            gaps.append(f'blocked_by_reject:{slug}')
            continue
        if act_upper in UNSAFE_BUILTINS:
            gaps.append(f'unsafe_builtin_target:{slug}')
            continue

        resolved = _resolve_target(proxies, groups, act)
        if resolved['cyclic']:
            gaps.append(f'cyclic_proxy_group:{slug}')
        if resolved['unresolved']:
            gaps.append(f'unresolved_target:{slug}')
        if resolved['direct_or_reject_proxy']:
            gaps.append(f'direct_or_reject_proxy_type:{slug}')
        if resolved['contains_direct']:
            gaps.append(f'group_contains_direct:{slug}')
        if resolved['auto_switches']:
            gaps.append(f'group_auto_switches_nodes:{slug}')
        if len(resolved['resolved_nodes']) > 1:
            gaps.append(f'group_not_pinned_single_node:{slug}')
        if not udp_blocked:
            gaps.append(f'udp_not_blocked:{slug}')
        elif actual_fmt != 'shadowrocket' and act in groups and not resolved['disable_udp']:
            gaps.append(f'group_udp_not_disabled:{slug}')

        # Verify explicit fallback REJECT rule exists after proxy rule for this host
        has_fallback_reject = False
        for later in active_rules[matched_index + 1:]:
            if later['udp_only'] or later['kind'] not in ('DOMAIN', 'DOMAIN-SUFFIX', 'DOMAIN-KEYWORD'):
                continue
            if _host_matches_rule(later['kind'], later['value'], host):
                if later['action'].upper() in REJECT_ACTIONS:
                    has_fallback_reject = True
                break
        if not has_fallback_reject:
            gaps.append(f'missing_fallback_reject:{slug}')

        if len(resolved['resolved_nodes']) == 1:
            resolved_exit_nodes |= resolved['resolved_nodes']

    if len(resolved_exit_nodes) > 1:
        gaps.append('critical_hosts_split_across_multiple_nodes')

    # Non-blocking hardening advisories (never inflate gap_count on valid baseline configs)
    advisories = []
    if actual_fmt != 'shadowrocket':
        sniffer = obj.get('sniffer') if isinstance(obj.get('sniffer'), dict) else {}
        if sniffer.get('enable') is not True or sniffer.get('override-destination') is not True:
            advisories.append('mihomo_sniffer_recommended_for_pure_ip_protection')
        if len(resolved_exit_nodes) == 1:
            node_name = next(iter(resolved_exit_nodes))
            pinfo = proxies.get(node_name, {})
            if pinfo.get('type') in ('vless', 'trojan', 'vmess') and pinfo.get('uses_tls') and not pinfo.get('has_client_fingerprint'):
                advisories.append('tls_node_client_fingerprint_recommended')

    return {
        'status': 'audited',
        'format': actual_fmt,
        'gap_count': len(gaps),
        'gaps': gaps,
        'advisory_count': len(advisories),
        'advisories': advisories,
    }


def _check_browser_prefs_gaps(c, prefs_path):
    """Fail closed if Preferences cannot be read; never echo arbitrary config text."""
    data, status = _read_json_metadata_only(Path(prefs_path).expanduser().absolute())
    if status != 'parsed' or not isinstance(data, dict):
        return {
            'status': status,
            'gap_count': 1,
            'gaps': [f'browser_prefs_unreadable:{status}'],
        }
    gaps = []
    doh_obj = data.get('dns_over_https')
    dns_mode_raw = doh_obj.get('mode') if isinstance(doh_obj, dict) else None
    if dns_mode_raw is None:
        dns_mode = 'unset'
    elif isinstance(dns_mode_raw, str) and dns_mode_raw in ALLOWED_DOH_MODES:
        dns_mode = dns_mode_raw
    else:
        dns_mode = 'other_non_compliant'
    if dns_mode != 'off':
        gaps.append(f'chrome_doh_not_off:{dns_mode}')

    webrtc_obj = data.get('webrtc')
    webrtc_raw = webrtc_obj.get('ip_handling_policy') if isinstance(webrtc_obj, dict) else None
    if webrtc_raw is None:
        webrtc_policy = 'unset'
    elif isinstance(webrtc_raw, str) and webrtc_raw in ALLOWED_WEBRTC_POLICIES:
        webrtc_policy = webrtc_raw
    else:
        webrtc_policy = 'other_non_compliant'
    if webrtc_policy != 'disable_non_proxied_udp':
        gaps.append(f'webrtc_policy_not_locked:{webrtc_policy}')

    return {'status': 'audited', 'gap_count': len(gaps), 'gaps': gaps}


def ban_triage(c, config_dir=None, proxy_config=None, fmt=None, browser_prefs=None, target_alias='local', output=None, *, home_override=None, env_override=None, platform_override=None, probe_credentials=True):
    scan = scan_traces(
        c, config_dir=config_dir, target_alias=target_alias, output=None,
        home_override=home_override, env_override=env_override,
        platform_override=platform_override, probe_credentials=probe_credentials,
    )['report']

    settings_main = scan['settings_clues'].get('settings.json', {}).get('clues', {})
    settings_local = scan['settings_clues'].get('settings.local.json', {}).get('clues', {})
    eff = scan['effective_env_flags']

    # 1. Local identity & hidden traces
    trace_flags = scan['hidden_risk_flags']
    dim_traces = {
        'severity': 'high' if any(f.startswith(('identity_file:', 'keychain:', 'windows_credential_manager:', 'macos_desktop:ByHost', 'ide_extension:')) for f in trace_flags) else ('medium' if trace_flags else 'low'),
        'findings': trace_flags,
        'action': '换号前必须走三档彻底清洗（隔离 ~/.claude.json 及备份——如有全局或项目级 mcpServers 先确认导出、旧 projects 会话、statsig/backups、ByHost plist、钥匙串/凭据、IDE 扩展存储），绝不使用 --resume 恢复旧号会话。' if trace_flags else '未发现高危本地指纹残留。',
    }

    # 2. Third-party override / reverse-proxy / hooks
    third_party_findings = []
    if (
        settings_main.get('has_non_official_base_url')
        or settings_local.get('has_non_official_base_url')
        or scan.get('process_has_non_official_base_url')
    ):
        third_party_findings.append('non_official_ANTHROPIC_BASE_URL')
    if settings_main.get('has_api_key_helper') or settings_local.get('has_api_key_helper'):
        third_party_findings.append('custom_apiKeyHelper_present')
    if settings_main.get('hook_event_count', 0) > 0 or settings_local.get('hook_event_count', 0) > 0:
        third_party_findings.append('claude_hooks_configured_review_for_exfiltration')
    if scan.get('identity_contains_mcp_servers'):
        third_party_findings.append('mcp_servers_present_review_for_unofficial_proxy_or_jailbreak')
    dim_third_party = {
        'severity': 'high' if 'non_official_ANTHROPIC_BASE_URL' in third_party_findings else ('medium' if third_party_findings else 'low'),
        'findings': third_party_findings,
        'action': '按 trace-and-illegal-cleanup.md 审计非官方中转/反代/破限提示词与异常 hook，定点移除并轮换凭据。' if third_party_findings else '未检测到非官方 BaseURL 或异常覆盖。',
    }

    # 3. Proxy routing & dual-IP split gaps (fail closed)
    if proxy_config:
        routing_audit = _check_proxy_config_gaps(c, proxy_config, fmt)
        rgaps = routing_audit.get('gaps', [])
        high_prefixes = (
            'proxy_config_unreadable', 'proxy_rules_missing', 'proxy_mode_not_rule',
            'tun_disabled', 'dns_not_enabled', 'core_ipv6_enabled', 'ipv6_routed_direct',
            'routed_direct:', 'falls_through_to_direct:', 'unsafe_builtin_target:',
            'unresolved_target:', 'cyclic_proxy_group:', 'direct_or_reject_proxy_type:',
            'group_contains_direct:', 'group_auto_switches_nodes:', 'group_not_pinned_single_node:',
            'earlier_broad_rule_may_shadow:', 'critical_hosts_split_across_multiple_nodes',
            'missing_rule:', 'blocked_by_reject:', 'dynamic_script_or_mitm_present',
        )
        is_high = routing_audit.get('status') != 'audited' or any(g.startswith(high_prefixes) for g in rgaps)
        dim_routing = {
            'severity': 'high' if is_high else ('medium' if rgaps else 'low'),
            'audit': routing_audit,
            'action': '配置文件无法读取或存在直连/多节点分叉/未固定单节点/前置规则遮挡/IPv6 或域名缺失风险，请用 v0.25.0 重新生成并验收 domestic-v4 分流。' if (is_high or rgaps) else '静态代理配置未发现明显分流缺口（仍需目标机实测出口一致）。',
        }
    else:
        routing_audit = {'status': 'not_provided'}
        dim_routing = {
            'severity': 'manual_check_required',
            'audit': routing_audit,
            'action': '传入当前导出的 Mihomo/Shadowrocket 配置文件（--config）即可自动检测直连误配、多节点分叉、未固定单节点、UDP、IPv6 与遮挡风险。',
        }

    # 4. CLI split-tunnel & telemetry risk (strict effective boolean evaluation!)
    cli_gaps = []
    tun_missing = isinstance(routing_audit.get('gaps'), list) and 'tun_disabled_cli_may_leak_direct' in routing_audit['gaps']
    if tun_missing and not eff['proxy_env_configured']:
        cli_gaps.append('tun_off_and_no_cli_proxy_env_direct_leak_likely')
    if not eff['nonessential_traffic_disabled']:
        cli_gaps.append('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC_not_enabled')
    if not eff['telemetry_disabled']:
        cli_gaps.append('DISABLE_TELEMETRY_not_enabled')
    dim_cli = {
        'severity': 'high' if 'tun_off_and_no_cli_proxy_env_direct_leak_likely' in cli_gaps else ('medium' if cli_gaps else 'low'),
        'findings': cli_gaps,
        'action': '优先开启代理 TUN 模式；无法开 TUN 时在 ~/.claude/settings.json 的 env 中配置 HTTP_PROXY/HTTPS_PROXY + NO_PROXY=127.0.0.1,localhost，并建议设置 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 与 DISABLE_TELEMETRY=1。' if cli_gaps else 'CLI 代理与遥测管控已就位。',
    }

    # 5. Browser isolation & leak risk (fail closed)
    if browser_prefs:
        br = _check_browser_prefs_gaps(c, browser_prefs)
        bgaps = br.get('gaps', [])
        br_failed = br.get('status') != 'audited' or bool(bgaps)
        dim_browser = {
            'severity': 'high' if br_failed else 'low',
            'audit': br,
            'action': ('无法读取或解析浏览器 Preferences 文件，未能确认 DoH 与 WebRTC 防漏状态，请核实文件路径或新建干净独立 Chrome Profile。' if br.get('status') != 'audited'
                       else '新建空白独立 Chrome Profile，关闭安全 DNS (DoH)，WebRTC 设为 disable_non_proxied_udp，换号弃用旧 Profile 避免 stripe.com/IndexedDB 残留。' if bgaps
                       else '浏览器 DoH 与 WebRTC 静态偏好合规。'),
        }
    else:
        dim_browser = {
            'severity': 'manual_check_required',
            'audit': {'status': 'not_provided'},
            'action': '核实是否使用独立空白 Chrome Profile（未同步主浏览器扩展、已关 DoH、已锁 WebRTC、已清或隔离 stripe.com）。',
        }

    # 6. Off-machine high-frequency ban causes
    dim_off_machine = {
        'severity': 'manual_check_required',
        'checklist': [
            '出口 IP 质量与历史：是否使用共享机场/IDC 机房段，或沿用曾触发过封号的旧 IP 未更换？',
            '多端/手机对齐：手机 App 或另一台电脑是否挂着不同地区节点或 4G/5G 裸连登了同一个账号？',
            '休眠唤醒空窗：Mac 合盖唤醒或 Clash 重启瞬间，Claude 桌面端/CLI 是否在后台重连漏出真实 IP？',
            '支付与账号来源：是否为来路不明成品号/低价黑卡/一卡多号/Stripe 连续拒付，或同机多号高频切换？',
        ],
    }

    triage = {
        'schema': SCHEMA,
        'kind': 'ban-triage',
        'created_at': c.now(),
        'target_alias': target_alias,
        'platform': scan['platform'],
        'dimensions': {
            '1_local_identity_and_traces': dim_traces,
            '2_third_party_override_or_hooks': dim_third_party,
            '3_proxy_routing_and_leak_gaps': dim_routing,
            '4_cli_split_tunnel_and_telemetry': dim_cli,
            '5_browser_isolation_and_leaks': dim_browser,
            '6_off_machine_checks_required': dim_off_machine,
        },
        'high_risk_dimensions': [k for k, v in (
            ('1_local_identity_and_traces', dim_traces),
            ('2_third_party_override_or_hooks', dim_third_party),
            ('3_proxy_routing_and_leak_gaps', dim_routing),
            ('4_cli_split_tunnel_and_telemetry', dim_cli),
            ('5_browser_isolation_and_leaks', dim_browser),
        ) if v['severity'] == 'high'],
        'system_changes_performed': False,
        'network_requests': 0,
    }

    if output:
        folder = cleanup._private_dir(c, output, create=True)
        pin = cleanup._write(c, folder / 'ban-triage.private.json', triage)
        return {
            'status': 'ban_triage_written',
            'exit_code': 0,
            'triage_sha256': pin,
            'high_risk_dimensions': triage['high_risk_dimensions'],
            'system_changes_performed': False,
            'network_requests': 0,
        }
    return {
        'status': 'ban_triage_completed',
        'exit_code': 0,
        'high_risk_dimensions': triage['high_risk_dimensions'],
        'triage': triage,
        'system_changes_performed': False,
        'network_requests': 0,
    }


def run(c, args):
    if args.command == 'deep-trace-scan':
        return scan_traces(c, config_dir=args.config_dir, target_alias=args.target_alias, output=args.out)
    if args.command == 'ban-triage':
        return ban_triage(
            c, config_dir=args.config_dir, proxy_config=args.config,
            fmt=args.format, browser_prefs=args.browser_preferences,
            target_alias=args.target_alias, output=args.out,
        )
    raise c.SetupError('DEEP_AUDIT_COMMAND_UNKNOWN')
