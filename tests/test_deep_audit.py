"""Cross-platform unit tests for deep_audit and v0.26.0 scoped_cleanup guards."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
import ai_routing as ai
import claude_setup as c
import deep_audit as da
import domestic_policy as dp
import scoped_cleanup as sc


class DeepAuditTests(unittest.TestCase):
    def setUp(self):
        self.ctx = SimpleNamespace(**vars(c))

    def test_scan_and_redaction(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp).resolve()
            fh = tp / 'home'
            fh.mkdir(mode=0o700)
            cfg = fh / '.claude'
            cfg.mkdir(mode=0o700)
            (cfg / 'statsig').mkdir()
            (cfg / 'statsig' / 'eval.json').write_text('{}')
            (cfg / 'settings.json').write_text(json.dumps({
                'env': {
                    'MY_CUSTOM_CLAUDE_SECRET': 'secret-val',
                    'ANTHROPIC_BASE_URL': 'https://api.anthropic.com',
                }
            }))
            (fh / '.claude.json').write_text(json.dumps({
                'userID': 'SECRET_UID',
                'oauthAccount': {'accountUuid': 'SECRET_UUID', 'emailAddress': 'alice@example.com'},
                'projects': {'/work': {'mcpServers': {'db': {'command': 'node'}}}},
            }))
            res = da.scan_traces(
                self.ctx, config_dir=str(cfg), home_override=fh,
                env_override={'ANTHROPIC_BASE_URL': 'https://api.anthropic.com'},
                platform_override='Darwin', probe_credentials=False,
            )
            blob = json.dumps(res, ensure_ascii=False)
            for forbidden in ('SECRET_UID', 'SECRET_UUID', 'alice@example.com', 'MY_CUSTOM_CLAUDE_SECRET'):
                self.assertNotIn(forbidden, blob)
            self.assertTrue(res['report']['identity_contains_mcp_servers'])
            self.assertFalse(res['report']['settings_clues']['settings.json']['clues']['has_non_official_base_url'])

    def test_official_url_and_bool_env_parsing(self):
        self.assertTrue(da._is_official_anthropic_url('https://api.anthropic.com/v1'))
        self.assertTrue(da._is_official_anthropic_url('https://claude.ai'))
        self.assertFalse(da._is_official_anthropic_url('https://api.anthropic.com.evil.com'))
        self.assertFalse(da._is_official_anthropic_url('http://api.anthropic.com'))
        self.assertFalse(da._parse_bool_flag('false'))
        self.assertFalse(da._parse_bool_flag('0'))
        self.assertTrue(da._parse_bool_flag('1'))
        self.assertTrue(da._parse_bool_flag('true'))
        self.assertEqual(da._count_cmdkey_targets('目标: LegacyGeneric:target=Claude Code-credentials\n'), 1)

    def test_ban_triage_catches_routing_and_browser_faults_and_passes_clean_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp).resolve()
            fh = tp / 'home'
            fh.mkdir(mode=0o700)
            out = tp / 'out'
            out.mkdir(mode=0o700)
            cfg = fh / '.claude'
            cfg.mkdir(mode=0o700)

            base = tp / 'base.json'
            base.write_text(json.dumps({
                'mixed-port': 7890, 'mode': 'rule', 'tun': {'enable': True},
                'dns': {'enable': True, 'ipv6': False},
                'proxies': [{'name': 'US-1', 'type': 'vless', 'server': '203.0.113.10', 'port': 443, 'tls': True,
                             'uuid': '11111111-1111-1111-1111-111111111111'}],
                'proxy-groups': [{'name': 'OUT', 'type': 'select', 'proxies': ['US-1']}],
                'rules': ['IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'MATCH,OUT'],
            }))
            dp.prepare(self.ctx, str(base), 'json', 'US-1', str(out / 'clean'), ai.GROUP)
            corrupt_prefs = tp / 'CorruptPreferences'
            corrupt_prefs.write_text('{bad json')
            tr = da.ban_triage(
                self.ctx, config_dir=str(cfg), proxy_config=str(out / 'clean/candidate.json'), fmt='json',
                browser_prefs=str(corrupt_prefs), home_override=fh,
                env_override={'DISABLE_TELEMETRY': 'false', 'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '0'},
                platform_override='Darwin', probe_credentials=False,
            )
            d3 = tr['triage']['dimensions']['3_proxy_routing_and_leak_gaps']
            self.assertEqual(d3['severity'], 'low')
            self.assertEqual(d3['audit']['gap_count'], 0)
            self.assertEqual(d3['audit']['advisory_count'], 2)
            self.assertEqual(tr['triage']['dimensions']['5_browser_isolation_and_leaks']['severity'], 'high')
            self.assertIn('DISABLE_TELEMETRY_not_enabled', tr['triage']['dimensions']['4_cli_split_tunnel_and_telemetry']['findings'])

            # Prepending TCP DIRECT rule must be caught as high risk
            cand = json.loads((out / 'clean/candidate.json').read_text(encoding='utf-8'))
            cand['rules'] = ['NETWORK,tcp,DIRECT'] + cand['rules']
            tcp_direct = tp / 'tcp_direct.json'
            tcp_direct.write_text(json.dumps(cand))
            tr_bad = da.ban_triage(
                self.ctx, config_dir=str(cfg), proxy_config=str(tcp_direct), fmt='json',
                home_override=fh, env_override={}, platform_override='Darwin', probe_credentials=False,
            )
            self.assertEqual(tr_bad['triage']['dimensions']['3_proxy_routing_and_leak_gaps']['severity'], 'high')

    def test_memory_frontmatter_and_project_mcp_guards(self):
        self.assertTrue(sc._identity_has_mcp({'projects': {'/p': {'mcpServers': {'a': {}}}}}))
        self.assertFalse(sc._identity_has_mcp({'userID': 'u1', 'projects': {'/p': {}}}))
        with tempfile.TemporaryDirectory() as tmp:
            tp = Path(tmp).resolve()
            plain = tp / 'meeting_notes.md'
            plain.write_text('# Notes\nHello\n', encoding='utf-8')
            zh_mem = tp / '用户偏好.md'
            zh_mem.write_text('---\nname: 用户偏好\ntype: user\n---\n简洁回答\n', encoding='utf-8')
            idx = tp / 'MEMORY.md'
            idx.write_text('- index\n', encoding='utf-8')
            self.assertFalse(sc._is_claude_memory_markdown(plain))
            self.assertTrue(sc._is_claude_memory_markdown(zh_mem))
            self.assertTrue(sc._is_claude_memory_markdown(idx))
            # UTF-8 multi-byte boundary regression tests (672, 673, 674, 3000 Chinese chars)
            for count in (672, 673, 674, 2730, 3000):
                long_zh = tp / f'长记忆_{count}.md'
                long_zh.write_text('---\nname: 长记忆\ntype: user\n---\n' + ('中' * count) + '\n', encoding='utf-8')
                self.assertTrue(sc._is_claude_memory_markdown(long_zh), f'Failed at {count} Chinese chars')
            bad_bin = tp / 'fake.md'
            bad_bin.write_bytes(b'---\nname: x\ntype: user\n---\n\xff\xfe\xfd')
            self.assertFalse(sc._is_claude_memory_markdown(bad_bin))


if __name__ == '__main__':
    unittest.main()
