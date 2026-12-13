"""Offline tests for scope, rebind, registration safety and one-shot notices."""
import asyncio
from pathlib import Path
import sys
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch, Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import exit_barrier as barrier
import exit_lock as lock
import claude_setup as c
import ai_routing as ai
import claude_group
import ipaddress
import json


class BarrierTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.home=Path(t.name).resolve()
        self.ip=self.home/'ip'
        self.ip.write_text('8.8.8.8')
        self.app=self.home/'Claude.app/Contents/MacOS/Claude'
        self.app.parent.mkdir(parents=True)
        self.app.write_bytes(b'not an executable')
        self.source=self.home/'config.json'
        self.dest=self.home/'first'
        self.args=SimpleNamespace(expected_ip_file=self.ip,config=self.source,desktop=str(self.app),cli=None,
            gate_port=17896,uplink_port=17897,group=ai.GROUP,login_template='macos',
            helper=[],controller_port=19555,barrier=True,web_port=17898,browser_proxy_port=7890,out=self.dest,
            notify=True,network_only=False,rebind_from=None,previous_sha256=None)
        self.config('Node A')

    def config(self,name):
        cfg={'mode':'rule','mixed-port':7890,'proxies':[{'name':name,'type':'http','server':'127.0.0.1','port':1234}],
             'proxy-groups':[ai.expected_group(name,claude_group.name(ai.GROUP))],
             'rules':claude_group.guarded_rules(ai.catalog(c),'json',ai.GROUP)+['MATCH,REJECT']}
        self.source.write_bytes(c.encode(cfg))

    def make(self):
        with patch.object(sys,'platform','darwin'),patch('socket.socket.connect',side_effect=AssertionError):
            return lock.prepare(c,self.args)

    def test_no_global_rules_or_node(self):
        nets=list(barrier.networks())
        for addr,expected in [('::1',False),('127.0.0.2',False),('127.0.0.1',False),
                              ('10.1.2.3',True),('8.8.8.8',True),('2001:db8::1',True),('fe80::1',True)]:
            self.assertEqual(any(ipaddress.ip_address(addr) in n for n in nets),expected)
        helper=self.app.parents[2]/'Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper'
        helper.parent.mkdir(parents=True)
        helper.write_bytes(b'helper')
        self.args.helper=[str(helper)]
        self.make()
        policy=json.loads((self.dest/'ClaudeExitLock.lsrules').read_bytes())
        self.assertEqual({r['process'] for r in policy['rules']},{str(self.app),str(helper)})
        self.assertTrue(all(r['direction']=='outgoing' and r['action']=='deny' for r in policy['rules']))
        with self.assertRaises(c.SetupError):
            barrier.scoped_paths(c,[{'path':'/test/cli.js'}],[])
        with self.assertRaises(c.SetupError):
            barrier.extra_binary(c,str(self.ip),[{'path':str(self.app),'role':'desktop'}])

    def test_windows_export_limited_to_registered_exes(self):
        self.args.login_template='windows'
        exe=self.home/'Claude.exe'
        exe.write_bytes(b'example')
        self.args.desktop=str(exe)
        with patch.object(sys,'platform','win32'):
            result=lock.prepare(c,self.args)
        data=(self.dest/'firewall.json').read_bytes()
        self.assertEqual(c.sha(data),result['firewall_sha256'])
        self.assertEqual(json.loads(data)['apps'],[{'program':str(exe),'hash':lock.digest(exe)}])

    def test_customer_rebind_is_offline_and_keeps_old_plan(self):
        first=self.make()
        src=self.dest/'plan.private.json'
        snapshot=src.read_bytes()
        self.args.out=self.home/'next'
        self.args.previous_sha256=first['plan_sha256']
        self.args.rebind_from=src
        with self.assertRaises(c.SetupError):
            self.make()
        self.config('Node B')
        self.ip.write_text('1.1.1.1')
        self.args.barrier=False
        with self.assertRaises(c.SetupError):
            self.make()
        self.args.barrier=True
        second=self.make()
        self.assertEqual(first['firewall_sha256'],second['firewall_sha256'])
        self.assertNotEqual(first['plan_sha256'],second['plan_sha256'])
        self.assertEqual(src.read_bytes(),snapshot)
        self.assertEqual(json.loads((self.args.out/'locked.yaml').read_bytes())['listeners'][0]['proxy'],'Node B')
        self.assertNotEqual(json.loads(snapshot)['incoming'],json.loads((self.args.out/'plan.private.json').read_bytes())['incoming'])

    def test_dedicated_browser_has_no_fallback(self):
        self.args.web_port=7890
        with self.assertRaises(c.SetupError):
            self.make()
        self.args.web_port=17898
        self.make()
        manifest=json.loads((self.dest/'browser/manifest.json').read_bytes())
        self.assertEqual(manifest['permissions'],['proxy'])
        cfg=json.loads((self.dest/'locked.yaml').read_bytes())
        self.assertNotIn(17898,[x['port'] for x in cfg['listeners']])
        self.assertEqual(json.loads((self.dest/'plan.private.json').read_bytes())['web'],17898)
        worker=(self.dest/'browser/check.js').read_text(encoding='utf8')
        self.assertIn('mandatory: true',worker)
        self.assertIn('regular_only',worker)
        self.assertNotIn('; DIRECT',worker)
        self.assertNotIn('8.8.8.8',worker)

    def test_only_remove_owned_login_job(self):
        (self.home/'Library').mkdir()
        (self.home/'.Trash').mkdir()
        loaded=False
        def invoke(cmd,**opts):
            nonlocal loaded
            if cmd[1]=='print':
                return SimpleNamespace(returncode=0 if loaded else 1)
            loaded=cmd[1]=='bootstrap'
            return SimpleNamespace(returncode=0)
        def manage(action,contents=b'approved'):
            return barrier.mac_service(c,action,'example.plist',contents,self.home,self.home.stat().st_uid,invoke)
        self.assertEqual(manage('install'),'registered')
        self.assertTrue(loaded)
        with self.assertRaises(c.SetupError):manage('uninstall',b'unrelated')
        self.assertTrue(loaded)
        self.assertEqual(manage('uninstall'),'removed')
        self.assertFalse(loaded)
        self.assertEqual(manage('uninstall'),'absent')
        self.assertEqual(next((self.home/'.Trash').iterdir()).read_bytes(),b'approved')

    def test_notices_deduplicated(self):
        async def case():
            g=lock.Guard({'notify':True})
            with patch.object(lock,'local_notice') as notifier:
                for state in (True,False,False,True,False,True):
                    g.decide(state)
                await asyncio.gather(*g.notices)
                self.assertCountEqual([x.args[0] for x in notifier.call_args_list],['blocked','allowed'])
        asyncio.run(case())

    def test_network_only_does_not_grant_close_permission(self):
        self.args.network_only=True
        self.make()
        plan=json.loads((self.dest/'plan.private.json').read_bytes())
        self.assertEqual(plan['apps'],[])
        self.assertTrue(plan['firewall'])
        self.assertNotIn(b'--allow-close-claude',(self.dest/'local.claude.exit-lock.plist').read_bytes())

    def test_service_rejects_changed_record_and_missing_consent(self):
        r=self.make()
        args=SimpleNamespace(plan=self.dest/'plan.private.json',sha256=r['plan_sha256'],
                             action='uninstall',confirm=False)
        with patch.object(sys,'platform','darwin'),patch.object(barrier,'mac_service') as service:
            with self.assertRaisesRegex(c.SetupError,'CONFIRM_REQUIRED'):
                barrier.manage(c,args)
            args.confirm=True
            (self.dest/'local.claude.exit-lock.plist').write_bytes(b'foreign')
            with self.assertRaisesRegex(c.SetupError,'DRIFT'):
                barrier.manage(c,args)
            service.assert_not_called()

    def test_paused_browser_lease_rechecked_before_new_request(self):
        async def case():
            guard=lock.Guard({})
            guard.decide(True)
            guard.opened=tuple(x-60 for x in guard.opened)
            self.assertTrue(guard.valid())
            with patch.object(lock,'probe',return_value=False) as probe:
                await guard.refresh(on_demand=True)
                probe.assert_called_once()
                self.assertTrue(guard.blocked)
        asyncio.run(case())

    def test_dead_local_clash_port_revokes_idle_lease_before_next_ip_probe(self):
        async def case():
            guard=lock.Guard({'uplink':17897})
            guard.decide(True)
            async def tick(_):
                if guard.blocked:
                    raise asyncio.CancelledError
            with patch.object(asyncio,'open_connection',side_effect=ConnectionRefusedError), patch.object(asyncio,'sleep',tick):
                with self.assertRaises(asyncio.CancelledError):
                    await guard.check_expiry()
            self.assertTrue(guard.blocked)
            self.assertFalse(guard.valid())
        asyncio.run(case())
