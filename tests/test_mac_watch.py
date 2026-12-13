"""Synthetic PID maps and fixture files. No system inventory or signals."""
import asyncio
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import ai_routing as ai
import claude_group
import claude_setup as c
import exit_lock as lock
import mac_pin
import mac_watch


class MacWatchTest(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root=Path(temp.name).resolve()
        self.root=root
        self.gui=root/'Clash Test.app/Contents/MacOS/runtime'
        self.desktop=root/'Claude.app/Contents/MacOS/Claude'
        self.cli=root/'claude'
        for f in (self.gui,self.desktop,self.cli):
            f.parent.mkdir(parents=True,exist_ok=True)
            f.write_bytes(b'fixture')
        self.apps=[{'path':str(p),'sha256':lock.digest(p),'role':r} for p,r in
                   ((self.desktop,'desktop'),(self.cli,'cli'))]
        self.guard=lock.Guard({'mac_clash':str(self.gui),'apps':self.apps})
        self.procs={21:self.gui,22:self.desktop,23:self.cli,24:root/'unrelated/claude',25:root/'Terminal'}
        self.ps=Mock()
        self.ps.path.side_effect=lambda i:str(self.procs.get(i,''))
        self.ps.identity.side_effect=lambda i:(i,1,2) if i in self.procs else None
        self.ps.pids.side_effect=lambda:list(self.procs)
        self.watch=mac_watch.Watch(self.ps,self.guard,lock.digest)

    def test_clash_exit_relaunch_and_other_software(self):
        g=self.guard
        g.decide(True)
        self.assertFalse(g.valid())
        alive,targets=self.watch.inspect()
        self.assertTrue(alive)
        g.set_clash(alive)
        g.decide(True)
        self.watch.close(targets)
        self.ps.terminate.assert_not_called()
        self.ps.pids.reset_mock()
        self.assertEqual(self.watch.inspect(),(True,[]))
        self.ps.pids.assert_not_called()
        del self.procs[21]
        alive,targets=self.watch.inspect()
        g.set_clash(alive)
        self.assertTrue(g.blocked)
        self.watch.close(targets)
        self.assertEqual([x.args[0] for x in self.ps.terminate.call_args_list],[22,23])
        self.procs[28]=self.desktop
        self.watch.close(self.watch.inspect()[1])
        self.ps.terminate.assert_called_with(28)
        self.procs[31]=self.gui
        g.set_clash(self.watch.inspect()[0])
        self.assertFalse(g.valid())
        g.decide(True)
        self.assertTrue(g.valid())

    def test_changed_file_or_recycled_pid_is_not_terminated(self):
        del self.procs[21]
        _,targets=self.watch.inspect()
        self.guard.set_clash(False)
        self.ps.identity.side_effect=lambda i:(i,100,21) if i==22 else (i,1,2)
        self.cli.write_bytes(b'updated')
        self.watch.close(targets)
        self.ps.terminate.assert_not_called()

    def test_old_probe_cannot_unlock_after_exit_and_reopen(self):
        async def case():
            g=self.guard
            g.set_clash(True)
            started=threading.Event()
            finish=threading.Event()
            def probe(_):
                started.set()
                return finish.wait(3)
            with patch.object(lock,'probe',probe):
                task=asyncio.create_task(g.refresh())
                self.assertTrue(await asyncio.to_thread(started.wait,2))
                g.set_clash(False)
                g.set_clash(True)
                finish.set()
                await task
                self.assertFalse(g.valid())
                self.assertTrue(g.blocked)
        asyncio.run(case())

    def test_no_probe_when_gui_closed(self):
        self.guard.set_clash(False)
        with patch.object(lock,'probe') as probe:
            asyncio.run(self.guard.refresh())
            probe.assert_not_called()

    def test_incompatible_settings_stay_untouched(self):
        for env in ({'no_proxy':'*'},{'HTTPS_PROXY':'http://foreign.invalid'},
                    {'ALL_PROXY':'socks5://wrong'},{'ANTHROPIC_BASE_URL':'https://custom.invalid'}):
            with self.assertRaises(c.SetupError):
                mac_pin.code_candidate(c,c.encode({'env':env}),'http://127.0.0.1:17899')

    def test_cli_listener_rejects_unsafe_port_or_auth(self):
        for cfg in ({'mixed-port':17899},{'authentication':['private']},
                    {'listeners':[{'port':17899,'name':'other'}]}):
            with self.assertRaises(c.SetupError):
                mac_pin.add_listener(c,cfg,17899,lock.GATE)

    def test_offline_full_plan_without_firewall_or_native_calls(self):
        root=self.root
        cfg={'mode':'rule','mixed-port':7890,'proxies':[{'name':'A','type':'http','server':'127.0.0.1','port':1234}],
             'proxy-groups':[ai.expected_group('A',claude_group.name(ai.GROUP))],
             'rules':claude_group.guarded_rules(ai.catalog(c),'json',ai.GROUP)+['MATCH,REJECT']}
        (root/'ip').write_bytes(b'8.8.8.8')
        (root/'base.json').write_bytes(c.encode(cfg))
        dest=root/'bundle'
        args=SimpleNamespace(expected_ip_file=root/'ip',config=root/'base.json',desktop=str(self.desktop),
            cli=str(self.cli),gate_port=17896,uplink_port=17897,group=ai.GROUP,login_template='macos',
            helper=[],barrier=False,web_port=17898,browser_proxy_port=7890,out=dest,mac_pin_port=17899,
            notify=False,network_only=False,rebind_from=None,previous_sha256=None,mac_clash=str(self.gui))
        with patch.object(sys,'platform','darwin'),patch.object(mac_watch,'MacProcesses',side_effect=AssertionError), \
                patch('socket.socket.connect',side_effect=AssertionError):
            result=lock.prepare(c,args)
        self.assertIsNone(result['firewall_sha256'])
        self.assertFalse(list(dest.glob('*.lsrules')))
        self.assertEqual(result['process_scope'],['desktop','cli'])
        self.assertEqual(json.loads((dest/'locked.yaml').read_bytes())['listeners'][-1],
            {'name':mac_pin.LISTENER, 'port':17899,'type':'http','proxy':lock.GATE,'listen':'127.0.0.1'})
        original=c.encode({'env':{'EXAMPLE':'retain'},'hooks':{'PostToolUse':[]}})
        (root/'settings.json').write_bytes(original)
        pin=SimpleNamespace(config=dest/'locked.yaml',lock_plan=dest/'plan.private.json',
            lock_sha256=result['plan_sha256'],code_settings=root/'settings.json',out=root/'pin')
        summary=mac_pin.prepare(c,pin)
        self.assertEqual((root/'settings.json').read_bytes(),original)
        changed=json.loads((root/'pin/code-candidate.json').read_bytes())
        self.assertEqual(changed['env']['EXAMPLE'],'retain')
        self.assertEqual(changed['hooks'],{'PostToolUse':[]})
        for key in ('HTTPS_PROXY','https_proxy','http_proxy','HTTP_PROXY'):
            self.assertEqual(changed['env'][key],'http://127.0.0.1:17899')
        check=SimpleNamespace(config=pin.config,plan=pin.out/'mac-pin.json',sha256=summary['plan_sha256'],
                              code_settings=pin.out/'code-candidate.json')
        with patch.dict(os.environ,{},clear=True):
            self.assertEqual(mac_pin.check(c,check)['exit_code'],0)
            self.assertFalse(mac_pin.check(c,check)['runtime_verified'])
            os.environ['no_proxy']='*'
            self.assertEqual(mac_pin.check(c,check)['exit_code'],2)
        pin.config.write_bytes(b'{}')
        self.assertFalse(mac_pin.check(c,check)['files_match'])
        with self.assertRaises(c.SetupError):mac_pin.prepare(c,pin)
