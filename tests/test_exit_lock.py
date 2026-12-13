"""Synthetic files/processes only. No access to any user application or public endpoint."""
import asyncio
import copy
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import claude_setup as c
import exit_lock as lock
import domestic_policy as domestic
from test_ai_routing import BASE, SECRET


class LockTests(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root = Path(t.name).resolve()
        self.ip = self.root/'expected'
        self.ip.write_bytes(b'8.8.8.8')
        self.cli = self.root/'claude'
        self.cli.write_bytes(b'fake customer file')
        self.out = self.root/'private'
        self.cfg = self.root/'source.json'
        self.src = domestic.build_semantics(c,copy.deepcopy(BASE),'json','Customer Node',lock.ai_routing.GROUP)
        self.cfg.write_bytes(c.encode(self.src))
        self.cmd = ['exit-lock-plan','--controller-port','19555','--config',self.cfg,'--out',self.out,'--expected-ip-file',self.ip,
                    '--cli',self.cli]

    def call(self, args, code=0):
        buf = io.StringIO()
        with redirect_stdout(buf),redirect_stderr(buf),patch('socket.socket.connect',side_effect=AssertionError):
            self.assertEqual(c.main([str(a) for a in args]),code,buf.getvalue())
        self.assertNotIn('8.8.8.8',buf.getvalue())
        self.assertNotIn(SECRET,buf.getvalue())
        return json.loads(buf.getvalue())

    def test_private_plan_permissions_and_extension(self):
        result=self.call(self.cmd)
        self.assertFalse(result['installed'])
        self.assertEqual(self.cfg.read_bytes(),(self.out/'before.private').read_bytes())
        candidate=c.parse_config((self.out/'locked.yaml').read_bytes(),'yaml')
        self.assertEqual(candidate['listeners'][-1]['proxy'],'Customer Node')
        self.assertEqual(candidate['listeners'][-1]['listen'],'127.0.0.1')
        self.assertEqual(candidate['rules'][1+len(lock.DOMAINS)*3:],self.src['rules'])
        self.assertEqual(candidate['proxy-groups'],self.src['proxy-groups'])
        plan=self.out/'plan.private.json'
        data=json.loads(plan.read_text())
        self.assertEqual(c.sha(plan.read_bytes()),result['plan_sha256'])
        for f in (self.out/'browser').iterdir():
            text=f.read_text(encoding='utf-8')
            for secret in [data['expected'], data['incoming'],data['outgoing'],'__KEY__','__PORT__']:
                self.assertNotIn(secret,text)
        run=['exit-lock-run','--plan',plan,'--sha256',result['plan_sha256']]
        self.call(run,1)
        self.call(run+['--allow-network'],1)
        args=run+['--allow-network','--allow-close-claude']
        self.call(args+['--sha256','0'*64],1)
        self.cli.write_bytes(b'changed')
        self.assertIn('APP_CHANGED',self.call(args,1)['error'])
        self.cli.write_bytes(b'fake customer file')
        (self.out/'locked.yaml').write_bytes(b'tampered')
        self.assertIn('SOURCE_CHANGED',self.call(args,1)['error'])

    def test_reject_unsafe_candidates(self):
        for ip in [b'localhost',b'::1',b'10.0.0.3',b'127.0.0.1',b'8.8.8.8\n8.8.4.4']:
            self.ip.write_bytes(ip)
            self.call(self.cmd,1)
        self.assertFalse(self.out.exists())
        for change in [lambda x:x.update(mode='global'),lambda x:x['proxies'][0].update({'dialer-proxy':'other'}),
                       lambda x:x['proxy-groups'][-1]['proxies'].append('DIRECT'),
                       lambda x:x['rules'].insert(0,'MATCH,DIRECT'),lambda x:x.update(port=17896)]:
            data=copy.deepcopy(self.src)
            change(data)
            with self.assertRaises(c.SetupError):
                lock.overlay(c,data,lock.ai_routing.GROUP,17896,17897,'a','b')

    def test_strict_probe(self):
        with patch('http.client.HTTPSConnection') as factory,patch('ssl.create_default_context'):
            client=factory.return_value
            for code,body,ok in [(200,b'ip=8.8.8.8\n',True),(200,b'ip=8.8.8.7',False),
                                 (302,b'ip=8.8.8.8',False),(200,b'ip=8.8.8.8\nip=8.8.8.8',False),
                                 (200,b'ip=::1',False),(200,b'no IP',False),(403,b'',False)]:
                response=client.getresponse.return_value
                response.status=code
                response.read.return_value=body
                self.assertEqual(lock.probe({'uplink':17897,'outgoing':'mock','expected':'8.8.8.8'}),ok)
                self.assertEqual(factory.call_args.args, ('127.0.0.1',17897))
                self.assertEqual(client.set_tunnel.call_args.args[:2],(lock.TRACE,443))

    def test_only_reviewed_programs_same_user(self):
        guard=lock.Guard({'apps':[lock.application(c,'cli',str(self.cli))]})
        def proc(exe,owner='self'):
            p=Mock(pid=123)
            p.username.return_value=owner
            p.exe.return_value=str(exe)
            p.name.return_value=exe.name
            return p
        correct=proc(self.cli)
        others=[proc(self.root/'elsewhere'/'claude'),proc(self.cli,'other'),proc(self.root/'Terminal'),
                proc(self.root/'node'),proc(self.root/'chrome')]
        ps=Mock()
        ps.process_iter.return_value=[correct]+others
        lock.stop_blocked(ps,guard,'self',{})
        correct.terminate.assert_not_called()
        guard.decide(False)
        lock.stop_blocked(ps,guard,'self',{})
        correct.terminate.assert_called_once()
        for other in others:
            other.terminate.assert_not_called()
        self.cli.write_bytes(b'new version')
        lock.stop_blocked(ps,guard,'self',{})
        correct.terminate.assert_called_once()

    def test_revoke_stale_on_sleep(self):
        guard=lock.Guard({})
        guard.decide(True)
        self.assertTrue(guard.valid())
        with patch('time.time',return_value=guard.opened[1]+60):
            self.assertFalse(guard.valid())

    def test_timeout_blocks(self):
        async def case():
            guard=lock.Guard({})
            guard.decide(True)
            with patch.object(lock,'probe',side_effect=TimeoutError()):
                job=asyncio.create_task(guard.monitor())
                for _ in range(100):
                    if guard.blocked:
                        break
                    await asyncio.sleep(.01)
                self.assertTrue(guard.blocked)
                job.cancel()
                await asyncio.gather(job,return_exceptions=True)
        asyncio.run(case())

    def test_native_versioned_cli_node_and_desktop(self):
        native=self.root/'claude-native'/'claude'/'versions'/'2.1.999'
        script=self.root/'@anthropic-ai'/'claude-code'/'cli.js'
        desktop=self.root/'Claude.app'/'Contents'/'MacOS'/'Claude'
        for path in [native,script,desktop]:
            path.parent.mkdir(parents=True)
            path.write_bytes(b'mock')
        with patch.object(sys,'platform','darwin'):
            apps=[lock.application(c,'cli',str(native)),lock.application(c,'cli',str(script)),
                  lock.application(c,'desktop',str(desktop))]
        p=Mock(pid=109)
        p.username.return_value='owner'
        for i,exe in enumerate([native,self.root/'node',desktop]):
            p.exe.return_value=str(exe)
            p.cmdline.return_value=['node',str(script)]
            self.assertEqual(lock.matching_app(p,apps,'owner'),apps[i])
        p.exe.return_value=str(self.root/'node')
        p.cmdline.return_value=['node','server.js',str(script)]
        self.assertIsNone(lock.matching_app(p,apps,'owner'))

    def test_service_export_only(self):
        import plistlib
        plan={'apps':[]}
        lock.service_template(c,self.root,plan,'macos')
        lock.service_template(c,self.root,plan,'windows')
        args=plistlib.loads((self.root/'local.claude.exit-lock.plist').read_bytes())['ProgramArguments']
        win=json.loads((self.root/'windows-task.json').read_bytes())
        for expr in [args,win['arguments']]:
            self.assertIn('exit-lock-run',expr)
            self.assertNotIn('--allow-close-claude',expr)
            self.assertIn(c.sha(c.encode(plan)),expr)

    def test_new_session_revalidates_old_success(self):
        async def case():
            guard=lock.Guard({})
            guard.decide(True)
            guard.opened=(guard.opened[0]-5,guard.opened[1]-5)
            with patch.object(lock,'probe',return_value=False) as call:
                await guard.refresh(on_demand=True)
                call.assert_called_once()
                self.assertTrue(guard.blocked)
        asyncio.run(case())
