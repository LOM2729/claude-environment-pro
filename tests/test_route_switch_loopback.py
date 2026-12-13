"""Only temporary cores, synthetic profiles and loopback endpoints. Never touch the system proxy."""
import asyncio
import copy
import http.client
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
import ai_routing as ai
import claude_group
import claude_setup as c
import exit_lock as lock
import exit_path as path
from test_mihomo_loopback import available_mixed_port


def profile(a=18001,b=18002,mixed=17890):
    return {'mode':'rule','mixed-port':mixed,'allow-lan':False,'ipv6':False,
            'tun':{'enable':False},'dns':{'enable':False},'log-level':'warning',
            'proxies':[{'name':n,'type':'http','server':lock.LOCAL,'port':p}
                       for n,p in [('A',a),('B',b)]],
            'proxy-groups':[ai.expected_group('A',ai.GROUP),ai.expected_group('A',claude_group.name(ai.GROUP)),
                            {'name':'Everyday','type':'select','proxies':['A','B']}],
            'rules':claude_group.guarded_rules(ai.catalog(c),'json',ai.GROUP)
                    +['DOMAIN,keep.test,DIRECT','DOMAIN,drop.test,REJECT','MATCH,'+ai.GROUP]}


class RoutePolicy(unittest.TestCase):
    def test_daily_does_not_retarget_protected_rules(self):
        base=profile()
        for chosen in (None,'Everyday'):
            result=lock.overlay(c,base,ai.GROUP,17896,17897,'a','b',chosen)
            self.assertEqual(result['rules'][-1],'MATCH,'+(chosen or path.DAILY))
            self.assertEqual(result['rules'][3*len(lock.DOMAINS):-1],base['rules'][:-1])
            self.assertEqual(result['listeners'][-1]['proxy'],'A')
            self.assertEqual(base['rules'][-1],'MATCH,'+ai.GROUP)
        for bad in ('GLOBAL','DIRECT',ai.GROUP,claude_group.name(ai.GROUP),'bogus'):
            with self.assertRaises(c.SetupError):
                lock.overlay(c,base,ai.GROUP,17896,17897,'a','b',bad)

    def test_no_unapproved_controller_or_remote_listener(self):
        for address,port in [(None,None),('0.0.0.0:9090',9090),('127.0.0.1:9090',9090),
                             (None,17897),(None,17896),(None,17890)]:
            cfg=lock.overlay(c,profile(),ai.GROUP,17896,17897,'a','b')
            if address:cfg['external-controller']=address
            with self.assertRaises(c.SetupError):
                path.configure(c,cfg,{'gate':17896,'uplink':17897},port,lock.GATE,lock.INBOUND)

    def test_wrong_socket_or_changed_chain_is_rejected(self):
        plan={'path':{'inlet':'bound','node':'A'},'uplink':17897}
        meta={'sourceIP':lock.LOCAL,'sourcePort':'4020','inboundPort':'17897','network':'tcp',
              'inboundName':'bound','host':'api.anthropic.com','destinationPort':'443'}
        for inlet,chains,expected in [('bound',['A'],True),('bound',['B'],False),
                                       ('bound',['A','Auto'],False),('other',['A'],False)]:
            row={'metadata':dict(meta,inboundName=inlet),'chains':chains}
            with patch.object(path,'read',return_value={'connections':[row]}):
                self.assertEqual(path.bound_flow(plan,4020,'api.anthropic.com'),expected)


@unittest.skipUnless(os.environ.get('MIHOMO_BINARY'), 'optional verified core')
class Switch(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.hits=[]
        self.handshakes=[]
        self.observed='8.8.8.8'
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.ports=set()
        while len(self.ports)<7:self.ports.add(available_mixed_port())
        self.mixed,self.api,self.web,self.cli,self.gate,self.uplink,unused=self.ports
        async def start(name):
            async def node(r,w):
                try:
                    header=await r.readuntil(b'\r\n\r\n')
                    host=header.split()[1].split(b':')[0].decode()
                    self.handshakes.append((name,host))
                    w.write(b'HTTP/1.1 200 OK\r\n\r\n')
                    if host==lock.TRACE:
                        await r.readuntil(b'\r\n\r\n')
                        self.hits.append((name,host))
                        data=('ip='+self.observed+'\n').encode()
                        w.write(b'HTTP/1.1 200 OK\r\nContent-Length: '+str(len(data)).encode()+b'\r\n\r\n'+data)
                        await w.drain()
                    else:
                        while data:=await r.read(1024):
                            self.hits.append((name,host))
                            w.write(name.encode())
                            await w.drain()
                except (ConnectionError,asyncio.IncompleteReadError):
                    pass
                finally:
                    w.close()
            server=await asyncio.start_server(node,lock.LOCAL,0)
            self.addCleanup(server.close)
            return server.sockets[0].getsockname()[1]
        base=profile(await start('A'),await start('B'),self.mixed)
        (self.root/'base.json').write_bytes(c.encode(base))
        (self.root/'ip').write_bytes(b'8.8.8.8')
        args=SimpleNamespace(config=self.root/'base.json',expected_ip_file=self.root/'ip',group=ai.GROUP,
            gate_port=self.gate,uplink_port=self.uplink,notify=False,login_template=None,controller_port=self.api,
            browser_proxy_port=self.mixed,web_port=self.web,mac_pin_port=None,barrier=False,helper=[],
            desktop=None,cli=None,network_only=False,rebind_from=None,previous_sha256=None,out=self.root/'kit')
        result=lock.prepare(c,args)
        self.cfg=json.loads((args.out/'locked.yaml').read_bytes())
        self.plan=lock.authorized(c,SimpleNamespace(plan=args.out/'plan.private.json',sha256=result['plan_sha256'],
                                 allow_network=True,allow_close_claude=False))
        self.guard=lock.Guard(self.plan)
        for port in [self.web,self.cli,self.gate]:
            async def client(r,w,pinned=port!=self.gate):
                await self.guard.accept(r,w,pinned_client=pinned)
            server=await asyncio.start_server(client,lock.LOCAL,port)
            self.addCleanup(server.close)
        # No outside TLS or DNS. Only the local trace stub speaks plaintext in this test.
        fake=SimpleNamespace(wrap_socket=lambda sock,**kw:sock)
        m=patch.object(lock,'tls_context',return_value=fake)
        m.start()
        self.addCleanup(m.stop)
        self.proc=await asyncio.create_subprocess_exec(os.environ['MIHOMO_BINARY'],'-d',str(self.root),
            '-f',str(args.out/'locked.yaml'),stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.STDOUT)
        self.addAsyncCleanup(self.stop)
        for _ in range(120):
            if self.proc.returncode is not None:
                self.fail((await self.proc.stdout.read()).decode()[:200])
            if await asyncio.to_thread(path.current,self.plan,lock.DOMAINS):
                break
            await asyncio.sleep(.04)
        else:self.fail('core or protected rule prefix unavailable')
        await self.guard.refresh()
        self.assertTrue(self.guard.valid(),self.hits)

    async def stop(self):
        if self.proc.returncode is None:
            self.proc.terminate()
            await self.proc.wait()

    def control(self,method,resource,data):
        conn=http.client.HTTPConnection(lock.LOCAL,self.api,timeout=4)
        try:
            conn.request(method,resource,json.dumps(data),{'Authorization':'Bearer '+self.cfg['secret'],
                                                          'Content-Type':'application/json'})
            response=conn.getresponse()
            self.assertIn(response.status,(200,204),response.read()[:160])
        finally:conn.close()

    async def request(self,port,host='api.anthropic.com',ok=True):
        r,w=await asyncio.open_connection(lock.LOCAL,port)
        self.addCleanup(w.close)
        w.write(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode())
        try:
            result=await asyncio.wait_for(r.readuntil(b'\r\n\r\n'),6)
            if b' 200 ' not in result:
                self.assertFalse(ok)
                return
            w.write(b'fixture')
            reply=await asyncio.wait_for(r.read(1),5)
        except (ConnectionError,asyncio.IncompleteReadError):
            reply=b''
        if not ok:
            self.assertFalse(reply)
            return
        self.assertEqual(reply, b'B' if host=='daily.invalid' else b'A',self.hits)
        return r

    async def test_switch_and_global_revoke(self):
        import urllib.parse
        self.control('PUT','/proxies/'+urllib.parse.quote(path.DAILY,safe=''),{'name':'B'})
        await self.request(self.mixed,'daily.invalid')
        await self.request(self.mixed)
        live=await self.request(self.web)
        await self.request(self.cli)
        self.assertTrue(all(n=='A' for n,h in self.hits if h!='daily.invalid'))
        self.control('PUT','/proxies/GLOBAL',{'name':'B'})
        self.control('PATCH','/configs',{'mode':'global'})
        await self.request(self.web,ok=False)
        self.assertFalse(await asyncio.wait_for(live.read(1),3))
        self.assertTrue(self.guard.blocked)
        self.control('PATCH','/configs',{'mode':'direct'})
        await self.guard.refresh()
        self.assertFalse(self.guard.valid())
        self.control('PATCH','/configs',{'mode':'rule'})
        await self.guard.refresh()
        await self.request(self.cli)

    async def test_reloaded_profile_cannot_reuse_lease(self):
        swapped=copy.deepcopy(self.cfg)
        swapped['rules']=['MATCH,B']
        self.control('PUT','/configs?force=true',{'payload':json.dumps(swapped)})
        await self.request(self.cli,ok=False)
        self.assertTrue(self.guard.blocked)
        self.assertFalse([h for n,h in self.hits if h!=lock.TRACE])

    async def test_same_port_different_node_rejected(self):
        swapped=copy.deepcopy(self.cfg)
        swapped['listeners'][0]['proxy']='B'
        self.control('PUT','/configs?force=true',{'payload':json.dumps(swapped)})
        await self.request(self.web,ok=False)
        self.assertTrue(self.guard.blocked)
        self.assertFalse([h for n,h in self.hits if n=='B'])

    async def test_same_node_changed_ip_no_payload(self):
        self.observed='1.1.1.1'
        await self.request(self.cli,ok=False)
        self.assertTrue(self.guard.blocked)
        self.assertFalse([h for n,h in self.hits if h!=lock.TRACE])

    async def test_trace_a_but_claude_b_never_receives_application_data(self):
        swapped=copy.deepcopy(self.cfg)
        inlet=swapped['listeners'][0]
        del inlet['proxy']
        inlet['rule']='split-test'
        swapped['sub-rules']={'split-test':['DOMAIN,'+lock.TRACE+',A','MATCH,B']}
        self.control('PUT','/configs?force=true',{'payload':json.dumps(swapped)})
        self.hits.clear()
        await self.request(self.cli,ok=False)
        self.assertIn(('A',lock.TRACE),self.hits)
        self.assertIn(('B','api.anthropic.com'),self.handshakes)
        self.assertNotIn(('B','api.anthropic.com'),self.hits)
        self.assertTrue(self.guard.blocked)

    async def test_lost_controller_and_profile_recovery(self):
        live=await self.request(self.web)
        secret=self.plan['path']['secret']
        self.plan['path']['secret']='different-not-the-original'
        await self.guard.inspect_route()
        self.assertTrue(self.guard.blocked)
        self.assertFalse(await asyncio.wait_for(live.read(1),3))
        self.plan['path']['secret']=secret
        self.assertTrue(await self.guard.inspect_route())
        self.assertFalse(self.guard.valid())
        await self.guard.refresh()
        self.assertTrue(self.guard.valid())

    async def test_global_timer_closes_without_new_client(self):
        live=await self.request(self.web)
        self.control('PATCH','/configs',{'mode':'global'})
        watch=asyncio.create_task(self.guard.check_expiry())
        try:
            self.assertFalse(await asyncio.wait_for(live.read(1),3))
            self.assertTrue(self.guard.blocked)
        finally:
            watch.cancel()
            await asyncio.gather(watch,return_exceptions=True)
