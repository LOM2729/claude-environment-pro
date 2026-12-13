"""No DNS, TUN or application access. Isolated Mihomo with a fake node on loopback."""
import asyncio
import os
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
import ai_routing as ai
import claude_group
import claude_setup as c
import exit_lock as lock
from test_mihomo_loopback import available_mixed_port


class Relay(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.calls = []
        self.direct = await asyncio.start_server(self.echo, lock.LOCAL, 0)
        self.addAsyncCleanup(self.shutdown, self.direct)
        self.port = self.direct.sockets[0].getsockname()[1]
        self.policy = {'incoming': 'a'*64, 'outgoing': 'b'*64, 'status': 'c'*64, 'uplink': self.port}
        self.guard = lock.Guard(self.policy)
        self.server = await asyncio.start_server(self.guard.accept, lock.LOCAL, 0)
        self.addAsyncCleanup(self.shutdown, self.server)
        self.gate = self.server.sockets[0].getsockname()[1]

    async def shutdown(self, server):
        server.close()
        await server.wait_closed()

    async def echo(self, r, w):
        try:
            req = await r.readuntil(b'\r\n\r\n')
            self.calls.append(req)
            w.write(b'HTTP/1.1 200 OK\r\n\r\n')
            while data := await r.read(4096):
                w.write(data)
                await w.drain()
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            w.close()

    async def connect(self, port, host='api.anthropic.com', auth=True):
        r, w = await asyncio.open_connection(lock.LOCAL, port)
        self.addCleanup(w.close)
        a = 'Proxy-Authorization: ' + lock.basic(self.policy['incoming']) + '\r\n' if auth else ''
        w.write((f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n{a}\r\n').encode())
        await w.drain()
        return r, w

    async def echo_ok(self, port, auth=True):
        r,w = await self.connect(port, auth=auth)
        self.assertIn(b' 200 ', await asyncio.wait_for(r.readuntil(b'\r\n\r\n'), 4))
        w.write(b'first payload')
        await w.drain()
        self.assertEqual(await asyncio.wait_for(r.read(100), 4), b'first payload')
        return r,w

    async def test_fail_closed_and_revoke(self):
        for host,auth,opened in [('claude.ai',True,False),('notclaude.ai',True,True),
                                 ('claude.ai.example',True,True),('claude.ai',False,True)]:
            self.guard.decide(opened)
            r,_ = await self.connect(self.gate,host,auth)
            self.assertIn(b'403',await r.readline())
        self.assertFalse(self.calls)
        r,w = await self.echo_ok(self.gate)
        self.assertIn(lock.basic(self.policy['outgoing']).encode(), self.calls[0])
        self.guard.decide(False)
        self.assertFalse(await asyncio.wait_for(r.read(), 2))
        self.assertEqual(len(self.calls), 1)

    async def test_extension_state_is_authenticated_and_no_ip(self):
        for good,token,code in [(False,'c'*64,403),(True,'c'*64,204),(True,'wrong',403)]:
            self.guard.decide(good)
            r,w = await asyncio.open_connection(lock.LOCAL, self.gate)
            w.write(f'GET /state HTTP/1.1\r\nX-Lock-Key: {token}\r\n\r\n'.encode())
            reply = await asyncio.wait_for(r.read(), 2)
            self.assertIn(f' {code} '.encode(), reply)
            self.assertTrue(reply.endswith(b'\r\n\r\n'))
            w.close()

    @unittest.skipUnless(os.environ.get('MIHOMO_BINARY'), 'optional real core')
    async def test_real_mihomo_only_pinned_node(self):
        mixed, uplink = available_mixed_port(), available_mixed_port()
        self.policy['uplink'] = uplink
        node = 'Loopback Node'
        base = {'mixed-port':mixed, 'mode':'rule', 'allow-lan':False, 'tun':{'enable':False},
                'dns':{'enable':False}, 'ipv6':False, 'log-level':'warning',
                'proxies':[{'name':node,'type':'http','server':lock.LOCAL,'port':self.port}],
                'proxy-groups':[ai.expected_group(node,ai.GROUP),ai.expected_group(node,claude_group.name(ai.GROUP))],
                'rules':claude_group.guarded_rules(ai.catalog(c),'json',ai.GROUP)+['MATCH,REJECT']}
        data = lock.overlay(c,base,ai.GROUP,self.gate,uplink,self.policy['incoming'],self.policy['outgoing'])
        web = available_mixed_port()
        self.policy['gate'] = self.gate
        mac_port=available_mixed_port()
        async def client(r,w):
            await self.guard.accept(r,w,pinned_client=True)
        for p in (web,mac_port):
            server=await asyncio.start_server(client,lock.LOCAL,p)
            self.addAsyncCleanup(self.shutdown,server)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d)/'test.yaml'
            path.write_bytes(c.encode(data))
            proc = await asyncio.create_subprocess_exec(os.environ['MIHOMO_BINARY'],'-d',d,'-f',str(path),
                                                       stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.STDOUT)
            try:
                for _ in range(100):
                    if proc.returncode is not None:
                        self.fail((await proc.stdout.read()).decode()[:1000])
                    try:
                        _,w=await asyncio.open_connection(lock.LOCAL,mixed)
                        w.close()
                        break
                    except OSError:
                        await asyncio.sleep(.05)
                self.guard.decide(True)
                r,w = await self.echo_ok(mixed,False)
                self.assertEqual(len(self.calls),1)
                wr,ww = await self.echo_ok(web,False)
                self.assertEqual(len(self.calls),2)
                mac_client,_ = await self.echo_ok(mac_port,False)
                self.assertEqual(len(self.calls),3)
                self.guard.decide(False)
                self.assertFalse(await asyncio.wait_for(mac_client.read(1),3))
                self.assertFalse(await asyncio.wait_for(wr.read(1),3))
                self.assertFalse(await asyncio.wait_for(r.read(1),3))
                # HTTP inbound can signal CONNECT success before dialing. Check actual bytes.
                for stop in (False,True):
                    if stop:
                        await self.shutdown(self.server)
                    r,w=await self.connect(mixed,auth=False)
                    w.write(b'secret-blocked')
                    try:
                        self.assertNotIn(b'secret-blocked',await asyncio.wait_for(r.read(),5))
                    except ConnectionError:
                        pass
                    self.assertEqual(len(self.calls),3)
                proc.terminate()
                await asyncio.wait_for(proc.wait(), 5)
                for p in (web,mac_port):
                    r,w=await self.connect(p,auth=False)
                    self.assertIn(b'403',await r.readline())
            finally:
                if proc.returncode is None:
                    proc.terminate()
                await proc.wait()
