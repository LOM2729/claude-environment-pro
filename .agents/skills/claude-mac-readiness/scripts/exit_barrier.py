"""Offline, program-scoped firewall policy and user-service lifecycle for exit_lock."""
import ipaddress
import json
import os
from pathlib import Path
import plistlib
import re
import secrets
import subprocess
import sys

LABEL = 'local.claude.exit-lock'
TASK = 'ClaudeExitLock'
WEB = 'KIT-CLAUDE-WEB'


def extra_binary(c, raw, apps):
    # Never permit arbitrary Electron, Node, IDE, Terminal or browser paths.
    p = Path(raw)
    c.require(p.is_absolute() and p.is_file(), 'LOCK_HELPER_NOT_FOUND')
    p = p.resolve(strict=True)
    root = next((Path(x['path']).parents[2] for x in apps if x['role'] == 'desktop'), None)
    c.require(sys.platform == 'darwin' and root is not None and
              re.fullmatch(r'Claude Helper( \((GPU|Renderer|Plugin)\))?', p.name)
              and p == root/'Contents'/'Frameworks'/(p.name+'.app')/'Contents'/'MacOS'/p.name,
              'LOCK_HELPER_NOT_CLAUDE')
    return p


def scoped_paths(c, apps, helpers):
    paths = [Path(a['path']) for a in apps]
    c.require(all(p.name != 'cli.js' for p in paths), 'LOCK_NATIVE_CLI_REQUIRED_NOT_SHARED_NODE')
    paths.extend(extra_binary(c, item, apps) for item in helpers)
    c.require(len(paths) == len(set(paths)), 'LOCK_DUPLICATE_APP')
    return paths


def web_listener(c, profile, plan, port, regular, gate):
    c.require(type(port) is int and 1024 <= port <= 65535
              and type(regular) is int and 1024 <= regular <= 65535 and regular != port
              and regular in [profile.get('mixed-port'), profile.get('port')], 'LOCK_WEB_LOCAL_PORT_REQUIRED')
    for key in ('port', 'mixed-port', 'socks-port', 'redir-port', 'tproxy-port'):
        c.require(str(profile.get(key)) != str(port), 'LOCK_PORT_CONFLICT')
    c.require(port != plan['gate'] and regular not in (plan['gate'], plan['uplink']) and
              all(x.get('name') != WEB and int(x['port']) != port for x in profile['listeners']),
              'LOCK_PORT_CONFLICT')
    # A restricted, local-only browser entry. The existing gate accepts only listed names on 443.
    profile['listeners'].append({'name':WEB, 'listen':'127.0.0.1', 'type':'http',
                                 'port':port, 'users':[], 'proxy':gate})
    plan.update(web=port, ordinary=regular)


def pac(plan, domains):
    # Only a dedicated regular profile opts into these settings. No DIRECT alternative for Claude.
    return """function FindProxyForURL(url, host) {
  host = host.toLowerCase().replace(/[.]+$/, "");
  if (host === "127.0.0.1" || host === "localhost" || host === "[::1]") return "DIRECT";
  var protectedHosts = %s;
  for (var i = 0; i < protectedHosts.length; ++i) {
    var d = protectedHosts[i];
    if (host === d || host.slice(-d.length-1) === "." + d) return "PROXY 127.0.0.1:%d";
  }
  return "PROXY 127.0.0.1:%d";
}""" % (json.dumps(domains), plan['web'], plan['ordinary'])


def networks():
    for whole, exempt in [('0.0.0.0/0','127.0.0.0/8'), ('::/0','::1/128')]:
        yield from ipaddress.ip_network(whole).address_exclude(ipaddress.ip_network(exempt))


def policy(c, paths, binding, platform, digest):
    name = 'ClaudeExitLock-' + binding
    if platform == 'macos':
        # Separate rules avoid relying on range-list separators between client versions.
        rules = [{'action':'deny', 'process':str(p), 'direction':'outgoing', 'priority':'high',
                  'remote-addresses':str(net)} for p in paths for net in networks()]
        return 'ClaudeExitLock.lsrules', c.encode({'name':name, 'rules':rules})
    c.require(platform == 'windows', 'LOCK_PLATFORM_UNSUPPORTED')
    return 'firewall.json', c.encode({'name':name, 'apps':[
        {'program':str(p),'hash':digest(p)} for p in paths]})


def read_plan(c, path, pin):
    data = c.read_bytes(path, 32768)
    c.require(re.fullmatch('[0-9a-f]{64}',pin) and secrets.compare_digest(c.sha(data),pin),
              'LOCK_PLAN_CHANGED')
    plan = c.load_json(data)
    c.require(plan['schema'] == 'claude-exit-lock/1', 'LOCK_INVALID_PLAN')
    return plan


def service_payload(folder, plan, platform, pin):
    python = Path(sys.executable).absolute()
    tool = Path(__file__).resolve().with_name('claude_setup.py')
    args = ['-B','-E','-s',str(tool),'exit-lock-run','--plan',str(folder/'plan.private.json'),
            '--sha256',pin,'--allow-network']
    if plan['apps']:
        args.append('--allow-close-claude')
    if platform == 'macos':
        return LABEL+'.plist', plistlib.dumps({'Label':LABEL, 'ProgramArguments':[str(python)]+args,
                       'RunAtLoad':True,'KeepAlive':True,'ThrottleInterval':30})
    return 'windows-task.json', (json.dumps({'name':TASK, 'program':str(python.with_name('pythonw.exe')),
                         'arguments':subprocess.list2cmdline(args)},sort_keys=True,indent=2,ensure_ascii=False)+'\n').encode()


def mac_service(c, action, filename, payload, home, uid, invoke):
    folder = home/'Library'/'LaunchAgents'
    path = folder/filename
    c.require(not folder.is_symlink() and not path.is_symlink(), 'LOCK_UNSAFE_SERVICE_PATH')
    target = 'gui/'+str(uid)
    def ctl(*args):
        return invoke(['/bin/launchctl',*args], capture_output=True, timeout=15).returncode
    def loaded():
        return ctl('print',target+'/'+LABEL)==0
    if path.exists():
        c.require(path.stat().st_uid == uid and c.read_bytes(path)==payload,'LOCK_UNRELATED_SERVICE')
    if action=='status':
        return 'registered' if path.exists() and loaded() else 'not_verified'
    if action=='install':
        c.require(not path.exists() and not loaded(),'LOCK_SERVICE_EXISTS')
        if not folder.exists():
            c.new_dir(folder)
        c.require(folder.stat().st_uid==uid and not folder.stat().st_mode & 0o022,'LOCK_UNSAFE_SERVICE_PATH')
        c.write_new(path,payload)
        c.require(ctl('bootstrap',target,str(path))==0 and loaded(),'LOCK_REGISTRATION_CHECK_REQUIRED')
        return 'registered'
    c.require(action=='uninstall','LOCK_ACTION_INVALID')
    if not path.exists():
        c.require(not loaded(),'LOCK_UNRELATED_SERVICE')
        return 'absent'
    if loaded():
        c.require(ctl('bootout',target,str(path))==0,'LOCK_SERVICE_STOP_FAILED')
    c.require(not loaded() and c.read_bytes(path)==payload,'LOCK_SERVICE_CHANGED')
    archive = home/'.Trash'/(filename+'.'+secrets.token_hex(8))
    c.require(archive.parent.is_dir() and not archive.parent.is_symlink() and not archive.exists(),
              'LOCK_ARCHIVE_MANUALLY')
    path.rename(archive)
    c.require(not path.exists(),'LOCK_SERVICE_STILL_PRESENT')
    return 'removed'


def manage(c, args):
    import exit_lock
    path = Path(args.plan).resolve()
    plan = read_plan(c,path,args.sha256)
    platform = {'win32':'windows','darwin':'macos'}.get(sys.platform)
    c.require(platform and path.name=='plan.private.json' and plan.get('login')==platform,
              'LOCK_TARGET_LOGIN_TEMPLATE_REQUIRED')
    c.require(args.action=='status' or args.confirm, 'LOCK_SERVICE_CONFIRM_REQUIRED')
    if args.action=='install':
        exit_lock.authorized(c,args)
        if plan.get('mac_clash'):
            exit_lock.mac_watch.MacProcesses()
        elif plan['apps']:
            try:
                import psutil
            except ImportError:
                raise c.SetupError('LOCK_PSUTIL_REQUIRED') from None
    filename, payload = service_payload(path.parent,plan,platform,args.sha256)
    c.require(c.read_bytes(path.with_name(filename))==payload,'LOCK_TEMPLATE_DRIFT')
    if platform=='macos':
        c.require(os.getuid()!=0,'LOCK_STANDARD_USER_REQUIRED')
        state=mac_service(c,args.action,filename,payload,Path.home(),os.getuid(),subprocess.run)
    else:
        record=json.loads(payload)
        c.require(args.action!='install' or Path(record['program']).is_file(),'LOCK_PYTHONW_REQUIRED')
        shell=Path(os.environ['SystemRoot'])/'System32/WindowsPowerShell/v1.0/powershell.exe'
        script=Path(__file__).with_name('exit_lock_task.ps1')
        result=subprocess.run([str(shell),'-NoProfile','-NonInteractive','-File',str(script),args.action,
                               str(path.with_name(filename)),c.sha(payload)],capture_output=True,timeout=45)
        state=result.stdout.decode('ascii',errors='replace').strip()
        c.require(result.returncode==0 and state in ('absent','registered','removed','not_verified'),
                  'LOCK_TASK_CHECK_REQUIRED')
    return {'service':state,'service_only':True,'traffic_verified':False,
            'next':'restore_reviewed_profile_remove_extension_and_scoped_firewall' if args.action=='uninstall'
                   else 'verify_actual_path_and_reboot'}
