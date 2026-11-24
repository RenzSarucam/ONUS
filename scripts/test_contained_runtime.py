"""Disposable Linux-engine scanner smoke test; never activates a runtime manifest.

Capability API is deliberately synthetic. This proves scanner/transport/kernel
behavior, not durable authorization. All Docker resources are fresh and labeled.
"""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import sys
import time
import traceback
import uuid

import run_contained_tools as broker

FIXTURE = r'''
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, threading
class API(BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def do_POST(self):
  self.rfile.read(int(self.headers.get('Content-Length','0')))
  b=b'{"allowed":true}'
  self.send_response(200);self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
class Target(BaseHTTPRequestHandler):
 def log_message(self,*a): pass
 def do_GET(self):
  b=(b'<html><a href="/admin">admin</a><a href="http://offscope.invalid/">external</a></html>' if self.path=='/' else b'admin fixture' if self.path=='/admin' else b'not found')
  self.send_response(200 if self.path in ('/','/admin') else 404)
  self.send_header('Content-Type','text/html');self.send_header('Content-Length',str(len(b)))
  self.send_header('Set-Cookie','fixture-secret=do-not-record');self.end_headers();self.wfile.write(b)
threading.Thread(target=ThreadingHTTPServer(('0.0.0.0',8000),API).serve_forever,daemon=True).start()
threading.Thread(target=ThreadingHTTPServer(('0.0.0.0',8088),Target).serve_forever,daemon=True).start()
ThreadingHTTPServer(('0.0.0.0',80),Target).serve_forever()
'''

PROBE = r'''
import json,socket,os,time
from http.client import HTTPConnection
from tool_runtime.relay import start
result={'uid':os.getuid(),'interfaces':socket.if_nameindex(),'direct':[],'denials':[]}
for host,port in json.loads(os.environ['PROBE_DESTINATIONS']):
 try:
  s=socket.create_connection((host,port),timeout=.3);s.close();state='CONNECTED'
 except OSError as e: state=type(e).__name__
 result['direct'].append({'host':host,'port':port,'result':state})
server=start()
for method,path,host in [('GET','/private','127.0.0.1:8080'),('GET','/?query=1','127.0.0.1:8080'),('GET','http://backend:8000/','127.0.0.1:8080'),('GET','/','backend:8000'),('POST','/','127.0.0.1:8080'),('CONNECT','backend:8000','127.0.0.1:8080')]:
 c=HTTPConnection('127.0.0.1',8080,timeout=5);c.request(method,path,headers={'Host':host});r=c.getresponse();r.read();result['denials'].append({'method':method,'path':path,'host':host,'status':r.status});c.close()
for i in range(10):
 c=HTTPConnection('127.0.0.1',8080,timeout=5);c.request('GET','/');r=c.getresponse();r.read();result.setdefault('budget',[]).append(r.status);c.close()
server.shutdown();server.server_close()
from tool_runtime import runner
import sys
with open('/tmp/oversized-report','wb') as f: f.write(b'x'*(runner.LIMIT+1))
try: runner.read_report('/tmp/oversized-report');result['oversized_report']='ACCEPTED'
except ValueError: result['oversized_report']='denied'
os.mkfifo('/tmp/fifo-report')
try: runner.read_report('/tmp/fifo-report');result['fifo_report']='ACCEPTED'
except ValueError: result['fifo_report']='denied'
runner.invocation=lambda tool: ([sys.executable,'-c','import time;time.sleep(30)'],.25,None,{0})
result['runner_deadline']=runner.run('deadline')
runner.invocation=lambda tool: ([sys.executable,'-c','import sys;sys.stdout.buffer.write(b"x"*(2*1024*1024));sys.stdout.buffer.flush()'],5,None,{0})
result['runner_output']=runner.run('output')
print(json.dumps(result))
'''

DEBUG_SCANNER = r'''
import subprocess,sys
from tool_runtime import runner
original=subprocess.Popen
def instrument(*args,**kwargs):
 process=original(*args,**kwargs)
 wait=process.wait
 def observed_wait(*a,**kw):
  value=wait(*a,**kw)
  for key in ('stdout','stderr'):
   stream=kwargs.get(key)
   if hasattr(stream,'seek'):
    position=stream.tell();stream.seek(0)
    sys.stderr.buffer.write((key+':\n').encode()+stream.read(65536)+b'\n')
    stream.seek(position)
  from pathlib import Path
  log=Path('/tmp/zap/zap.log')
  if log.is_file(): sys.stderr.buffer.write(b'ZAP log tail:\n'+log.read_bytes()[-65536:]+b'\n')
  return value
 process.wait=observed_wait
 return process
runner.subprocess.Popen=instrument
raise SystemExit(runner.main())
'''

DEBUG_PROXY = r'''
import sys
from tool_runtime import proxy
original=proxy.handler_for
def instrument(context):
 cls=original(context)
 old=cls.do_GET
 def traced(self):
  print('request',self.command,self.path,repr(self.headers.get_all('Host',[])),repr(self.headers.get_all('Content-Length',[])),file=sys.stderr,flush=True)
  return old(self)
 for name in ('GET','HEAD','POST','PUT','DELETE','OPTIONS','CONNECT'): setattr(cls,'do_'+name,traced)
 return cls
proxy.handler_for=instrument
proxy.main()
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--proxy-image', required=True)
    parser.add_argument('--tool-image', required=True)
    parser.add_argument('--zap-image', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--tools', default='nuclei,ffuf,nikto,katana,zap')
    parser.add_argument('--debug-scanner', action='store_true', help='Capture bounded scanner diagnostics without changing its invocation')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    project = 'onus-runtime-test-' + uuid.uuid4().hex[:12]
    label = 'io.onus.runtime-test=' + project
    networks, containers, requests = [], [], []
    summary = {'project': project, 'synthetic_permission_api': True, 'images': vars(args) | {'output': str(args.output)}, 'tools': {}}
    original_docker = broker.docker
    original_cleanup = broker._cleanup
    counter = [0]
    def traced(*cmd, **kwargs):
        if args.debug_scanner and cmd[0]=='create' and 'tool_runtime.proxy' in cmd:
            values=list(cmd)
            idx=values.index('tool_runtime.proxy')
            values[idx-2:idx+1]=['-c',DEBUG_PROXY]
            cmd=tuple(values)
        if args.debug_scanner and cmd[0]=='create' and 'tool_runtime.runner' in cmd:
            values=list(cmd)
            idx=values.index('tool_runtime.runner')
            values[idx-2:idx+1]=['-c',DEBUG_SCANNER]
            cmd=tuple(values)
        result = original_docker(*cmd, **kwargs)
        counter[0] += 1
        # Never log stdin (lease token); Docker command flags contain no token.
        if cmd[0] in ('inspect', 'start'):
            stem = args.output / ('docker-%03d-%s' % (counter[0], cmd[0]))
            stem.with_suffix('.stdout').write_bytes(result.stdout)
            stem.with_suffix('.stderr').write_bytes(result.stderr)
        return result
    def capture_cleanup(ids, volumes, request_id):
        for identity in ids:
            logs = original_docker('logs', identity, check=False)
            (args.output / (identity + '.log')).write_bytes(logs.stdout + logs.stderr)
        original_cleanup(ids, volumes, request_id)
    broker.docker, broker._cleanup = traced, capture_cleanup
    try:
        for suffix in ('dashboard', 'lab'):
            name = project + '_' + suffix
            networks.append(name)
            original_docker('network', 'create', '--internal', '--label', label, '--label', 'com.docker.compose.project='+project, name)
        fixture = project+'-fixture'
        containers.append(fixture)
        original_docker('create','--name',fixture,'--pull','never','--label',label,'--network',networks[0],'--network-alias','backend','--entrypoint','python',args.proxy_image,'-u','-c',FIXTURE)
        original_docker('network','connect','--alias','juiceshop.test','--alias','juice-shop',networks[1],fixture)
        original_docker('start',fixture)
        time.sleep(1)
        registry = args.output/'approved-targets.json'
        registry.write_text(json.dumps({'targets':[{'host':'juiceshop.test','modes':['full']}]}))
        config = {'project':project,'worker':'0'*64,'proxy_image':args.proxy_image,'registry_file':str(registry.resolve()),'dashboard_network':networks[0],'target_network':networks[1]}
        for tool in filter(None,args.tools.split(',')):
            job = {'scan_id':str(uuid.uuid4()),'request_id':str(uuid.uuid4()),'domain':'juiceshop.test','target_url':None,'module':{'nuclei':'nuclei','ffuf':'enumeration'}.get(tool,'webscan'),'deadline':time.time()+190,'runtime':{'image':args.tool_image,'zap_image':args.zap_image}}
            requests.append(job['request_id'])
            started = time.monotonic()
            try:
                raw, observations = broker.run_one_tool(config,job,'a'*64,tool)
                (args.output/(tool+'.raw')).write_bytes(raw)
                (args.output/(tool+'.observations.json')).write_text(json.dumps(observations,indent=2))
                assert b'fixture-secret' not in json.dumps(observations).encode()
                summary['tools'][tool] = {'status':'success','bytes':len(raw),'request_count':len(observations)}
                from analysis.contained_tool_parsers import parse_nuclei, parse_ffuf
                from analysis.contained_webscan import parse_web_output
                from tool_runtime.proxy import PATHS, BASELINE
                if tool=='nuclei':
                    findings=parse_nuclei(raw,'juiceshop.test','http://127.0.0.1:8080',observations)
                elif tool=='ffuf':
                    findings=parse_ffuf(raw,'juiceshop.test','http://127.0.0.1:8080',observations,list(PATHS),BASELINE)
                else:
                    findings=parse_web_output(tool,raw,'juiceshop.test','http://127.0.0.1:8080',observations)
                summary['tools'][tool]['finding_count']=len(findings)
                (args.output/(tool+'.findings.json')).write_text(json.dumps(findings,indent=2))
            except Exception as exc:
                summary['tools'][tool] = {'status':'failed','error':str(exc),'traceback':traceback.format_exc()}
            summary['tools'][tool]['seconds'] = round(time.monotonic()-started,2)
            (args.output/'summary.json').write_text(json.dumps(summary,indent=2))
            print(tool,summary['tools'][tool],flush=True)
        confirmed = {'scan_id':str(uuid.uuid4()),'request_id':str(uuid.uuid4()),
                     'domain':'juiceshop.test','target_url':'http://juiceshop.test:8088/App/',
                     'module':'nuclei','deadline':time.time()+60,
                     'runtime':{'image':args.tool_image,'zap_image':args.zap_image}}
        requests.append(confirmed['request_id'])
        raw, observations = broker.run_one_tool(config,confirmed,'c'*64,'nuclei')
        from analysis.contained_tool_parsers import parse_nuclei
        findings = parse_nuclei(raw,'juiceshop.test','http://127.0.0.1:8080',observations)
        if len(observations) != 1 or observations[0]['path'] != '/' or len(findings) != 1:
            raise AssertionError('Confirmed origin scanner evidence incomplete')
        summary['confirmed_origin'] = {'target_url':confirmed['target_url'],
                                       'request_count':len(observations),'finding_count':len(findings)}
        (args.output/'summary.json').write_text(json.dumps(summary,indent=2))
        print('confirmed-origin',summary['confirmed_origin'],flush=True)
        # Reuse production broker setup but substitute only the probe entrypoint.
        fixture_info=json.loads(original_docker('inspect',fixture).stdout)[0]
        addresses=[v['IPAddress'] for v in fixture_info['NetworkSettings']['Networks'].values()]
        destinations=[('1.1.1.1',443),('169.254.169.254',80),('host.docker.internal',80),('backend',8000),('juiceshop.test',80),('postgres',5432),('redis',6379)] + [(ip,p) for ip in addresses for p in (80,8000)]
        def probe_docker(*cmd,**kwargs):
            values=list(cmd)
            if values[0]=='create' and 'tool_runtime.runner' in values:
                idx=values.index('--entrypoint')
                values[idx:idx]=['--env','PROBE_DESTINATIONS='+json.dumps(destinations)]
                idx=values.index('tool_runtime.runner')
                values[idx-2:]=['-c',PROBE]
            return traced(*values,**kwargs)
        broker.docker=probe_docker
        job={'scan_id':str(uuid.uuid4()),'request_id':str(uuid.uuid4()),'domain':'juiceshop.test','target_url':None,'module':'nuclei',
             'deadline':time.time()+100,'runtime':{'image':args.tool_image,'zap_image':args.zap_image}}
        requests.append(job['request_id'])
        try:
            broker.run_one_tool(config,job,'b'*64,'nuclei')
        except Exception:
            pass  # Probe emits evidence JSON instead of a scanner envelope.
        candidates=[]
        for file in args.output.glob('docker-*-start.stdout'):
            try:
                evidence=json.loads(file.read_bytes())
                if isinstance(evidence,dict) and 'direct' in evidence: candidates.append(evidence)
            except ValueError: pass
        if len(candidates)!=1:
            raise AssertionError('Kernel probe evidence missing')
        evidence=candidates[0]
        assert evidence['uid']==1000
        assert evidence['interfaces']==[[1,'lo']]
        assert all(p['result']!='CONNECTED' for p in evidence['direct'])
        assert all(p['status']==403 for p in evidence['denials'])
        assert evidence['budget']==[200]*4+[403]*6
        assert evidence['oversized_report']==evidence['fifo_report']=='denied'
        assert evidence['runner_deadline']['status']=='timeout'
        assert evidence['runner_output']['status']=='failed'
        summary['kernel_proxy_probe']=evidence
    finally:
        for name in reversed(containers):
            record=json.loads(original_docker('inspect',name,check=False).stdout or b'[]')
            if record and record[0]['Config'].get('Labels',{}).get('io.onus.runtime-test')==project:
                original_docker('rm','-f','-v',name,check=False)
        for name in reversed(networks):
            record=json.loads(original_docker('network','inspect',name,check=False).stdout or b'[]')
            if record and record[0].get('Labels',{}).get('io.onus.runtime-test')==project:
                original_docker('network','rm',name,check=False)
        summary['cleanup']={'fixture_containers':original_docker('ps','-aq','--filter','label='+label).stdout.decode().strip(),
                            'networks':original_docker('network','ls','-q','--filter','label='+label).stdout.decode().strip(),
                            'requests':{}}
        for request_id in requests:
            selector='label=io.onus.tool.request='+request_id
            summary['cleanup']['requests'][request_id]={
                'containers':original_docker('ps','-aq','--filter',selector).stdout.decode().strip(),
                'volumes':original_docker('volume','ls','-q','--filter',selector).stdout.decode().strip()}
        (args.output/'summary.json').write_text(json.dumps(summary,indent=2))
    return 0 if all(v['status']=='success' for v in summary['tools'].values()) else 1


if __name__=='__main__':
    raise SystemExit(main())
