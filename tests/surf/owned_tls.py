#!/usr/bin/env python3
"""Independent Python TLS1.3 peer; synthetic local CA/key only."""
import argparse,http.server,json,ssl,subprocess,tempfile,threading
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--odin',required=True);p.add_argument('--report',required=True,type=Path);p.add_argument('--shared');p.add_argument('--sanitize',choices=['address','thread','none'],default='address');a=p.parse_args()
class Handler(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 requests=0
 def do_GET(self):
  Handler.requests+=1
  body=b'redirect' if self.path=='/redirect' else b'large-response' if self.path=='/limit' else b'owned-response'
  self.send_response(302 if self.path=='/redirect' else 200)
  self.send_header('Content-Length',str(len(body)));self.send_header('Connection','close')
  if self.path=='/redirect':self.send_header('Location','https://127.0.0.1:1/unreachable')
  self.end_headers();self.wfile.write(body)
 def log_message(self,*args):pass
with tempfile.TemporaryDirectory(prefix='auth-native-tls-',dir=a.report.parent) as temporary:
 d=Path(temporary);key=d/'test-only.key';cert=d/'test-only.crt';binary=d/'client'
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-days','1'],capture_output=True,check=True)
 command=[a.odin,'build',str(Path(__file__).resolve().parent/'testdata/client'),*([] if a.sanitize=='none' else ['-sanitize:'+a.sanitize]),'-warnings-as-errors','-thread-count:1','-out:'+str(binary)]
 if a.shared:command.append('-collection:shared='+a.shared)
 subprocess.run(command,check=True)
 server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler);server.daemon_threads=True
 context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.minimum_version=ssl.TLSVersion.TLSv1_3;context.maximum_version=ssl.TLSVersion.TLSv1_3;context.load_cert_chain(cert,key)
 server.socket=context.wrap_socket(server.socket,server_side=True)
 worker=threading.Thread(target=server.serve_forever,daemon=True);worker.start();rows=[]
 try:
  for mode in ['success','redirect','limit','managed','managed-denied']:
   before=Handler.requests
   result=subprocess.run([str(binary),f'https://127.0.0.1:{server.server_port}/{mode}',str(cert),mode],capture_output=True,text=True,timeout=20)
   assert result.returncode==0,result.stdout+result.stderr
   assert 'Sanitizer' not in result.stderr,result.stderr
   if mode=='managed-denied':assert Handler.requests==before,(before,Handler.requests)
   rows.append({'mode':mode,'passed':True,'stdout':result.stdout.strip()})
 finally:server.shutdown();server.server_close();worker.join(timeout=5)
 a.report.write_text(json.dumps({'passed':True,'cases':rows,'sanitizer':a.sanitize,'peer':'Python/OpenSSL TLS1.3 loopback; test-only key discarded'},indent=2)+'\n');print('5 native owned-TLS cases passed')
