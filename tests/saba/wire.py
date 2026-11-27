#!/usr/bin/env python3
"""Local Saba-core/auth/SQLite fixture. Owns all server processes and sockets."""
import argparse,http.client,json,os,queue,subprocess,tempfile,threading
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument('--odin',required=True);p.add_argument('--report',required=True,type=Path);p.add_argument('--shared');p.add_argument('--sanitize',choices=['address','thread','none'],default='address');a=p.parse_args()
source=Path(__file__).resolve().parent/'testdata/server';groups=[]
with tempfile.TemporaryDirectory(prefix='auth-wire-',dir=a.report.parent) as temporary:
 binary=Path(temporary)/'server'
 command=[a.odin,'build',str(source),*([] if a.sanitize=='none' else ['-sanitize:'+a.sanitize]),'-warnings-as-errors','-out:'+str(binary)]
 if a.shared:command.append('-collection:shared='+a.shared)
 subprocess.run(command,check=True)
 proc=subprocess.Popen([str(binary)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,start_new_session=True)
 try:
  pending=queue.Queue();lines=[]
  def read():
   for line in proc.stdout:lines.append(line);pending.put(line)
  reader=threading.Thread(target=read,daemon=True);reader.start()
  ready=pending.get(timeout=10);assert ready.startswith('ready '),ready
  conn=http.client.HTTPConnection('127.0.0.1',int(ready.split()[1]),timeout=30)
  def request(method,path,payload=None,cookie=None,chunked=False):
   headers={};body=None
   if payload is not None:headers['Content-Type']='application/json';body=json.dumps(payload)
   if cookie:headers['Cookie']=cookie
   if chunked:body=iter([body[:len(body)//2].encode(),body[len(body)//2:].encode()])
   conn.request(method,path,body,headers,encode_chunked=chunked);response=conn.getresponse();data=response.read();fields=dict(response.getheaders())
   assert fields.get('Connection')=='keep-alive',fields
   return response.status,fields,json.loads(data) if data else None
  old='a sufficiently long fixture password';new='a new sufficiently long fixture password'
  status,headers,created=request('POST','/api/v1/accounts',{'email':'wire@example.test','password':old},chunked=True);assert status==201,(status,created);assert not created['verification_sent'];groups.append('chunked JSON signup using explicit Service and nil mail')
  status,headers,session=request('POST','/api/v1/sessions',{'email':'wire@example.test','password':old});assert status==201,(status,session);cookie=headers['Set-Cookie'].split(';',1)[0]
  status,_,current=request('GET','/api/v1/session',cookie=cookie);assert status==200 and current['id']==session['id'];groups.append('login and restore on one persistent socket')
  for _ in range(3):
   status,_,account=request('GET','/api/v1/account',cookie=cookie);assert status==200 and account['email']=='wire@example.test'
  groups.append('request arena reuse preserves no stale user/body/header state')
  status,_,_=request('PATCH','/api/v1/account/password',{'password':old,'new_password':new},cookie);assert status==204
  status,_,_=request('GET','/api/v1/session',cookie=cookie);assert status==401
  status,headers,_=request('POST','/api/v1/sessions',{'email':'wire@example.test','password':new});assert status==201;cookie=headers['Set-Cookie'].split(';',1)[0];groups.append('password change revokes old sessions')
  for _ in range(2):status,_,_=request('DELETE','/api/v1/session',cookie=cookie);assert status==204
  groups.append('logout is idempotent');conn.close()
  proc.stdin.write('s');proc.stdin.flush();proc.wait(timeout=10);reader.join(timeout=2)
  error=proc.stderr.read();assert proc.returncode==0,error;assert 'ERROR: AddressSanitizer' not in error,error
  a.report.write_text(json.dumps({'passed':True,'groups':groups,'count':len(groups)},indent=2)+'\n');print('5 local wire groups passed')
 finally:
  if proc.poll() is None:proc.kill();proc.wait(timeout=5)
  for pipe in [proc.stdin,proc.stdout,proc.stderr]:pipe.close()
