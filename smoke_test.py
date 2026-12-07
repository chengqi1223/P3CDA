import subprocess, tempfile, time, select, pathlib, sys, os
root=pathlib.Path(__file__).resolve().parent
G=root/'P3CDA_Ground/build/ground_server'; D=root/'P3CDA_Drone/build/drone_client'
procs=[]
def launch(args):
 p=subprocess.Popen([str(x) for x in args],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,bufsize=0);procs.append(p);return p
buf={}
def until(p,needle,timeout=30):
 needle=needle.encode(); end=time.monotonic()+timeout; b=buf.get(p,b'')
 while needle not in b:
  if time.monotonic()>end: raise RuntimeError((needle,b,p.poll()))
  if select.select([p.stdout],[],[],0.2)[0]:
   z=os.read(p.stdout.fileno(),4096)
   if not z:raise RuntimeError((needle,b,p.poll()))
   b+=z
 idx=b.index(needle)+len(needle);buf[p]=b[idx:]; print(b[:idx].decode(),flush=True)
def send(p,line):p.stdin.write((line+'\n').encode());p.stdin.flush()
try:
 with tempfile.TemporaryDirectory() as d:
  f=pathlib.Path(d)/'public.params'
  g=launch([G,'127.0.0.1',f]);until(g,'Operator commands:')
  a=launch([D,'127.0.0.1',f,101,16,4,3600]);until(a,'Commands (zero-based')
  b=launch([D,'127.0.0.1',f,102,16,4,3600]);until(b,'Commands (zero-based')
  until(g,'session=4, key confirmation=PASS')
  send(g,'revoke 1');until(g,'DEA 2: removed=1, accumulator version=1')
  send(a,'sync');until(a,'DEA 2: applied 1 signed update(s), version=1')
  send(a,'auth 1 0');until(a,'Operation rejected or failed.')
  send(b,'sync');until(b,'DEA 2: applied 1 signed update(s), version=1')
  send(b,'auth 1 0');until(b,'256-bit key confirmation=PASS')
  send(b,'auth 2 4');until(b,'256-bit key confirmation=PASS')
  for p in (a,b,g):send(p,'quit');p.wait(timeout=3);assert p.returncode==0
  print('PASS: two-process authentication, revocation and witness synchronization')
finally:
 for p in procs:
  if p.poll() is None:p.kill();p.wait()
