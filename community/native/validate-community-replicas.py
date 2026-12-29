#!/usr/bin/env python3
"""Disposable native Community SQL replica validation; never uses existing DBs."""
import json, os, pathlib, secrets, shutil, socket, subprocess, tempfile, threading

source=pathlib.Path(__file__).resolve().parents[2] if 'community' in str(pathlib.Path(__file__).parent) else pathlib.Path('/home/daniel/git/stalwart-mail-operations-20261222')
pgroot=pathlib.Path(os.environ.get('STALWART_TEST_POSTGRES_ROOT','/tmp/stalwart-postgres-validation/usr'))
work=pathlib.Path(tempfile.mkdtemp(prefix='stalwart-native-replica-validation-'))
work.chmod(0o700)
password=secrets.token_hex(24)
secret=work/'password';secret.write_text(password);secret.chmod(0o600)
env=os.environ.copy();env['LD_LIBRARY_PATH']=str(pgroot/'lib')+(':'+env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
env['CARGO_TARGET_DIR']=env.get('CARGO_TARGET_DIR',str(source/'target/native-v1.4.0-20261228'));env['CARGO_BUILD_JOBS']='2'
with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
blackhole=socket.socket();blackhole.bind(('127.0.0.1',0));blackhole.listen();blackhole_port=blackhole.getsockname()[1]
stop=threading.Event()
connections=[]
def stall():
 while not stop.is_set():
  try:
   conn,_=blackhole.accept();connections.append(conn)
  except OSError:break
threading.Thread(target=stall,daemon=True).start()
data=work/'data';ctl=[str(pgroot/'bin/pg_ctl'),'-D',str(data)];started=False;result=None
def checked(command,**options):
 p=subprocess.run(command,env=env,capture_output=True,text=True,**options)
 if p.returncode:raise RuntimeError((p.stdout+p.stderr).replace(password,'[redacted]'))
 return p
def write_json(name,value):
 p=work/name;p.write_text(json.dumps(value));p.chmod(0o600);return p
try:
 checked([str(pgroot/'bin/initdb'),'-D',str(data),'-L',str(pgroot/'share/postgresql'),'--no-locale','--encoding=UTF8','--auth=scram-sha-256','--username=community_replica_validator','--pwfile='+str(secret)])
 checked(ctl+['-l',str(work/'postgres.log'),'-o',f'-h 127.0.0.1 -p {port} -k {work} -c unix_socket_permissions=0700 -c shared_buffers=16MB -c max_connections=30','-w','start']);started=True
 env['PGPASSWORD']=password
 for database in ['community_replica_primary','community_replica_copy']:
  checked([str(pgroot/'bin/createdb'),'-h','127.0.0.1','-p',str(port),'-U','community_replica_validator',database])
 def config(database):return {'host':'127.0.0.1','port':port,'database':database,'authUsername':'community_replica_validator','authSecret':{'@type':'File','filePath':str(secret)},'useTls':False,'connectTimeout':1000,'responseTimeout':1000,'poolMaxConnections':4}
 env['STALWART_REPLICA_TEST_POSTGRES_PRIMARY']=str(write_json('primary.json',config('community_replica_primary')))
 env['STALWART_REPLICA_TEST_POSTGRES_COPY']=str(write_json('copy.json',config('community_replica_copy')))
 primary={'kind':'postgres','host':'127.0.0.1','port':port,'database':'community_replica_primary','username':'community_replica_validator'}
 replicas=[{'host':'127.0.0.1','port':p,'database':'community_replica_copy','username':'community_replica_validator','passwordFile':str(secret)} for p in [port,blackhole_port]]
 env['STALWART_COMMUNITY_SQL_REPLICAS_FILE']=str(write_json('replicas.json',{'version':1,'profiles':[{'primary':primary,'approvedReads':['immutableBlobs'],'requestTimeoutMs':100,'failureBackoffMs':1000,'maxBlobBytes':1024,'replicas':replicas}]}))
 log=pathlib.Path('/tmp/stalwart-native-replica-postgres-tests.log')
 print('Disposable PostgreSQL primary/copy and loopback timeout endpoint ready; testing native Community routing.',flush=True)
 with log.open('w') as output:
  result=subprocess.run(['cargo','+1.100.0','test','--offline','--locked','-p','store','--no-default-features','--features','postgres,mysql','community_replica','--','--include-ignored','--test-threads=1'],cwd=source,env=env,stdout=output,stderr=subprocess.STDOUT)
 lines=log.read_text().replace(password,'[redacted]').splitlines()
 for line in lines:
  if line.startswith('test result:') or 'FAILED' in line or line.startswith('error'):print(line,flush=True)
 if result.returncode:print('\n'.join(lines[-100:]),flush=True)
finally:
 stop.set();blackhole.close()
 for conn in connections:conn.close()
 if started:subprocess.run(ctl+['-w','-m','fast','stop'],env=env,capture_output=True);print('Disposable PostgreSQL stopped.',flush=True)
 if not (data/'postmaster.pid').exists():shutil.rmtree(work)
raise SystemExit(result.returncode if result else 1)
