#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Disposable actual native Community server + actual history companion rehearsal."""
from pathlib import Path
import argparse
import importlib.util
import json
import os
import pwd
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT=Path(__file__).resolve().parents[5]
spec=importlib.util.spec_from_file_location('native_helpers',ROOT/'community/native/validate-community-server.py')
H=importlib.util.module_from_spec(spec);spec.loader.exec_module(H)
PREFIX='/api/community/operations'
def raw(client,method,path,headers=None):
    values={'Authorization':client.authorization} if client.authorization else {}
    values.update(headers or {})
    req=urllib.request.Request(client.origin+path,headers=values,method=method)
    try: response=client.opener.open(req,timeout=10)
    except urllib.error.HTTPError as error:response=error
    with response:
        body=response.read(300000)
        return response.status,response.headers,body

def run(args):
    env={key:value for key,value in os.environ.items() if not key.startswith(('STALWART_','OTEL_')) and key not in {'CONFIG_PATH','API_TOKEN_ADMIN','INSERT_TEST_DATA'}}
    env.update(RUST_BACKTRACE='0',RUST_MIN_STACK='16777216',TOKIO_WORKER_THREADS='2')
    checks=[];server=history=None
    with tempfile.TemporaryDirectory(prefix='stalwart-native-acceptance-') as directory:
        root=Path(directory);os.chmod(root,0o700)
        seed=subprocess.run([str(args.fixture.resolve()),str(root)],env=env,capture_output=True,timeout=45)
        H.check(seed.returncode==0,'Disposable native fixture failed');recovery=json.loads(seed.stdout)['recoveryAccountId']
        native_port=H.port();origin=f'http://127.0.0.1:{native_port}';secret=secrets.token_urlsafe(32);operator='console-fixture-admin'
        env.update(STALWART_RECOVERY_MODE='true',STALWART_RECOVERY_MODE_BIND='127.0.0.1',STALWART_RECOVERY_MODE_PORT=str(native_port),STALWART_RECOVERY_ADMIN=operator+':'+secret,STALWART_HOSTNAME='mail.console.test',STALWART_PUBLIC_URL=origin)
        admin=H.Client(origin,H.basic(operator,secret));anonymous=H.Client(origin)
        native_log=open(root/'native.log','wb');history_log=open(root/'history.log','wb')
        def start_native():
            process=subprocess.Popen([str(args.server.resolve()),'--config',str(root/'config.json')],env=env,stdout=native_log,stderr=subprocess.STDOUT,preexec_fn=H.child_limits)
            try:
                H.wait_ready(process,admin)
                return process
            except BaseException:
                H.stop(process)
                raise
        try:
            server=start_native()
            H.check(raw(anonymous,'GET',PREFIX)[0]==404,'Operations policy should default off')
            domain=H.created(admin.jmap(recovery,'x:Domain/set',{'create':{'domain':{'name':'console.test','enable':True,'dkimManagement':{'@type':'Manual'},'dnsManagement':{'@type':'Manual'},'certificateManagement':{'@type':'Manual'}}}}),'domain')['id']
            identities={};keys={};alphabet='abcdefghijklmnopqrstuvwxyz792013'
            for name,permission in [('allowed',True),('unlisted',True),('limited',False)]:
                enabled={'sysApiKeyCreate':True}
                if permission:enabled['sysAccountGet']=True
                account=H.created(admin.jmap(recovery,'x:Account/set',{'create':{'operator':{'@type':'User','name':name,'domainId':domain,'roles':{'@type':'User'},'permissions':{'@type':'Merge','enabledPermissions':enabled}}}}),'operator')['id']
                number=0
                for symbol in account:number=(number<<5)|alphabet.index(symbol)
                H.check(0<=number<2**32-1,'Disposable operator ID is not an internal account ID');identities[name]=number
                login=H.Client(origin,H.basic(name+'@console.test%'+operator,secret))
                keys[name]=H.created(login.jmap(account,'x:ApiKey/set',{'create':{'key':{'description':'Disposable operations acceptance','allowedIps':{'127.0.0.1/32':True},'permissions':{'@type':'Inherit'}}}}),'key')['secret']
            H.stop(server);server=None
            history_port=H.port();history_origin=f'http://127.0.0.1:{history_port}'
            history_config=root/'history.json';read=secrets.token_hex(32)
            H.private_json(history_config,{'listen':f'127.0.0.1:{history_port}','database':str(root/'history.sqlite3'),'retention_days':1,'max_rows':100,'max_database_mib':16,'hmac_key_hex':secrets.token_hex(32),'sources':[{'id':'source-a','ingest_token':secrets.token_hex(32),'read_token':read},{'id':'source-b','ingest_token':secrets.token_hex(32),'read_token':secrets.token_hex(32)}]})
            def start_history():
                process=subprocess.Popen([str(args.history.resolve()),str(history_config)],env=env,stdout=history_log,stderr=subprocess.STDOUT)
                try:
                    deadline=time.monotonic()+15
                    while True:
                        H.check(process.poll() is None,'Disposable history companion exited')
                        try:
                            if H.Client(history_origin,'Bearer '+read).request('GET','/v1/history/status')[0]==200:return process
                        except OSError:pass
                        H.check(time.monotonic()<deadline,'History readiness timeout');time.sleep(.05)
                except BaseException:
                    H.stop(process)
                    raise
            history=start_history();H.stop(history);history=None
            # Seed only the disposable companion journal with synthetic source-
            # scoped observations. No message send or external service is used.
            now=int(time.time())
            with sqlite3.connect(root/'history.sqlite3') as database:
                for source,event,reference in [('source-a','delivery.delivered','a'),('source-b','delivery.failed','b')]:
                    database.execute('INSERT INTO events(source,event_key,queue_ref,event,happened_at,observed_at,smtp_code) VALUES(?,?,?,?,?,?,?)',(source,secrets.token_bytes(32),reference*64,event,now*1000000000,now,250))
                cursor=database.execute("INSERT INTO alerts(source,condition,episode,status,severity,revision,opened_at,observed_at,details) VALUES('source-a','failure_observations',1,'open','warning',1,?,?,?)",(now,now,json.dumps({'observation':1})))
                alert_id=cursor.lastrowid
                database.execute("INSERT INTO alert_events(source,alert_id,event,revision,created_at) VALUES('source-a',?,'opened',1,?)",(alert_id,now))
            history=start_history()
            token_file=root/'read-token';policy_path=root/'operations.json'
            management_path=root/'connector-management.json'
            H.private_json(management_path,{'version':1,'instance':'disposable-native','grants':[
                {'account_id':identities[name],'read':['history'] if name!='unlisted' else ['branding'],'write':[]}
                for name in ['allowed','unlisted','limited']]})
            original_management=management_path.read_bytes();original_history=history_config.read_bytes()
            connected=subprocess.run([sys.executable,str(ROOT/'community/native/connect-history.py'),
                '--management-policy',str(management_path),'--history-config',str(history_config),
                '--operations-policy',str(policy_path),'--read-token-file',str(token_file),
                '--service-user',pwd.getpwuid(os.geteuid()).pw_name,'--source','source-a','--probe'],
                env=env,capture_output=True,timeout=10)
            H.check(connected.returncode==0,'Private host history connector failed')
            H.check(management_path.read_bytes()==original_management and history_config.read_bytes()==original_history,
                    'Host connector changed management grants or collector credentials')
            H.check(read.encode() not in connected.stdout+connected.stderr,'Host connector printed a credential')
            policy=json.loads(policy_path.read_bytes())
            H.check(set(policy['operator_account_ids'])=={identities['allowed'],identities['limited']},
                    'Host connector widened the history reader scope')
            checks.append('host-connector-preserves-policies-and-existing-history-reader-scope')
            policy['title']='Independent <console>'
            # Supplied source fixture is private-copied before being configured.
            image=root/'logo.png';image.write_bytes((Path(__file__).parent/'pixel.png').read_bytes());os.chmod(image,0o600);policy['logo_png_file']=str(image)
            policy_path.write_text(json.dumps(policy));env['STALWART_COMMUNITY_OPERATIONS_FILE']=str(policy_path)
            server=start_native();clients={name:H.Client(origin,'Bearer '+key) for name,key in keys.items()}
            status,headers,page=raw(anonymous,'GET',PREFIX)
            H.check(status==200 and b'Native operator API key' in page,'Independent native console missing')
            H.check('no-store' in headers['Cache-Control'] and "script-src 'self'" in headers['Content-Security-Policy'],'Console response security headers missing')
            H.check(raw(anonymous,'GET',PREFIX+'/logo.png')[2]==image.read_bytes(),'Private local PNG branding mismatch')
            H.check(H.Client(origin).request('GET',PREFIX+'/branding')[2]['title']=='Independent <console>','Native console title mismatch')
            checks.append('native-static-console-private-branding-and-csp')
            H.check(raw(anonymous,'GET',PREFIX+'/status')[0]==401,'Anonymous read accepted')
            H.check(raw(admin,'GET',PREFIX+'/status')[0]==401,'Basic recovery credential accepted by console')
            H.check(raw(clients['unlisted'],'GET',PREFIX+'/status')[0]==403,'Unlisted native operator accepted')
            H.check(raw(clients['limited'],'GET',PREFIX+'/status')[0]==403,'Allowlist bypassed missing native permission')
            checks.append('actual-native-api-key-permission-and-id-allowlist')
            for path in ['/status','/metrics?window_minutes=15','/history?limit=1','/alerts',f'/alerts/{alert_id}']:
                status,_headers,value=clients['allowed'].request('GET',PREFIX+path)
                H.check(status==200 and value['source']=='source-a' and value['instance']=='disposable-native','Native fixed read failed')
                if path.startswith('/history'):H.check(len(value['data']['events'])==1 and value['data']['events'][0]['source']=='source-a','Foreign history source leaked')
            H.check(clients['allowed'].request('GET',PREFIX+'/metrics')[2]['data']['summary']['failure_observations']==0,'Foreign source affected metrics')
            checks.append('actual-history-companion-history-metrics-alerts-fixed-source')
            H.check(raw(clients['allowed'],'POST',PREFIX+'/alerts')[0]==405,'Native console accepted write method')
            H.check(raw(clients['allowed'],'GET',PREFIX+'/status?source=source-b')[0]==400,'Native console accepted request source')
            H.check(raw(clients['allowed'],'GET',PREFIX+'/history?endpoint=http://127.0.0.1')[0]==400,'Native console accepted request upstream')
            H.check(raw(clients['allowed'],'GET',PREFIX+'/status',{'Origin':'https://other.invalid'})[0]==400,'Cross-origin read accepted')
            checks.append('external-get-only-fixed-input-and-origin-boundaries')
            policy['source']='source-b';policy_path.write_text(json.dumps(policy))
            H.check(clients['allowed'].request('GET',PREFIX+'/status')[2]['source']=='source-a','Policy changed without restart')
            H.stop(server);server=None;server=start_native()
            H.check(raw(clients['allowed'],'GET',PREFIX+'/status')[0]==502,'Wrong configured source token accepted')
            H.stop(server);server=None;os.chmod(policy_path,0o644)
            failed=subprocess.Popen([str(args.server.resolve()),'--config',str(root/'config.json')],env=env,stdout=native_log,stderr=subprocess.STDOUT,preexec_fn=H.child_limits)
            try:
                H.check(failed.wait(timeout=10)!=0,'Unsafe operations policy did not fail startup')
            finally:
                H.stop(failed)
            checks.append('immutable-policy-source-mismatch-and-unsafe-startup-fail-closed')
        finally:
            H.stop(server);H.stop(history);native_log.close();history_log.close()
        logs=(root/'native.log').read_bytes()+(root/'history.log').read_bytes()
        H.check(all(value.encode() not in logs for value in [secret,read,*keys.values()]),'Credentials appeared in disposable logs')
        checks.append('credential-free-process-logs')
    return {'passed':True,'checks':checks,'mail_sent':False,'external_services':False,'production_data':False}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--server',type=Path,required=True);parser.add_argument('--fixture',type=Path,required=True);parser.add_argument('--history',type=Path,required=True);args=parser.parse_args()
    try:print(json.dumps(run(args),indent=2))
    except H.CheckFailure as error:raise SystemExit(str(error))
if __name__=='__main__':main()
