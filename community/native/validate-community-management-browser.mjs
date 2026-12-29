// SPDX-License-Identifier: AGPL-3.0-only
// DOM/CSP regression with a loopback-only stub API. This does not attest native auth.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {spawn} from 'node:child_process';

const root = process.env.STALWART_MANAGEMENT_TEST_ROOT || path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const web = path.join(root, 'crates/http/src/api/community_management/web');
const temporary = fs.mkdtempSync(path.join(os.tmpdir(), 'stalwart-management-browser-'));
fs.chmodSync(temporary, 0o700);
const base = '/api/community/management';
const csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'";
const key = 'API_' + 'A'.repeat(38), viewer = 'API_' + 'B'.repeat(38);
const features = ['history','recovery','replicas','shards','directories','provisioning','backups','certificates','feedback','secrets','branding'];
let title = 'Fixture management', revision = '1'.repeat(64), writes = [], oauth = null, delayed = false, held = [];
let historyFailure = null, historySettings = true;
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
function json(response, status, value) { response.writeHead(status, {'Content-Type':'application/json','Cache-Control':'no-store','Content-Security-Policy':csp}); response.end(JSON.stringify(value)); }
const server = http.createServer(async (request,response) => {
  const url = new URL(request.url, 'http://127.0.0.1');
  const raw = await new Promise((resolve,reject) => { let data=''; request.on('data',chunk => {data+=chunk;if(data.length>65536)reject(new Error('body bound'));});request.on('end',()=>resolve(data)); });
  if (url.pathname === '/auth/register') { oauth={registration:JSON.parse(raw)}; return json(response,201,{client_id:'loopback-fixture-client'}); }
  if (url.pathname === '/login') {
    oauth ??= {}; oauth.query=Object.fromEntries(url.searchParams);
    response.writeHead(200,{'Content-Type':'text/html','Content-Security-Policy':csp});
    response.end('<!doctype html><title>Fixture native sign-in</title><script src="/fixture-login.js" defer></script>'); return;
  }
  if (url.pathname === '/fixture-login.js') {
    response.writeHead(200,{'Content-Type':'text/javascript'});response.end("setTimeout(()=>{const q=new URLSearchParams(location.search);location.replace(q.get('redirect_uri')+'?code=fixture-code&state='+q.get('state'));},150)");return;
  }
  if (url.pathname === '/auth/token') {
    const params=Object.fromEntries(new URLSearchParams(raw));oauth.exchange=params;
    const expected=crypto.createHash('sha256').update(params.code_verifier || '').digest('base64url');
    if(expected!==oauth.query.code_challenge || params.code!=='fixture-code')return json(response,400,{error:'invalid_grant'});
    return json(response,200,{access_token:'fixture-oauth-token',token_type:'Bearer',expires_in:900,refresh_token:'fixture-refresh-must-not-persist'});
  }
  if (url.pathname.startsWith(base) && (url.pathname===base || url.pathname===base+'/' || url.pathname===base+'/callback' || /\.(js|css)$/.test(url.pathname))) {
    let name=url.pathname.split('/').pop();if(!name || name==='management')name='index.html';if(name==='callback')name='callback.html';
    if(!['index.html','callback.html','management.js','management.css','webui-link.js','webui-link.css'].includes(name))return json(response,404,{});
    response.writeHead(200,{'Content-Type':name.endsWith('.js')?'text/javascript':name.endsWith('.css')?'text/css':'text/html','Content-Security-Policy':csp,'Cache-Control':'no-store'});response.end(fs.readFileSync(path.join(web,name)));return;
  }
  const authorization=request.headers.authorization || '';
  if(!['Bearer '+key,'Bearer '+viewer,'Bearer fixture-oauth-token'].includes(authorization))return json(response,401,{error:'sign_in_required'});
  const readOnly=authorization==='Bearer '+viewer;
  if(url.pathname===base+'/session')return json(response,200,{instance:'synthetic-instance',title:'Fixture management',accent:'#176b63',account_id:readOnly?8:7,jmap_account_id:readOnly?'i':'h',features:features.map(id=>({id,write:!readOnly,configured:true,actions:id==='backups'?[{id:'backup-check',label:'Check backup integrity'}]:[]})),shared_instance_tenants:false,session_seconds:900});
  if(url.pathname===base+'/jobs')return json(response,200,{jobs:[]});
  if(url.pathname.startsWith(base+'/documents/')) {
    const feature=url.pathname.split('/').pop();
    if(feature==='history' && !historySettings)return json(response,200,{configured:false,feature,fields:[],inventory:[]});
    if(request.method==='POST') {
      if(readOnly)return json(response,403,{error:'permission_denied'});
      const body=JSON.parse(raw);writes.push({path:url.pathname,body,headers:request.headers});
      if(body.revision!==revision)return json(response,409,{error:'configuration_changed'});
      title=body.changes['/title'] || title;revision='2'.repeat(64);
      return json(response,200,{saved:true,restart_required:true,revision});
    }
    const result={configured:true,feature,writable:true,revision,fields:feature==='branding'?[{id:'/title',label:'Console title',kind:'text',value:title,min:0,max:80},{id:'/accent',label:'Accent colour',kind:'color',value:'#176b63',min:0,max:80}]:[],inventory:feature==='provisioning'?[{id:'business-a',email_domain:'business.example.test',domain_id:'b'}]:[]};
    if(delayed && feature==='branding'){held.push(()=>json(response,200,result));return;}
    return json(response,200,result);
  }
  if(url.pathname===base+'/actions/backups/backup-check' && request.method==='POST') {
    if(readOnly)return json(response,403,{error:'permission_denied'});
    writes.push({path:url.pathname,body:JSON.parse(raw),headers:request.headers});return json(response,202,{accepted:true,completed:false,request_id:'a'.repeat(32)});
  }
  if(url.pathname.startsWith(base+'/actions/'))return json(response,200,{state:{ActiveState:'inactive',Result:'success'},current_unit_state_only:true});
  if(url.pathname===base+'/native/recovery/records')return json(response,200,{records:[{id:'b'.repeat(32),sourceAccountId:12,capturedAt:1700000000,expiresAt:1800000000,status:'ready'}]});
  if(url.pathname==='/jmap/') { const call=JSON.parse(raw).methodCalls[0]; if(!call[1].accountId)return json(response,400,{error:'account_required'}); return json(response,200,{methodResponses:[[call[0],call[0]==='x:Certificate/query'?{ids:[],total:0,position:0}:{list:[],notFound:[]},'management-certificates']]}); }
  if(url.pathname.startsWith('/api/community/operations/') && historyFailure)return json(response,historyFailure.status,{error:historyFailure.error});
  if(url.pathname==='/api/community/operations/metrics')return json(response,200,{source:'fixture-source',data:{summary:{server_acceptance_observations:3,failure_observations:0,unattributed_records:0,sampled_events:3,truncated:false},alerts:{open:[],resolved:[]}}});
  if(url.pathname==='/api/community/operations/history')return json(response,200,{data:{events:[{event:'delivery.delivered',observed_at_unix:1700000000,queue_ref:'c'.repeat(64),smtp_code:250}]}});
  return json(response,404,{error:'not_found'});
});
let browser, socket, serial=0;const pending=new Map();const report={scope:'Client DOM, OAuth PKCE wiring and CSP against a synthetic loopback stub; native authorization is tested separately',checks:[],viewports:[]};
const assert=(value,label)=>{if(!value)throw new Error(label);report.checks.push(label);};
async function send(method,params={}) {
  const id=++serial;return new Promise((resolve,reject)=>{const timeout=setTimeout(()=>{pending.delete(id);reject(new Error('CDP timeout: '+method));},15000);pending.set(id,{resolve,reject,timeout});socket.send(JSON.stringify({id,method,params}));});
}
async function evaluate(expression) {
  const result=await send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});
  if(result.exceptionDetails)throw new Error('Browser assertion failed: '+(result.exceptionDetails.exception?.description || result.exceptionDetails.text));return result.result.value;
}
async function wait(expression,label) {for(let n=0;n<100;n++){if(await evaluate(expression))return;await pause(60);}throw new Error('Timed out: '+label);}
async function click(page){await evaluate(`document.querySelector('[data-page="${page}"]').click()`);await wait(`document.getElementById('section-title').textContent===${JSON.stringify(page==='branding'?'Console branding':page==='backups'?'Backups & restore':page==='history'?'Delivery & alerts':page==='recovery'?'Mail recovery':page==='provisioning'?'Businesses & provisioning':page==='secrets'?'Runtime secrets':page==='replicas'?'SQL blob replicas':page==='shards'?'Storage shards':page==='directories'?'Directory routing':page==='feedback'?'Delivery feedback':page==='certificates'?'Certificates':'Mail operations')}`,page);await pause(140);}
try {
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin='http://127.0.0.1:'+server.address().port;
  const profile=path.join(temporary,'profile');const log=fs.openSync(path.join(temporary,'chromium.log'),'w',0o600);
  browser=spawn('/usr/bin/chromium',['--headless','--no-sandbox','--disable-gpu','--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run','--no-proxy-server','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{stdio:['ignore',log,log]});
  const active=path.join(profile,'DevToolsActivePort');for(let n=0;n<100 && !fs.existsSync(active);n++)await pause(100);
  if(!fs.existsSync(active))throw new Error('Chromium did not start');const port=fs.readFileSync(active,'utf8').split('\n')[0];
  const targets=await(await fetch('http://127.0.0.1:'+port+'/json')).json();socket=new WebSocket(targets.find(t=>t.type==='page').webSocketDebuggerUrl);
  await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});
  socket.onmessage=event=>{const message=JSON.parse(event.data);if(message.id && pending.has(message.id)){const value=pending.get(message.id);pending.delete(message.id);clearTimeout(value.timeout);if(message.error)value.reject(new Error(message.error.message));else value.resolve(message.result);}};
  await send('Page.enable');await send('Runtime.enable');await send('Page.navigate',{url:origin+base});await wait('!!document.getElementById("signin")','login page');
  assert(await evaluate('document.getElementById("workspace").hidden && document.getElementById("navigation").hidden'),'private screens hidden before sign-in');
  await evaluate('document.getElementById("signin").click()');await wait('!document.getElementById("workspace").hidden','OAuth popup sign-in');
  assert(oauth.exchange && crypto.createHash('sha256').update(oauth.exchange.code_verifier).digest('base64url')===oauth.query.code_challenge,'same-origin OAuth popup completes S256 PKCE');
  assert(await evaluate('localStorage.length===0 && sessionStorage.length===0 && !location.href.includes("token")'),'no tokens in browser storage or URLs');
  for(const feature of features){await click(feature);assert(await evaluate('!document.getElementById("workspace").hidden'),'screen opens: '+feature);}
  historySettings=false;await click('history');
  assert(await evaluate('document.getElementById("content").textContent.includes("Collector settings are managed on the host") && document.getElementById("content").textContent.includes("Remote-acceptance observations")'),'host-managed collector settings do not hide a working dashboard');
  for(const failure of [{status:404,error:'disabled',text:'Delivery history is not connected'},{status:502,error:'history_unavailable',text:'The history collector could not be reached or verified'},{status:403,error:'operator_not_allowed',text:'not authorized by the history connection policy'}]){
    historyFailure=failure;await click('history');
    assert(await evaluate(`document.getElementById('content').textContent.includes(${JSON.stringify(failure.text)}) && !document.getElementById('workspace').hidden`),'specific history setup failure: '+failure.error);
  }
  historyFailure=null;historySettings=true;
  await click('branding');await wait('!!document.querySelector("[data-field=\\"/title\\"]")','branding form');
  await evaluate(`(()=>{const input=document.querySelector('[data-field="/title"]');input.value='<img src=x onerror=window.poisoned=1>';document.querySelector('#content form').requestSubmit();})()`);
  await wait('document.getElementById("confirmation").open','save confirmation');
  assert(await evaluate('document.getElementById("confirmation-submit").disabled'),'mutation requires explicit confirmation');
  await evaluate('(()=>{const input=document.getElementById("confirmation-value");input.value="SAVE";input.dispatchEvent(new Event("input"));document.getElementById("confirmation-form").requestSubmit();})()');
  await wait('document.getElementById("message").textContent.includes("Configuration saved")','saved pending restart');
  assert(writes[0]?.body.confirmation==='SAVE' && writes[0]?.headers['x-community-action']==='confirm' && writes[0]?.headers.origin===origin,'save sends JSON, pinned browser Origin and CSRF header');
  assert(Object.keys(writes[0].body.changes).join()==='/title' && !('path' in writes[0].body),'editor submits only changed approved fields');
  assert(await evaluate('window.poisoned===undefined && !document.querySelector("#content img")'),'untrusted text is never rendered as HTML');
  await click('backups');await evaluate('[...document.querySelectorAll("#content button")].find(b=>b.textContent==="Run action").click()');
  await wait('document.getElementById("confirmation").open','action confirmation');
  await evaluate('(()=>{const input=document.getElementById("confirmation-value");input.value="backup-check";input.dispatchEvent(new Event("input"));document.getElementById("confirmation-form").requestSubmit();})()');
  await wait('document.getElementById("content").textContent.includes("Accepted by systemd")','accepted action');
  assert(writes[1]?.body.confirmation==='backup-check' && /^[a-f0-9]{32}$/.test(writes[1]?.body.request_id),'fixed action has a unique confirmation-bound request ID');
  delayed=true;await evaluate('document.querySelector("[data-page=branding]").click()');await pause(100);
  await evaluate('document.getElementById("logout").click()');held.splice(0).forEach(resume=>resume());delayed=false;await pause(150);
  assert(await evaluate('document.getElementById("workspace").hidden && document.getElementById("content").children.length===0'),'logout clears private state and rejects late responses');
  await evaluate(`document.getElementById('api-key').value=${JSON.stringify(viewer)};document.getElementById('key-form').requestSubmit()`);await wait('!document.getElementById("workspace").hidden','read-only native key sign-in');
  await click('branding');assert(await evaluate('[...document.querySelectorAll("#content input,#content button[type=submit]")].every(n=>n.disabled)'),'read-only operator cannot edit or save');
  await click('backups');assert(await evaluate('[...document.querySelectorAll("#content button")].find(b=>b.textContent==="Run action").disabled'),'read-only operator cannot start a job');
  await click('overview');
  for(const width of [1280,390]) {
    await send('Emulation.setDeviceMetricsOverride',{width,height:1000,deviceScaleFactor:1,mobile:false});await pause(100);
    assert(await evaluate('document.documentElement.scrollWidth<=innerWidth'),'responsive layout: '+width+'px');
    const shot=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});fs.writeFileSync(path.join(temporary,'management-'+width+'.png'),Buffer.from(shot.data,'base64'),{mode:0o600});report.viewports.push(width);
  }
  await evaluate('window.dispatchEvent(new Event("pagehide"))');assert(await evaluate('document.getElementById("workspace").hidden'),'page exit clears management access');
  report.passed=true;report.artifact_directory=temporary;
  const output=process.argv[2];if(output)fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n',{mode:0o600});
  console.log(JSON.stringify(report,null,2));
} catch(error) {report.passed=false;report.error=error.message;console.log(JSON.stringify(report,null,2));process.exitCode=1;}
finally {if(socket)socket.close();for(const item of pending.values()){clearTimeout(item.timeout);item.reject(new Error('test ended'));}if(browser){browser.kill('SIGTERM');await new Promise(resolve=>browser.once('exit',resolve));}await new Promise(resolve=>server.close(resolve));}
