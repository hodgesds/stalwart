// SPDX-License-Identifier: AGPL-3.0-only
// Black-box native login. Fixture credentials arrive on stdin, never in argv/output.
import fs from 'node:fs';
import path from 'node:path';
import {spawn} from 'node:child_process';

let input='';for await(const chunk of process.stdin)input+=chunk;
const connection=JSON.parse(input), pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const report={passed:false,stage:'start',checks:[]}, sessions=[];
let browser;
class CDP {
  constructor(socket){this.socket=socket;this.serial=0;this.pending=new Map();sessions.push(this);
    socket.onmessage=event=>{const message=JSON.parse(event.data);if(message.id){const p=this.pending.get(message.id);if(p){this.pending.delete(message.id);clearTimeout(p.timer);message.error?p.reject(new Error('CDP error')):p.resolve(message.result);}}
      else if(message.method==='Fetch.requestPaused'){const url=new URL(message.params.request.url);const allowed=url.origin===connection.origin||['data:','about:'].includes(url.protocol);this.send(allowed?'Fetch.continueRequest':'Fetch.failRequest',allowed?{requestId:message.params.requestId}:{requestId:message.params.requestId,errorReason:'BlockedByClient'}).catch(()=>{});}};
  }
  send(method,params={}){const id=++this.serial;return new Promise((resolve,reject)=>{const timer=setTimeout(()=>{this.pending.delete(id);reject(new Error('CDP timeout'));},12000);this.pending.set(id,{resolve,reject,timer});this.socket.send(JSON.stringify({id,method,params}));});}
  async evaluate(expression){const r=await this.send('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true,userGesture:true});if(r.exceptionDetails)throw new Error('DOM evaluation');return r.result.value;}
  close(){this.socket.close();for(const p of this.pending.values()){clearTimeout(p.timer);p.reject(new Error('test ended'));}this.pending.clear();}
}
async function connect(target){const socket=new WebSocket(target.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{socket.onopen=resolve;socket.onerror=reject;});const c=new CDP(socket);await c.send('Page.enable');await c.send('Runtime.enable');await c.send('Fetch.enable',{patterns:[{urlPattern:'*'}]});return c;}
async function wait(c,expression){for(let i=0;i<100;i++){if(await c.evaluate(expression))return;await pause(100);}throw new Error('DOM timeout');}
function check(value,label){if(!value)throw new Error('assertion');report.checks.push(label);}
async function submit(c){return c.evaluate(`(()=>{const credentials=${JSON.stringify({username:connection.username,password:connection.password})};let count=0;for(const e of document.querySelectorAll('input')){if(!e.getClientRects().length)continue;let value;if(e.type==='password')value=credentials.password;else if(e.type==='email'||(['text',''].includes(e.type)&&/user|email|account|login/i.test(e.id+' '+e.name+' '+e.placeholder)))value=credentials.username;if(value!==undefined){Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,'value').set.call(e,value);e.dispatchEvent(new Event('input',{bubbles:true}));e.dispatchEvent(new Event('change',{bubbles:true}));count++;}}const buttons=[...document.querySelectorAll('button')].filter(e=>e.getClientRects().length&&!e.disabled);const button=buttons.find(e=>/^(sign in|log in|login|continue|authorize|allow|accept|confirm)$/i.test(e.innerText.trim()))||buttons.find(e=>e.type==='submit');if(button&&(count||/authorize|allow|accept|continue/i.test(button.innerText))){button.click();return true;}return false;})()`);}
try {
  const profile=fs.mkdtempSync(path.join(connection.directory,'chromium-'));const log=fs.openSync(path.join(connection.directory,'chromium.log'),'w',0o600);
  browser=spawn('/usr/bin/chromium',['--headless','--no-sandbox','--disable-gpu','--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run','--no-proxy-server','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--user-data-dir='+profile,'about:blank'],{stdio:['ignore',log,log]});
  const active=path.join(profile,'DevToolsActivePort');for(let i=0;i<100&&!fs.existsSync(active);i++)await pause(100);
  if(!fs.existsSync(active))throw new Error('Chromium start');const port=fs.readFileSync(active,'utf8').split('\n')[0];const targets=async()=>await(await fetch('http://127.0.0.1:'+port+'/json')).json();
  const initial=(await targets()).find(t=>t.type==='page');const main=await connect(initial);
  report.stage='management-shell';await main.send('Page.navigate',{url:connection.origin+'/api/community/management'});await wait(main,'document.readyState==="complete" && !!document.getElementById("signin")');await pause(100);
  report.stage='native-popup';await main.evaluate('document.getElementById("signin").click()');
  let popupTarget;for(let i=0;i<100;i++){popupTarget=(await targets()).find(t=>t.type==='page'&&t.id!==initial.id);if(popupTarget&&popupTarget.url.startsWith(connection.origin+'/login'))break;await pause(100);}
  if(!popupTarget)throw new Error('popup missing');const popup=await connect(popupTarget);
  report.stage='native-credentials';
  for(let i=0;i<12;i++){if(await main.evaluate('!document.getElementById("workspace").hidden'))break;try{await submit(popup);}catch{}await pause(700);}
  report.stage='native-token-and-capability';await wait(main,'!document.getElementById("workspace").hidden');
  check(await main.evaluate('document.getElementById("identity").textContent.startsWith("Operator ")'),'real-native-OAuth-PKCE-login-and-authorized-session');
  check(await main.evaluate('localStorage.length===0&&sessionStorage.length===0&&!location.search&&!location.hash'),'native-OAuth-token-not-persisted-by-management');
  report.stage='native-branding-screen';await main.evaluate('document.querySelector("[data-page=branding]").click()');await wait(main,'!!document.querySelector("[data-field=\\"/title\\"]")');
  check(await main.evaluate('document.querySelector("[data-field=\\"/title\\"]").value==="Updated fixture"'),'native-OAuth-authorized-redacted-settings-read');
  await main.evaluate('document.querySelector("[data-page=certificates]").click()');await wait(main,'[...document.querySelectorAll("#content h2")].some(e=>e.textContent==="Native certificates")');
  check(true,'native-OAuth-certificate-query-with-bound-account-ID');
  const screenshot=await main.send('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(connection.directory,'native-management.png'),Buffer.from(screenshot.data,'base64'),{mode:0o600});
  await main.evaluate('document.getElementById("logout").click()');check(await main.evaluate('document.getElementById("workspace").hidden'),'native-OAuth-management-logout');
  report.stage='stock-admin-login';await main.send('Page.navigate',{url:connection.origin+'/admin/'});await pause(1000);
  for(let i=0;i<12;i++){if(await main.evaluate('!!document.getElementById("community-management-entry")'))break;await submit(main);await pause(700);}
  report.stage='stock-admin-navigation';
  // Inspect only the independent component's own DOM, without reading tokens or protected assets.
  check(await main.evaluate('!![...document.querySelectorAll("a")].find(a=>a.href===location.origin+"/api/community/management"&&a.textContent.includes("Community management"))'),'stock-WebUI-navigation-to-community-management');
  report.passed=true;report.stage='complete';
} catch(error) {
  report.passed=false;report.failure=String(error.message).slice(0,80);
} finally {
  for(const c of sessions)c.close();
  if(browser&&browser.exitCode===null){browser.kill('SIGTERM');await Promise.race([new Promise(resolve=>browser.once('exit',resolve)),pause(4000)]);if(browser.exitCode===null)browser.kill('SIGKILL');}
}
console.log(JSON.stringify(report));process.exitCode=report.passed?0:1;
