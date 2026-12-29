#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Run the independently authored console in Chromium with synthetic reads."""
from pathlib import Path
import html
import shutil
import subprocess
import tempfile
ROOT = Path(__file__).resolve().parent
MOCK = r'''
window.fixture={calls:[],slow:false,deny:false};
const response=(status,data)=>({ok:status===200,status,json:async()=>data});
window.fetch=async(path,options)=>{
 fixture.calls.push({path,...options});
 if(path.endsWith('/branding'))return response(200,{title:'<b>Independent console</b>',has_logo:false});
 if(path.includes('/metrics')){
  const denied=fixture.deny;fixture.deny=false;
  const value={instance:'instance <img src=x onerror="window.executed=true">',source:'source-a',data:{summary:{window_minutes:Number(new URL('http://localhost'+path).searchParams.get('window_minutes')),server_acceptance_observations:1,failure_observations:2,unattributed_records:0,sampled_events:3,sample_limit:5000,truncated:true},status:{stored_rows_including_pending_expiry:4,source_row_limit:100},alerts:{open:[{id:1,condition:'<img src=x onerror="window.executed=true">',status:'open',severity:'warning',episode:1}],resolved:[],next_before_id:5}}};
  if(fixture.slow){fixture.slow=false;await new Promise(resolve=>fixture.release=resolve);}
  return response(denied?403:200,value);
 }
 if(path.includes('/history?'))return response(200,{data:{events:[{event:'<img src=x onerror="window.executed=true">',observed_at_unix:1,queue_ref:'a'.repeat(64),smtp_code:250}],next_after_id:null}});
 if(path.includes('/alerts?'))return response(200,{data:{open:[],resolved:[{id:2,condition:'resolved fixture',status:'resolved',severity:'warning',episode:1}],next_before_id:null}});
 if(path.endsWith('/alerts/1'))return response(200,{data:{alert:{condition:'<b>text</b>'},events:[]}});
 throw new Error('Unexpected console route');
};
'''
CHECKS = r'''
const $=id=>document.getElementById(id),assert=(value,message)=>{if(!value)throw new Error(message);};
const wait=async test=>{for(let i=0;i<150;i++){if(test())return;await new Promise(resolve=>setTimeout(resolve,10));}throw new Error('Console fixture timeout');};
const connect=async suffix=>{$('key').value='API_'+suffix.repeat(38);$('connect').requestSubmit();await wait(()=>!$('private').hidden&&!$('refresh').disabled);};
await connect('a');
assert($('key').value==='','Password field clears after opening');
assert($('title').textContent==='<b>Independent console</b>','Brand title is rendered as text');
assert($('instance').textContent.includes('<img'),'Untrusted instance labels remain literal text');
assert(!document.querySelector('img:not([hidden])')&&!window.executed,'No untrusted markup is interpreted');
assert($('sample').textContent.includes('Partial')&&$('sample').textContent.includes('not unique-message'),'Explain sample and observation limits');
assert(!document.querySelector('button[data-write]'),'No write controls');
assert(fixture.calls.filter(call=>!call.path.endsWith('/branding')).every(call=>call.method==='GET'&&call.credentials==='omit'&&call.cache==='no-store'&&call.redirect==='error'&&call.headers.Authorization==='Bearer API_'+'a'.repeat(38)),'GET-only native key requests omit cookies and reject redirects');
assert(localStorage.length===0&&sessionStorage.length===0&&!location.href.includes('API_'),'No browser or URL credential persistence');
assert(document.documentElement.scrollWidth<=innerWidth,'Console fits mobile viewport');
$('alerts').querySelector('button').click();await wait(()=>!$('alert-detail').hidden);assert($('alert-detail').textContent.includes('<b>text</b>'),'Lifecycle content is text');
$('older-alerts').click();await wait(()=>$('alerts').textContent.includes('resolved fixture'));assert($('older-alerts').hidden,'Resolved alert pagination is bounded');
fixture.slow=true;$('refresh').click();await wait(()=>fixture.release);$('logout').click();fixture.release();fixture.release=null;await new Promise(resolve=>setTimeout(resolve,30));assert($('private').hidden&&$('metrics').textContent===''&&$('history').textContent==='','Late responses cannot restore logged-out data');
await connect('a');fixture.slow=true;fixture.deny=true;$('refresh').click();await wait(()=>fixture.release);await connect('b');fixture.release();fixture.release=null;await new Promise(resolve=>setTimeout(resolve,30));assert(!$('private').hidden,'An old access denial cannot clear a replacement login');
fixture.deny=true;$('refresh').click();await wait(()=>$('private').hidden);assert($('message').textContent.includes('denied'),'Current operator denial clears private state');
await connect('a');dispatchEvent(new Event('pagehide'));assert($('private').hidden&&$('key').value===''&&$('source').textContent==='','Page exit clears credentials and private state');
'''
def main():
    browser=shutil.which('chromium') or shutil.which('chromium-browser')
    if not browser: raise SystemExit('Chromium required')
    with tempfile.TemporaryDirectory(prefix='native-operations-browser-') as directory:
        private=Path(directory)
        script="(async()=>{try{"+CHECKS+"const e=document.createElement('pre');e.id='result';e.textContent='PASS';document.body.append(e);}catch(error){const e=document.createElement('pre');e.id='result';e.textContent='FAIL: '+error.stack;document.body.append(e);}})();"
        (private/'checks.js').write_text(script)
        page=(ROOT/'web/index.html').read_text().replace('<script src="/api/community/operations/console.js" defer></script>','<script>'+MOCK+'</script><script src="'+(ROOT/'web/console.js').as_uri()+'" defer></script><script src="'+(private/'checks.js').as_uri()+'" defer></script>').replace('href="/api/community/operations/console.css"','href="'+(ROOT/'web/console.css').as_uri()+'"').replace('<link rel="stylesheet" href="/api/community/operations/theme.css">','')
        (private/'index.html').write_text(page)
        for width in (1280,390):
            run=subprocess.run([browser,'--headless','--no-sandbox','--disable-gpu','--disable-extensions','--disable-background-networking','--no-first-run','--no-default-browser-check','--user-data-dir='+str(private/('profile-'+str(width))),'--window-size='+str(width)+',1200','--dump-dom','--virtual-time-budget=10000',(private/'index.html').as_uri()],capture_output=True,text=True,timeout=45)
            marker='<pre id="result">'
            if marker not in run.stdout: raise SystemExit('Browser fixture did not finish: '+run.stderr[-1000:])
            result=html.unescape(run.stdout.split(marker,1)[1].split('</pre>',1)[0]);print(str(width)+'px: '+result)
            if run.returncode or result!='PASS': raise SystemExit(1)
if __name__=='__main__':main()
