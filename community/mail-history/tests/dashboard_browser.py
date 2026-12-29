#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Exercise the real dashboard JS with synthetic fetch responses; no mail/network."""
import html
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MOCK = r"""
window.fixture={requests:[],acked:false,failAck:false,slowDashboard:false,denyNext:false,slowDetail:false,rejectAck:false,slowAck:false};
const response=(status,data)=>({ok:status===200,status,json:async()=>data});
const alert=()=>({id:1,source:'source-a',condition:'capacity_pressure',episode:1,status:'open',severity:'warning',revision:fixture.acked?2:1,opened_at:1,observed_at:2,resolved_at:null,acknowledged_at:fixture.acked?2:null,details:{observation:'<img src=x onerror="window.rendered=true">'}});
window.fetch=async(path,options)=>{
 fixture.requests.push({path,...options});const input=options.body?JSON.parse(options.body):{};
 if(path.endsWith('/dashboard')){
  const denied=fixture.denyNext;fixture.denyNext=false;
  const source=options.headers.Authorization.endsWith('b')?'source-b':'source-a';
  const data={source:source+' '+ 's'.repeat(64)+' <img src=x onerror="window.rendered=true">',summary:{window_minutes:input.window_minutes,sampled_events:2,sample_limit:5000,truncated:true,event_observations:{'<img src=x onerror="window.rendered=true">':2},server_acceptance_observations:1,failure_observations:1,unattributed_records:1},status:{stored_rows_including_pending_expiry:90,source_row_limit:100},alert_policy:{enabled:true,window_minutes:15},last_alert_evaluation:2,alerts:{open:[alert()],resolved:[],next_before_id:4}};
  if(fixture.slowDashboard){fixture.slowDashboard=false;await new Promise(resolve=>fixture.releaseDashboard=resolve);}
  return response(denied?401:200,data);
 }
 if(path.endsWith('/ack')){
  const rejected=fixture.rejectAck;fixture.rejectAck=false;
  if(fixture.slowAck){fixture.slowAck=false;await new Promise(resolve=>fixture.releaseAck=resolve);}
  if(rejected)return response(401,{});
  if(!['Bearer '+'c'.repeat(64),'Bearer '+'d'.repeat(64)].includes(options.headers.Authorization))return response(401,{});
  fixture.acked=true;if(fixture.failAck){fixture.failAck=false;throw new Error('synthetic lost response');}
  return response(200,{alert:alert(),receipt:{request_id:input.request_id}});
 }
 if(path.endsWith('/alerts/query'))return response(200,{open:[alert()],resolved:[{...alert(),id:3,status:'resolved',resolved_at:3}],next_before_id:null});
 if(path.endsWith('/alerts/1')){const value={alert:alert(),events:[{event:'opened',revision:1}]};if(fixture.slowDetail){fixture.slowDetail=false;await new Promise(resolve=>fixture.releaseDetail=resolve);}return response(200,value);}
 throw new Error('Unexpected synthetic request');
};
"""
CHECKS = r"""
const $=id=>document.getElementById(id),assert=(value,reason)=>{if(!value)throw new Error(reason);};
const until=async test=>{for(let i=0;i<150;i++){if(test())return;await new Promise(resolve=>setTimeout(resolve,10));}throw new Error('Timed out waiting for dashboard');};
const connect=async(char,operator=null)=>{$('token').value=char.repeat(64);$('acknowledgement-token').value=operator?operator.repeat(64):'';$('connect').requestSubmit();await until(()=>!$('private').hidden&&!$('refresh').disabled);};
const ack=()=>Array.from($('active-alerts').querySelectorAll('button')).find(button=>button.textContent==='Acknowledge');
await connect('a');assert($('token').value===''&&$('acknowledgement-token').value==='','Clear both credential fields after opening');
assert(document.documentElement.scrollWidth<=innerWidth,'Long source IDs fit the viewport');assert(ack().disabled,'Read-only access disables acknowledgement controls');const callsBefore=fixture.requests.length;ack().click();assert(fixture.requests.length===callsBefore,'Read credentials never reach the acknowledgement endpoint');
await connect('a','c');assert(!ack().disabled,'A separate optional acknowledgement credential enables the action');
assert($('source').textContent.includes('<img'),'Render untrusted source strings as text');
assert(!document.querySelector('img')&&!window.rendered,'Never interpret source, event or alert data as HTML');
assert($('sample-note').textContent.includes('partial')&&$('sample-note').textContent.includes('not message'),'Explain sampled observations and limits');
const request=fixture.requests.find(call=>call.path.endsWith('/dashboard'));
assert(request.headers.Authorization==='Bearer '+'a'.repeat(64)&&request.credentials==='omit'&&request.cache==='no-store'&&request.redirect==='error','Memory-only auth without ambient cookies or redirects');
assert(localStorage.length===0&&sessionStorage.length===0&&!location.href.includes('aaaa'),'No persisted or URL credential');
fixture.failAck=true;ack().click();await until(()=>$('message').textContent.includes('lost response'));ack().click();await until(()=>$('active-alerts').textContent.includes('Acknowledged'));
const acknowledgements=fixture.requests.filter(call=>call.path.endsWith('/ack')).map(call=>JSON.parse(call.body));
assert(acknowledgements.length===2&&acknowledgements[0].request_id===acknowledgements[1].request_id,'Lost acknowledgement responses retain their operation ID');
assert(fixture.requests.filter(call=>call.path.endsWith('/ack')).every(call=>call.headers.Authorization==='Bearer '+'c'.repeat(64)),'Only the separate acknowledgement credential authorizes writes');
assert(fixture.requests.filter(call=>!call.path.endsWith('/ack')).every(call=>call.headers.Authorization==='Bearer '+'a'.repeat(64)),'Acknowledgement credentials never authorize reads');
$('older').click();await until(()=>$('resolved-alerts').children.length===1);assert($('older').hidden,'Bounded older-history pagination');
fixture.slowDashboard=true;$('window').value='15';$('window').dispatchEvent(new Event('change'));await until(()=>fixture.releaseDashboard);
$('window').value='60';$('window').dispatchEvent(new Event('change'));await until(()=>!$('refresh').disabled);fixture.releaseDashboard();fixture.releaseDashboard=null;await new Promise(resolve=>setTimeout(resolve,30));
assert($('sample-note').textContent.includes('60 minutes'),'Late older windows cannot replace the current window');
fixture.slowDetail=true;Array.from($('active-alerts').querySelectorAll('button')).find(button=>button.textContent==='View lifecycle').click();await until(()=>fixture.releaseDetail);$('clear').click();fixture.releaseDetail();fixture.releaseDetail=null;await new Promise(resolve=>setTimeout(resolve,20));
assert($('private').hidden&&$('alert-detail').hidden&&$('alert-detail').textContent==='','Late lifecycle responses cannot restore cleared data');
await connect('a');fixture.slowDashboard=true;fixture.denyNext=true;$('refresh').click();await until(()=>fixture.releaseDashboard);await connect('b');fixture.releaseDashboard();fixture.releaseDashboard=null;await new Promise(resolve=>setTimeout(resolve,30));
assert(!$('private').hidden&&$('source').textContent.startsWith('Source: source-b'),'An old unauthorized response cannot clear replacement source access');
fixture.slowDashboard=true;$('refresh').click();await until(()=>fixture.releaseDashboard);$('clear').click();fixture.releaseDashboard();fixture.releaseDashboard=null;await new Promise(resolve=>setTimeout(resolve,20));
assert($('private').hidden&&$('active-alerts').textContent===''&&$('metrics').textContent==='','Late dashboard responses cannot restore cleared data');
fixture.acked=false;await connect('a','c');fixture.rejectAck=true;ack().click();await until(()=>$('message').textContent.includes('Read access remains available'));assert(!$('private').hidden&&ack().disabled,'An expired acknowledgement token disables writes while preserving read access');
await connect('a','c');fixture.slowAck=true;fixture.rejectAck=true;ack().click();await until(()=>fixture.releaseAck);await connect('b','d');fixture.releaseAck();fixture.releaseAck=null;await new Promise(resolve=>setTimeout(resolve,30));assert(!$('private').hidden&&!ack().disabled&&$('source').textContent.startsWith('Source: source-b'),'An old acknowledgement denial cannot clear replacement credentials');
dispatchEvent(new Event('pagehide'));assert($('private').hidden&&$('source').textContent===''&&$('acknowledgement-token').value==='','Page hide clears both credentials');
"""


def main():
    browser = shutil.which("chromium") or shutil.which("chromium-browser")
    if not browser:
        raise SystemExit("Chromium is required")
    with tempfile.TemporaryDirectory(prefix="community-mail-dashboard-browser-") as directory:
        private = Path(directory)
        result_script = "(async()=>{try{" + CHECKS + "const n=document.createElement('pre');n.id='fixture-result';n.textContent='PASS';document.body.append(n);}catch(error){const n=document.createElement('pre');n.id='fixture-result';n.textContent='FAIL: '+error.stack;document.body.append(n);}})();"
        (private / "checks.js").write_text(result_script)
        page = (ROOT / "web/index.html").read_text().replace('<script src="/dashboard.js" defer></script>', '<script>' + MOCK + '</script><script src="' + (ROOT / "web/dashboard.js").as_uri() + '" defer></script><script src="' + (private / "checks.js").as_uri() + '" defer></script>').replace('href="/dashboard.css"', 'href="' + (ROOT / "web/dashboard.css").as_uri() + '"')
        (private / "index.html").write_text(page)
        for width in (1280, 390):
            result = subprocess.run([browser, "--headless", "--no-sandbox", "--disable-gpu", "--disable-extensions", "--disable-background-networking", "--no-first-run", "--no-default-browser-check", "--user-data-dir=" + str(private / ("profile-"+str(width))), "--window-size="+str(width)+",1200", "--dump-dom", "--virtual-time-budget=10000", (private / "index.html").as_uri()], capture_output=True, text=True, timeout=45)
            marker = '<pre id="fixture-result">'
            if marker not in result.stdout:
                raise SystemExit("Browser fixture did not finish: " + result.stderr[-1000:])
            outcome = html.unescape(result.stdout.split(marker, 1)[1].split("</pre>", 1)[0])
            print("dashboard ("+str(width)+"px): " + outcome)
            if result.returncode or outcome != "PASS":
                raise SystemExit(1)



if __name__ == "__main__":
    main()
