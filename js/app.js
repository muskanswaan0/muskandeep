// UI wiring. Uses functions from logic.js and ports.js.
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function toast(msg){const t=$('toast');t.textContent=msg||'Copied!';t.classList.add('show');setTimeout(()=>t.classList.remove('show'),1300);}
async function copyText(txt){
  try{await navigator.clipboard.writeText(txt);}
  catch(e){const a=document.createElement('textarea');a.value=txt;document.body.appendChild(a);a.select();try{document.execCommand('copy');}catch(_){}a.remove();}
  toast();
}

// ================= navigation =================
const TITLES={dash:'Dashboard',pw:'Password Strength',url:'URL Checker',hash:'Hash Generator',gen:'Password Generator',port:'Port Scanner',viva:'How it works'};
function showTab(name){
  document.querySelectorAll('#tabs button').forEach(x=>x.classList.toggle('active',x.dataset.tab===name));
  document.querySelectorAll('.panel').forEach(x=>x.classList.toggle('active',x.id==='tab-'+name));
  $('pageTitle').textContent=TITLES[name]||'ShieldX';
  window.scrollTo(0,0);
}
document.querySelectorAll('#tabs button').forEach(b=>b.addEventListener('click',()=>showTab(b.dataset.tab)));
document.querySelectorAll('[data-go]').forEach(b=>b.addEventListener('click',()=>showTab(b.dataset.go)));

// ================= dashboard: counters, feed, tip, clock =================
const STAT={pw:0,url:0,hash:0,gen:0,port:0};
const FEED=[];
const pad2=n=>String(n).padStart(2,'0');
const hhmm=d=>pad2(d.getHours())+':'+pad2(d.getMinutes());
function bump(key,text,cls){
  STAT[key]++;
  $({pw:'cPw',url:'cUrl',hash:'cHash',gen:'cGen',port:'cPort'}[key]).textContent=STAT[key];
  FEED.unshift({text:text,cls:cls||'',time:hhmm(new Date())});
  if(FEED.length>8) FEED.pop();
  $('feed').innerHTML=FEED.map(f=>'<li><i class="fd '+f.cls+'"></i><span>'+esc(f.text)+'</span><time>'+f.time+'</time></li>').join('');
}
function tickClock(){
  const d=new Date();
  $('clock').textContent=d.toLocaleDateString(undefined,{weekday:'short',day:'numeric',month:'short'})+'  '+hhmm(d);
  const h=d.getHours();
  $('greet').textContent=(h<12?'Good morning':h<17?'Good afternoon':'Good evening')+', welcome to ShieldX';
}
tickClock();setInterval(tickClock,30000);
const TIPS=[
  'Use a different password for every account. If one site leaks, the others stay safe.',
  'A long password beats a complex one. Four random words can be stronger than "P@ssw0rd!".',
  'Turn on two-factor authentication (2FA) for email and banking accounts.',
  'Check the web address before you log in. Fake sites often use names like paypa1 or amaz0n.',
  'Close ports you do not need. Every open port is one more door for an attacker.',
  'Compare the hash of a downloaded file with the one on the official site. If it differs, the file was changed.',
  'Never share an OTP or password with anyone, even if they say they are from the bank.',
  'Keep your software updated. Most attacks use bugs that already have a fix.'
];
let tipI=Math.floor(Math.random()*TIPS.length);
function showTip(){$('tipTxt').textContent=TIPS[tipI%TIPS.length];}
$('tipNext').onclick=()=>{tipI++;showTip();};
showTip();

// ================= server status (needed for the Port Scanner) =================
let serverUp=false;
async function pingServer(){
  let up=false;
  if(location.protocol==='http:'||location.protocol==='https:'){
    try{const r=await fetch('/api/ping',{cache:'no-store'});const j=await r.json();up=!!(j&&j.ok);}catch(e){up=false;}
  }
  serverUp=up;
  $('srvDot').className='dot '+(up?'on':'off');
  $('srvTxt').textContent=up?'Scanner server online':'Scanner server offline';
  $('portOffline').hidden=up;
  if(!up){
    $('portOfflineMsg').innerHTML=location.protocol==='file:'
      ?'You opened this page as a file. Open a terminal in the ShieldX folder, run <code>node server.js</code>, then open <code>http://localhost:3000</code> in your browser.'
      :'Open a terminal in the ShieldX folder and run <code>node server.js</code>, then reload this page.';
  }
}
pingServer();setInterval(pingServer,8000);

// ================= 1. password strength =================
function renderPw(){
  const r=analyzePassword($('pwIn').value);
  if(!r){
    $('pwBar').style.width='0';$('pwLabel').textContent='Waiting for input';$('pwLabel').style.color='';
    ['pwBits','pwLen','pwTime'].forEach(i=>$(i).textContent='-');
    $('pwChecks').innerHTML='';$('pwTips').innerHTML='';return null;
  }
  $('pwBar').style.width=Math.max(r.pct,4)+'%';$('pwBar').style.background=r.color;
  $('pwLabel').textContent=r.level;$('pwLabel').style.color=r.color;
  $('pwBits').textContent=r.bits+' bits';$('pwLen').textContent=r.length;$('pwTime').textContent=r.time;
  $('pwChecks').innerHTML=r.checks.map(c=>'<li><span class="'+(c.ok?'ok':'no')+'">'+(c.ok?'&#10003;':'&#10007;')+'</span> '+c.text+'</li>').join('');
  $('pwTips').innerHTML='<b>Suggestions</b><ul class="list">'+r.tips.map(t=>'<li class="wn">&#9888; '+esc(t)+'</li>').join('')+'</ul>';
  return r;
}
$('pwIn').addEventListener('input',renderPw);
// counted once the user finishes typing (change event = field loses focus / Enter)
$('pwIn').addEventListener('change',()=>{const r=renderPw();if(r)bump('pw','Checked a password: '+r.level,r.pct>=60?'safe':r.pct>=35?'warn':'bad');});
$('pwShow').onclick=()=>{const i=$('pwIn');const h=i.type==='password';i.type=h?'text':'password';$('pwShow').textContent=h?'Hide':'Show';};

// ================= 2. url checker =================
function renderUrl(){
  const r=analyzeURL($('urlIn').value);
  const out=$('urlOut');
  if(!r){out.innerHTML='';return null;}
  if(r.invalid){out.innerHTML='<div class="verdict inv"><h3>Invalid URL</h3><p>That does not look like a valid web address.</p></div>';return r;}
  let h='<div class="verdict '+r.cls+'"><h3>'+(r.cls==='safe'?'&#9989; ':r.cls==='warn'?'&#9888;&#65039; ':'&#128721; ')+r.verdict+'</h3><div>Risk score: <b>'+r.score+' / 100</b></div>';
  if(r.assumed) h+='<div class="note">No scheme given, so https:// was assumed.</div>';
  h+='</div>';
  if(r.findings.length) h+='<b style="display:block;margin-top:16px">Red flags</b><ul class="list">'+r.findings.map(x=>'<li><span class="no">+'+x.pts+'</span> '+esc(x.text)+'</li>').join('')+'</ul>';
  if(r.good.length) h+='<b style="display:block;margin-top:10px">Positive signs</b><ul class="list">'+r.good.map(x=>'<li><span class="ok">&#10003;</span> '+esc(x)+'</li>').join('')+'</ul>';
  h+='<table><tr><th>Protocol</th><td class="mono">'+esc(r.parts.protocol)+'</td></tr><tr><th>Host</th><td class="mono">'+esc(r.parts.host)+'</td></tr><tr><th>Registered domain</th><td class="mono">'+esc(r.parts.domain)+'</td></tr><tr><th>Path / query</th><td class="mono">'+esc(r.parts.path.slice(0,200))+'</td></tr></table>';
  out.innerHTML=h;
  return r;
}
function runUrl(){
  const r=renderUrl();
  if(r&&!r.invalid) bump('url','Checked a URL: '+r.verdict,r.cls);
}
$('urlGo').onclick=runUrl;
$('urlIn').addEventListener('keydown',e=>{if(e.key==='Enter')runUrl();});
document.querySelectorAll('[data-ex]').forEach(b=>b.onclick=()=>{$('urlIn').value=b.dataset.ex;runUrl();});

// ================= 3. hash generator (file) =================
const MAX_FILE=100*1024*1024;
const H={start:null,ver:0,hist:[],lastRot:'',std:'',bytes:null,token:0};
const interval=()=>$('hDemo').checked?10000:60000;
const fmtSize=n=>n<1024?n+' bytes':n<1048576?(n/1024).toFixed(1)+' KB':(n/1048576).toFixed(2)+' MB';

function hashClearView(){
  H.start=null;H.ver=0;H.hist=[];H.lastRot='';H.std='';
  $('hStd').textContent='Choose a file to see its hash';$('hRot').textContent='-';$('hVer').textContent='version -';$('hSalt').textContent='';
  $('hHist').innerHTML='';$('hCount').textContent=Math.round(interval()/1000)+'s';$('hBar').style.width='100%';
  checkMatch();
}
async function hashReset(){
  if(!H.bytes){hashClearView();return;}
  const my=++H.token, algo=$('hAlgo').value, bytes=H.bytes;
  H.hist=[];H.ver=0;H.lastRot='';
  const std=await hashBytes(algo,bytes);
  if(my!==H.token) return;
  H.std=std;$('hStd').textContent=std;
  H.start=Date.now();H.ver=1;
  await hashCompute();
}
async function hashCompute(){
  if(!H.bytes||H.start===null) return;
  const myStart=H.start, myVer=H.ver, my=H.token, algo=$('hAlgo').value;
  const r=await rotatingHashBytes(algo,H.bytes,myStart);
  if(my!==H.token||myStart!==H.start) return; // stale result
  H.lastRot=r.hash;
  $('hRot').textContent=r.hash;$('hVer').textContent='version '+myVer;
  $('hSalt').textContent='Salt: '+r.salt;
  H.hist.unshift({v:myVer,salt:r.salt,h:r.hash});H.hist=H.hist.slice(0,6);
  $('hHist').innerHTML=H.hist.map(x=>'<tr><td>'+x.v+'</td><td class="mono">'+esc(x.salt)+'</td><td class="mono">'+x.h.slice(0,24)+'...</td></tr>').join('');
  checkMatch();
}
setInterval(()=>{
  if(H.start===null) return;
  const iv=interval(), now=Date.now();
  let el=now-H.start;
  if(el>=iv){H.start+=iv*Math.floor(el/iv);H.ver++;el=now-H.start;hashCompute();}
  const rem=Math.max(0,iv-el);
  $('hCount').textContent=Math.ceil(rem/1000)+'s';
  $('hBar').style.width=(rem/iv*100)+'%';
},200);

function looksLikeText(u8){
  const n=Math.min(u8.length,2048);
  for(let i=0;i<n;i++){const c=u8[i];if(c===0||(c<7)||(c>13&&c<32&&c!==27)) return false;}
  return true;
}
async function handleFile(file){
  $('hErr').textContent='';
  if(!file) return;
  if(file.size>MAX_FILE){$('hErr').textContent='File is too large ('+fmtSize(file.size)+'). Please choose a file under 100 MB.';return;}
  let buf;
  try{buf=await file.arrayBuffer();}
  catch(e){$('hErr').textContent='Could not read this file (is it a folder or locked by another program?).';return;}
  H.bytes=new Uint8Array(buf);
  $('fileInfo').hidden=false;
  $('fName').textContent=file.name;
  $('fMeta').textContent=fmtSize(file.size)+' | '+(file.type||'unknown type');
  if(H.bytes.length===0){$('fPreviewWrap').hidden=false;$('fPreview').textContent='(the file is empty)';}
  else if(looksLikeText(H.bytes)){
    $('fPreviewWrap').hidden=false;
    let t=new TextDecoder('utf-8').decode(H.bytes.subarray(0,1000));
    $('fPreview').textContent=t.length>200?t.slice(0,200)+'...':t;
  } else {$('fPreviewWrap').hidden=false;$('fPreview').textContent='(binary file, no readable text. The hash is made from its raw bytes.)';}
  await hashReset();
  bump('hash','Hashed file: '+file.name,'');
}
$('hFile').addEventListener('change',async e=>{
  const f=e.target.files&&e.target.files[0];
  await handleFile(f);
  e.target.value=''; // allows choosing the same file again
});
const drop=$('drop');
['dragenter','dragover'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.add('over');}));
['dragleave','drop'].forEach(ev=>drop.addEventListener(ev,e=>{e.preventDefault();drop.classList.remove('over');}));
drop.addEventListener('drop',e=>{const f=e.dataTransfer&&e.dataTransfer.files&&e.dataTransfer.files[0];if(f)handleFile(f);});
// stop the browser from opening a file dropped outside the box
['dragover','drop'].forEach(ev=>window.addEventListener(ev,e=>{if(!drop.contains(e.target))e.preventDefault();}));
$('fClear').onclick=()=>{
  H.bytes=null;H.token++;
  $('fileInfo').hidden=true;$('fPreviewWrap').hidden=true;$('hErr').textContent='';
  hashClearView();
};
$('hAlgo').addEventListener('change',hashReset);
$('hDemo').addEventListener('change',hashReset);
$('hCopy').onclick=()=>{if(H.lastRot)copyText(H.lastRot);};
$('hCopyStd').onclick=()=>{if(H.std)copyText(H.std);};
function checkMatch(){
  const m=$('hMatch');
  const v=$('hExp').value.replace(/\s+/g,'').toLowerCase();
  m.className='matchmsg';
  if(!v){m.textContent='';return;}
  if(!H.std){m.textContent='Choose a file first.';return;}
  if(v===H.std){m.textContent='Match: this is the standard hash of the file. The file is unchanged.';m.classList.add('good');}
  else if(v===H.lastRot){m.textContent='Match: this is the current rotating hash.';m.classList.add('good');}
  else{m.textContent='No match: the hash is different (wrong algorithm, wrong file, or the file was changed).';m.classList.add('badm');}
}
$('hExp').addEventListener('input',checkMatch);

// ================= 4. password generator =================
function renderGen(){
  const len=+$('gLen').value;
  $('gLenV').textContent=len;
  const r=generatePassword(len,{low:$('gLow').checked,up:$('gUp').checked,num:$('gNum').checked,sym:$('gSym').checked,avoidAmbiguous:$('gAmb').checked});
  if(!r){$('gErr').textContent='Select at least one character type.';$('gOut').textContent='-';return null;}
  $('gErr').textContent='';
  $('gOut').textContent=r.password;
  const a=analyzePassword(r.password);
  $('gBar').style.width=Math.min(100,Math.round(r.bits))+'%';$('gBar').style.background=a.color;
  $('gInfo').textContent=a.level+' | pool size '+r.poolSize+' | ~'+r.bits+' bits of entropy | crack time: '+formatTime(Math.pow(2,r.bits-1)/1e10);
  return r;
}
$('gGo').onclick=()=>{const r=renderGen();if(r)bump('gen','Generated a '+r.password.length+'-character password','safe');};
$('gLen').addEventListener('input',renderGen);
['gLow','gUp','gNum','gSym','gAmb'].forEach(i=>$(i).addEventListener('change',renderGen));
const gValid=()=>{const t=$('gOut').textContent;return t&&t!=='Click Generate'&&t!=='-'?t:null;};
$('gCopy').onclick=()=>{const t=gValid();if(t)copyText(t);};
$('gTest').onclick=()=>{const t=gValid();if(t){$('pwIn').value=t;renderPw();showTab('pw');}};
renderGen();

// ================= 5. port scanner =================
let scanning=false, scanAbort=null;
document.querySelectorAll('input[name=pMode]').forEach(r=>r.addEventListener('change',()=>{
  $('pRangeBox').hidden=document.querySelector('input[name=pMode]:checked').value!=='range';
}));
const P={rows:[],host:'',ip:'',ms:0,total:0,stopped:false};
const RISK_ORDER={high:0,medium:1,low:2,info:3};

function renderPortTable(){
  const showAll=$('pShowAll').checked;
  let rows=P.rows.slice().sort((a,b)=>a.port-b.port);
  const open=rows.filter(r=>r.status==='open');
  const list=showAll?rows:open;
  const cnt=s=>rows.filter(r=>r.status===s).length;
  $('sOpen').textContent=open.length;
  $('sHigh').textContent=open.filter(r=>r.risk==='high').length;
  $('sClosed').textContent=cnt('closed');
  $('sFilt').textContent=cnt('filtered');
  $('pTitle').textContent=showAll?'All scanned ports':'Open ports';
  if(!list.length){
    $('pBody').innerHTML='<tr><td colspan="5" class="mut">'+(showAll?'No ports scanned yet.':'No open ports found in this scan. Good news!')+'</td></tr>';
  } else {
    $('pBody').innerHTML=list.map(r=>{
      const isOpen=r.status==='open';
      return '<tr class="'+(isOpen?'row-open':'')+'"><td><b class="mono">'+r.port+'</b></td>'
        +'<td><span class="badge b-'+r.status+'">'+r.status+'</span></td>'
        +'<td>'+esc(r.service)+'</td>'
        +'<td>'+(isOpen?'<span class="badge r-'+r.risk+'">'+(r.risk==='info'?'unknown':r.risk)+'</span>':'<span class="r-none">-</span>')+'</td>'
        +'<td>'+(isOpen?esc(r.tip):'<span class="mut">-</span>')+'</td></tr>';
    }).join('');
  }
  const high=open.filter(r=>r.risk==='high');
  let s='Scanned '+rows.length+(P.total&&rows.length<P.total?' of '+P.total:'')+' ports on '+esc(P.host)+(P.ip&&P.ip!==P.host?' ('+esc(P.ip)+')':'')+' in '+(P.ms/1000).toFixed(1)+' s'+(P.stopped?' (stopped early)':'')+'. ';
  if(!open.length) s+='No open ports found.';
  else s+=open.length+' open port'+(open.length>1?'s':'')+' found'+(high.length?', '+high.length+' of them high risk ('+high.map(r=>r.port+' '+esc(r.service)).join(', ')+'). Close what you do not need.':'.');
  $('pSummary').innerHTML=s;
}
$('pShowAll').addEventListener('change',renderPortTable);

function setScanning(on){
  scanning=on;
  $('pGo').disabled=on;$('pStop').disabled=!on;
  $('pHost').disabled=on;
  $('pProg').hidden=!on&&$('pProg').hidden;
  $('pBar').parentElement.classList.toggle('scan',on);
}
$('pStop').onclick=()=>{if(scanAbort){P.stopped=true;scanAbort.abort();}};
$('pHost').addEventListener('keydown',e=>{if(e.key==='Enter'&&!scanning)$('pGo').click();});

$('pGo').onclick=async()=>{
  if(scanning) return;
  $('pErr').textContent='';
  const host=$('pHost').value.trim();
  if(!host||!/^[A-Za-z0-9.\-:]+$/.test(host)){$('pErr').textContent='Enter a valid host name or IP address, for example localhost or 192.168.1.1.';return;}
  const mode=document.querySelector('input[name=pMode]:checked').value;
  const pl=buildPortList(mode,$('pFrom').value,$('pTo').value);
  if(pl.error){$('pErr').textContent=pl.error;return;}
  await pingServer();
  if(!serverUp){$('pErr').textContent='The scanner server is not running. Start it with: node server.js';return;}

  const ports=pl.ports, chunk=mode==='common'?10:100;
  P.rows=[];P.host=host;P.ip='';P.ms=0;P.total=ports.length;P.stopped=false;
  scanAbort=new AbortController();
  setScanning(true);
  $('pProg').hidden=false;$('pResult').hidden=false;$('pBar').style.width='0';
  $('pProgTxt').textContent='Starting scan...';
  renderPortTable();
  const t0=Date.now();
  let failed=false;
  try{
    for(let i=0;i<ports.length;i+=chunk){
      const part=ports.slice(i,i+chunk);
      $('pProgTxt').textContent='Scanning ports '+part[0]+' to '+part[part.length-1]+'  ('+Math.min(i,ports.length)+' of '+ports.length+' done)';
      const r=await fetch('/api/scan?host='+encodeURIComponent(host)+'&ports='+part.join(','),{signal:scanAbort.signal,cache:'no-store'});
      let j=null;try{j=await r.json();}catch(_){}
      if(!r.ok||!j||!j.results){$('pErr').textContent=(j&&j.error)||'Scan failed (server error).';failed=true;break;}
      P.ip=j.ip;P.rows.push(...j.results);P.ms=Date.now()-t0;
      $('pBar').style.width=Math.round(Math.min(i+chunk,ports.length)/ports.length*100)+'%';
      renderPortTable();
    }
  }catch(e){
    if(e.name==='AbortError'){P.stopped=true;}
    else{$('pErr').textContent='Lost connection to the scanner server. Is "node server.js" still running?';failed=true;}
  }
  P.ms=Date.now()-t0;
  setScanning(false);
  $('pProg').hidden=true;
  if(failed&&!P.rows.length){$('pResult').hidden=true;return;}
  renderPortTable();
  if(!failed&&!P.stopped){
    const open=P.rows.filter(r=>r.status==='open');
    const high=open.filter(r=>r.risk==='high').length;
    bump('port','Scanned '+P.host+': '+open.length+' open port'+(open.length===1?'':'s'),high?'bad':open.length?'warn':'safe');
  }
};
