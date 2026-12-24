// Core security logic (no DOM). Loaded before app.js.
const COMMON = ['password','123456','12345678','123456789','1234567','12345','qwerty','qwerty123','abc123','111111','000000','iloveyou','admin','welcome','monkey','dragon','letmein','login','princess','football','baseball','master','sunshine','shadow','superman','batman','trustno1','passw0rd','password1','password123','admin123','root','toor','test','test123','guest','user','hello','hello123','india','india123','1q2w3e4r','1qaz2wsx','qazwsx','zaq12wsx','asdfgh','asdfghjkl','zxcvbnm','qwertyuiop','changeme','default','secret','freedom','whatever','cricket','krishna','ganesh','ramesh','sachin','computer','internet','google','facebook','pass','pass123','abcd1234','abcdef','iloveu','lovely','mypassword','aaaaaa','123123','654321','666666','121212','112233','987654321','1234567890','12341234','welcome1','welcome123','p@ssw0rd','p@ssword','admin@123'];
const KEYROWS = ['qwertyuiop','asdfghjkl','zxcvbnm','1234567890'];

function poolSize(pw){
  let n=0;
  if(/[a-z]/.test(pw)) n+=26;
  if(/[A-Z]/.test(pw)) n+=26;
  if(/[0-9]/.test(pw)) n+=10;
  if(/[^A-Za-z0-9]/.test(pw)) n+=33;
  return n;
}
function deLeet(s){return s.toLowerCase().replace(/0/g,'o').replace(/1/g,'i').replace(/3/g,'e').replace(/4/g,'a').replace(/5/g,'s').replace(/7/g,'t').replace(/@/g,'a').replace(/\$/g,'s');}
function isCommon(pw){
  const l=pw.toLowerCase();
  if(COMMON.includes(l)) return true;
  const d=deLeet(pw);
  return COMMON.some(c=>deLeet(c)===d);
}
function findSequences(pw){
  // runs of 3+ ascending or descending chars (abc, 321)
  let count=0,i=0;
  const s=pw.toLowerCase();
  while(i<s.length-2){
    const d1=s.charCodeAt(i+1)-s.charCodeAt(i), d2=s.charCodeAt(i+2)-s.charCodeAt(i+1);
    if((d1===1||d1===-1)&&d1===d2){
      let j=i+2;
      while(j+1<s.length&&s.charCodeAt(j+1)-s.charCodeAt(j)===d1) j++;
      count+=j-i; i=j+1;
    } else i++;
  }
  return count;
}
function hasKeyboardWalk(pw){
  const s=pw.toLowerCase();
  for(const row of KEYROWS){
    const rev=[...row].reverse().join('');
    for(let i=0;i<=s.length-4;i++){
      const sub=s.slice(i,i+4);
      if(row.includes(sub)||rev.includes(sub)) return true;
    }
  }
  return false;
}
function repeatCount(pw){let c=0;for(let i=1;i<pw.length;i++) if(pw[i]===pw[i-1]) c++;return c;}
function formatTime(sec){
  if(sec<1) return 'instantly';
  const u=[['years',31557600],['days',86400],['hours',3600],['minutes',60],['seconds',1]];
  if(sec>=31557600*1e9) return 'billions of years+';
  if(sec>=31557600*1e6) return (sec/31557600/1e6).toFixed(1)+' million years';
  if(sec>=31557600*1000) return Math.round(sec/31557600/1000)+' thousand years';
  for(const [n,v] of u) if(sec>=v) return Math.round(sec/v)+' '+n;
  return 'instantly';
}
function analyzePassword(pw){
  if(!pw) return null;
  const pool=poolSize(pw);
  let eff=pw.length;
  const rep=repeatCount(pw), seq=findSequences(pw), walk=hasKeyboardWalk(pw), common=isCommon(pw);
  eff-=rep; eff-=seq; if(walk) eff-=3;
  const yearPat=/(19|20)\d{2}/.test(pw);
  if(yearPat) eff-=2;
  eff=Math.max(0,eff);
  let bits=eff*Math.log2(Math.max(pool,2));
  if(common) bits=Math.min(bits,10);
  bits=Math.round(bits*10)/10;
  const seconds=Math.pow(2,Math.max(bits-1,0))/1e10;
  let level,color,pct;
  if(bits<28){level='Very weak';color='#ef4444';}
  else if(bits<36){level='Weak';color='#f97316';}
  else if(bits<60){level='Fair';color='#f59e0b';}
  else if(bits<80){level='Strong';color='#84cc16';}
  else {level='Very strong';color='#22c55e';}
  pct=Math.min(100,Math.round(bits/100*100));
  const checks=[
    {ok:pw.length>=12,text:'At least 12 characters'},
    {ok:/[a-z]/.test(pw),text:'Contains lowercase letters'},
    {ok:/[A-Z]/.test(pw),text:'Contains uppercase letters'},
    {ok:/[0-9]/.test(pw),text:'Contains digits'},
    {ok:/[^A-Za-z0-9]/.test(pw),text:'Contains symbols'},
    {ok:!common,text:'Not a commonly used password'},
    {ok:rep<2&&seq===0&&!walk,text:'No repeated characters, sequences or keyboard patterns'}
  ];
  const tips=[];
  if(common) tips.push('This is a very common password (or a simple variation of one). Attackers try these first.');
  if(pw.length<12) tips.push('Use at least 12-16 characters. Length adds the most strength.');
  if(seq>0) tips.push('Avoid sequences such as abc or 123.');
  if(walk) tips.push('Avoid keyboard patterns such as qwerty or asdf.');
  if(rep>=2) tips.push('Avoid repeating the same character.');
  if(yearPat) tips.push('Years (birth year etc.) are easy to guess.');
  if(/^[0-9]+$/.test(pw)) tips.push('Digits-only passwords are very easy to brute-force.');
  if(/^[a-zA-Z]+$/.test(pw)) tips.push('Mix in digits and symbols, or use a long passphrase of random words.');
  if(!tips.length) tips.push('Looks good. Use a unique password per site and store it in a password manager.');
  return {bits,pool,level,color,pct,seconds,time:formatTime(seconds),checks,tips,length:pw.length};
}

// ---------- URL analysis ----------
const SHORTENERS=['bit.ly','tinyurl.com','t.co','goo.gl','is.gd','ow.ly','buff.ly','rebrand.ly','cutt.ly','shorturl.at','tiny.cc'];
const RISKY_TLDS=['zip','mov','tk','ml','ga','cf','gq','xyz','top','click','work','country','support','loan','men','download','review','science','cam','icu','rest','buzz'];
const KEYWORDS=['login','signin','sign-in','verify','verification','secure','account','update','banking','password','confirm','wallet','billing','suspend','unlock','recover','alert','prize','gift','bonus'];
const BRANDS={
  paypal:['paypal.com'],google:['google.com','google.co.in','gmail.com','googleapis.com'],
  microsoft:['microsoft.com','live.com','office.com','outlook.com'],apple:['apple.com','icloud.com'],
  amazon:['amazon.com','amazon.in','amazon.co.uk'],facebook:['facebook.com','fb.com'],instagram:['instagram.com'],
  netflix:['netflix.com'],whatsapp:['whatsapp.com'],paytm:['paytm.com'],sbi:['sbi.co.in','onlinesbi.sbi'],
  hdfc:['hdfcbank.com'],icici:['icicibank.com']
};
const TRUSTED=['github.com','wikipedia.org','stackoverflow.com','linkedin.com','youtube.com','twitter.com','x.com',...Object.values(BRANDS).flat()];
function registrable(host){
  const l=host.split('.');
  if(l.length<=2) return host;
  const second=['co','com','org','net','gov','ac','edu'];
  if(l[l.length-1].length===2&&second.includes(l[l.length-2])&&l.length>=3) return l.slice(-3).join('.');
  return l.slice(-2).join('.');
}
function analyzeURL(raw){
  let s=(raw||'').trim();
  if(!s) return null;
  let assumed=false;
  if(!/^[a-z][a-z0-9+.-]*:/i.test(s)||/^[^/]*:\d+(\/|$)/.test(s)&&!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)){s='https://'+s;assumed=true;}
  let u;
  try{u=new URL(s);}catch(e){return {invalid:true};}
  const f=[], good=[];
  const add=(p,t)=>f.push({pts:p,text:t});
  const proto=u.protocol.replace(':','');
  const host=u.hostname.toLowerCase();
  if(!['http','https','ftp'].includes(proto)){
    add(60,'Unusual scheme "'+proto+':" (can run code or embed data)');
    return finish(f,good,{protocol:proto,host:host||'-',domain:'-',path:u.pathname},assumed);
  }
  if(proto==='http') add(20,'Not encrypted: uses HTTP instead of HTTPS');
  else if(proto==='https') good.push('Uses HTTPS encryption');
  const reg=registrable(host);
  const trusted=TRUSTED.includes(reg);
  const isIP=/^\d{1,3}(\.\d{1,3}){3}$/.test(host), isV6=host.startsWith('[');
  if(isIP||isV6) add(30,'Host is a raw IP address instead of a domain name');
  if(u.username||u.password) add(30,'Contains "user@" part, a trick to hide the real destination');
  if(host.includes('xn--')) add(25,'Punycode domain (xn--) can imitate look-alike characters');
  const labels=host.split('.');
  const subs=isIP?0:labels.length-reg.split('.').length;
  if(subs>=3) add(15,subs+' subdomain levels (unusually deep)');
  if(s.length>150) add(20,'Very long URL ('+s.length+' characters)');
  else if(s.length>75) add(10,'Long URL ('+s.length+' characters)');
  const tld=labels[labels.length-1];
  if(!isIP&&RISKY_TLDS.includes(tld)) add(15,'Risky top-level domain ".'+tld+'" often abused for spam/phishing');
  if(SHORTENERS.includes(reg)) add(15,'URL shortener hides the real destination');
  if(u.port&&!['80','443'].includes(u.port)) add(10,'Non-standard port :'+u.port);
  if((host.match(/-/g)||[]).length>=3) add(10,'Many hyphens in the domain name');
  const digits=(host.replace(/\./g,'').match(/\d/g)||[]).length;
  if(!isIP&&host.length>4&&digits/host.replace(/\./g,'').length>0.3) add(10,'Domain contains many digits');
  if(((u.pathname+u.search).match(/%[0-9a-f]{2}/gi)||[]).length>3) add(10,'Heavy percent-encoding (may hide the real content)');
  if(!trusted){
    let hk=KEYWORDS.filter(k=>host.includes(k));
    if(hk.length) add(Math.min(24,hk.length*8),'Phishing keywords in domain: '+hk.join(', '));
    let pk=KEYWORDS.filter(k=>(u.pathname+u.search).toLowerCase().includes(k));
    if(pk.length) add(Math.min(12,pk.length*4),'Phishing keywords in path: '+pk.join(', '));
  }
  // brand impersonation
  const v1=host.replace(/0/g,'o').replace(/1/g,'l').replace(/3/g,'e').replace(/5/g,'s');
  const v2=host.replace(/0/g,'o').replace(/1/g,'i').replace(/3/g,'e').replace(/5/g,'s');
  for(const [b,real] of Object.entries(BRANDS)){
    if((host.includes(b)||v1.includes(b)||v2.includes(b))&&!real.includes(reg)){
      add(45,'Imitates the brand "'+b+'" but the real domain is '+real[0]);
      break;
    }
  }
  if(trusted) good.push('Domain "'+reg+'" belongs to a well-known site');
  if(!f.length) good.push('No suspicious patterns detected');
  return finish(f,good,{protocol:proto,host:host,domain:reg,path:u.pathname+u.search},assumed);
}
function finish(f,good,parts,assumed){
  const score=Math.min(100,f.reduce((a,x)=>a+x.pts,0));
  let verdict,cls;
  if(score<20){verdict='Looks Safe';cls='safe';}
  else if(score<45){verdict='Suspicious';cls='warn';}
  else {verdict='Not Safe';cls='bad';}
  return {score,verdict,cls,findings:f,good,parts,assumed};
}

// ---------- hashing ----------
async function sha(algo,text){
  const buf=await crypto.subtle.digest(algo,new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join('');
}
async function rotatingHash(algo,text,windowStartMs){
  const salt=new Date(windowStartMs).toISOString();
  return {salt,hash:await sha(algo,text+'|'+salt)};
}

// ---------- file hashing (bytes) ----------
function toHex(buf){return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,'0')).join('');}
async function hashBytes(algo,bytes){
  return toHex(await crypto.subtle.digest(algo,bytes));
}
// rotating hash of a file = HASH(fileBytes + "|" + timestamp_of_window_start)
async function rotatingHashBytes(algo,bytes,windowStartMs){
  const salt=new Date(windowStartMs).toISOString();
  const tail=new TextEncoder().encode('|'+salt);
  const src=(bytes instanceof Uint8Array)?bytes:new Uint8Array(bytes);
  const all=new Uint8Array(src.length+tail.length);
  all.set(src,0);all.set(tail,src.length);
  return {salt,hash:toHex(await crypto.subtle.digest(algo,all))};
}

// ---------- generator ----------
const SETS={low:'abcdefghijklmnopqrstuvwxyz',up:'ABCDEFGHIJKLMNOPQRSTUVWXYZ',num:'0123456789',sym:'!@#$%^&*()-_=+[]{};:,.?/'};
function randInt(max){
  const limit=Math.floor(4294967296/max)*max;
  const a=new Uint32Array(1);
  do{crypto.getRandomValues(a);}while(a[0]>=limit);
  return a[0]%max;
}
function generatePassword(len,o){
  const amb=o.avoidAmbiguous?/[Il1O0o|]/g:null;
  const pools=[];
  for(const k of ['low','up','num','sym']) if(o[k]){let p=SETS[k];if(amb)p=p.replace(amb,'');pools.push(p);}
  if(!pools.length) return null;
  const all=pools.join('');
  const out=[];
  pools.forEach(p=>{if(out.length<len) out.push(p[randInt(p.length)]);});
  while(out.length<len) out.push(all[randInt(all.length)]);
  for(let i=out.length-1;i>0;i--){const j=randInt(i+1);[out[i],out[j]]=[out[j],out[i]];}
  return {password:out.join(''),poolSize:all.length,bits:Math.round(len*Math.log2(all.length)*10)/10};
}

if (typeof module !== 'undefined') module.exports = { analyzePassword, analyzeURL, sha, rotatingHash, hashBytes, rotatingHashBytes, generatePassword, formatTime };
