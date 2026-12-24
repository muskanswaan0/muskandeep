// ShieldX local server: serves the website and runs the Port Scanner.
// Browsers cannot open raw TCP connections, so the scan is done here with Node's built-in "net" module.
// No npm packages needed.  Start:  node server.js   then open http://localhost:3000
const http = require('http');
const net = require('net');
const dns = require('dns');
const fs = require('fs');
const path = require('path');
const { isPrivateAddress, MAX_RANGE, portService } = require('./js/ports.js');

const PORT = Number(process.env.PORT) || 3000;
const HOST = '127.0.0.1';              // only this computer can reach the server
const ROOT = __dirname;
const TIMEOUT_MS = 1000;               // wait time per port
const CONCURRENCY = 100;               // ports tested at the same time
const MIME = {'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'application/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.svg':'image/svg+xml','.png':'image/png','.ico':'image/x-icon'};

// ---- resolve a name/IP to one address ----
function resolveHost(host){
  return new Promise(resolve=>{
    if(net.isIP(host)) return resolve(host);
    dns.lookup(host,{family:4},(e,a)=>{
      if(!e&&a) return resolve(a);
      dns.lookup(host,(e2,a2)=>resolve(!e2&&a2?a2:null));
    });
  });
}

// ---- test one TCP port: open / closed / filtered ----
function probe(ip,port,timeout){
  return new Promise(resolve=>{
    const s=new net.Socket();
    let finished=false;
    const end=(status)=>{if(finished)return;finished=true;s.destroy();resolve(status);};
    s.setTimeout(timeout);
    s.once('connect',()=>end('open'));
    s.once('timeout',()=>end('filtered'));
    s.once('error',e=>end(e.code==='ECONNREFUSED'?'closed':'filtered'));
    s.connect(port,ip);
  });
}

async function scanPorts(ip,ports){
  const out=new Array(ports.length);
  let next=0;
  async function worker(){
    while(true){
      const i=next++;
      if(i>=ports.length) return;
      const status=await probe(ip,ports[i],TIMEOUT_MS);
      const info=portService(ports[i]);
      out[i]={port:ports[i],status,service:info.name,risk:info.risk,tip:info.tip};
    }
  }
  const n=Math.min(CONCURRENCY,ports.length);
  await Promise.all(Array.from({length:n},worker));
  return out;
}

function sendJSON(res,code,obj){
  const body=JSON.stringify(obj);
  res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Content-Length':Buffer.byteLength(body)});
  res.end(body);
}

// Only pages served by THIS server may call the API (stops other websites from using your scanner).
function originAllowed(req){
  const allowedHosts=['localhost:'+PORT,'127.0.0.1:'+PORT];
  if(!allowedHosts.includes((req.headers.host||'').toLowerCase())) return false;   // blocks DNS-rebinding
  const o=req.headers.origin;
  if(!o) return true;                                                                 // same-origin GET sends no Origin
  return allowedHosts.some(h=>o.toLowerCase()==='http://'+h);
}

async function handleScan(req,res,url){
  const host=(url.searchParams.get('host')||'').trim();
  const raw=(url.searchParams.get('ports')||'').trim();
  if(!host||host.length>253||!/^[A-Za-z0-9.\-:]+$/.test(host)) return sendJSON(res,400,{error:'Enter a valid host name or IP address.'});
  const ports=[...new Set(raw.split(',').filter(Boolean).map(Number))];
  if(!ports.length) return sendJSON(res,400,{error:'No ports given.'});
  if(ports.length>MAX_RANGE) return sendJSON(res,400,{error:'Too many ports in one request (max '+MAX_RANGE+').'});
  if(ports.some(p=>!Number.isInteger(p)||p<1||p>65535)) return sendJSON(res,400,{error:'Ports must be whole numbers from 1 to 65535.'});
  const ip=await resolveHost(host);
  if(!ip) return sendJSON(res,400,{error:'Could not find that host. Check the spelling.'});
  if(!isPrivateAddress(ip)) return sendJSON(res,403,{error:'For safety, ShieldX scans only your own computer (localhost) and private network addresses (192.168.x.x, 10.x.x.x, 172.16-31.x.x). Scan only systems you own or have written permission to test.',ip});
  const started=Date.now();
  const results=await scanPorts(ip,ports);
  sendJSON(res,200,{host,ip,ms:Date.now()-started,results});
}

function serveStatic(req,res,url){
  let p=decodeURIComponent(url.pathname);
  if(p==='/') p='/index.html';
  const file=path.normalize(path.join(ROOT,p));
  const rel=path.relative(ROOT,file);
  const top=rel.split(path.sep)[0];
  // only the website files are public (not server.js, tests, package.json ...)
  if(rel.startsWith('..')||path.isAbsolute(rel)||!(rel==='index.html'||['css','js'].includes(top))){res.writeHead(404);return res.end('Not found');}
  fs.readFile(file,(err,data)=>{
    if(err){res.writeHead(404);return res.end('Not found');}
    res.writeHead(200,{'Content-Type':MIME[path.extname(file)]||'application/octet-stream','Cache-Control':'no-store'});
    res.end(data);
  });
}

const server=http.createServer(async(req,res)=>{
  try{
    const url=new URL(req.url,'http://localhost');
    if(!originAllowed(req)){res.writeHead(403);return res.end('Forbidden');}
    if(req.method!=='GET'){res.writeHead(405);return res.end('Method not allowed');}
    if(url.pathname==='/api/ping') return sendJSON(res,200,{ok:true,app:'ShieldX'});
    if(url.pathname==='/api/scan') return await handleScan(req,res,url);
    serveStatic(req,res,url);
  }catch(e){
    if(!res.headersSent) sendJSON(res,500,{error:'Server error.'}); else res.end();
  }
});

server.on('error',e=>{
  if(e.code==='EADDRINUSE') console.error('\nPort '+PORT+' is already in use. Close the other program, or run with another port:\n  Windows (cmd):  set PORT=3001 && node server.js\n  Mac/Linux:      PORT=3001 node server.js\n');
  else console.error(e);
  process.exit(1);
});
if (require.main === module) {
  server.listen(PORT,HOST,()=>{
    console.log('\n  ShieldX is running.\n  Open in your browser:  http://localhost:'+PORT+'\n  (Press Ctrl+C to stop)\n');
  });
}
module.exports = { server, scanPorts, probe, PORT, HOST };
