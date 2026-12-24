// Port knowledge base + address rules. Used by BOTH the browser (app.js) and the Node server (server.js).
const PORT_INFO = {
  20:  {name:'FTP Data',      risk:'high',   tip:'FTP sends data in plain text. Use SFTP instead.'},
  21:  {name:'FTP',           risk:'high',   tip:'FTP sends passwords in plain text. Use SFTP/FTPS or close it.'},
  22:  {name:'SSH',           risk:'medium', tip:'Needed for remote login. Use keys, not passwords, and disable root login.'},
  23:  {name:'Telnet',        risk:'high',   tip:'Telnet is unencrypted and very old. Disable it and use SSH.'},
  25:  {name:'SMTP (mail)',   risk:'medium', tip:'Open mail relay can be abused for spam. Restrict it.'},
  53:  {name:'DNS',           risk:'low',    tip:'Fine for a DNS server. Block it if you do not run one.'},
  67:  {name:'DHCP',          risk:'low',    tip:'Only needed on a DHCP server.'},
  69:  {name:'TFTP',          risk:'high',   tip:'TFTP has no login at all. Close it unless really needed.'},
  80:  {name:'HTTP',          risk:'low',    tip:'Normal web port. Redirect to HTTPS and keep the server updated.'},
  110: {name:'POP3',          risk:'medium', tip:'Plain-text email login. Use POP3S (995).'},
  111: {name:'RPCbind',       risk:'high',   tip:'Can leak service info. Block it from the network.'},
  135: {name:'MS RPC',        risk:'high',   tip:'Used in many Windows attacks. Block it at the firewall.'},
  139: {name:'NetBIOS',       risk:'high',   tip:'Old Windows file sharing. Block it from the network.'},
  143: {name:'IMAP',          risk:'medium', tip:'Plain-text email login. Use IMAPS (993).'},
  443: {name:'HTTPS',         risk:'low',    tip:'Encrypted web traffic. Keep TLS and the server updated.'},
  445: {name:'SMB',           risk:'high',   tip:'Target of WannaCry-type attacks. Never expose it to the internet.'},
  514: {name:'Syslog',        risk:'medium', tip:'Can be used to flood or fake logs. Restrict access.'},
  587: {name:'SMTP Submission', risk:'low',  tip:'Mail sending with login. Make sure TLS is required.'},
  993: {name:'IMAPS',         risk:'low',    tip:'Encrypted email. Fine if you use it.'},
  995: {name:'POP3S',         risk:'low',    tip:'Encrypted email. Fine if you use it.'},
  1433:{name:'MS SQL Server', risk:'high',   tip:'Database ports should never be public. Allow only the app server.'},
  1521:{name:'Oracle DB',     risk:'high',   tip:'Database ports should never be public. Allow only the app server.'},
  2049:{name:'NFS',           risk:'high',   tip:'Network file share. Restrict to trusted machines.'},
  3000:{name:'Dev server (Node/React)', risk:'low', tip:'Development server. Do not leave it open on a real network.'},
  3306:{name:'MySQL',         risk:'high',   tip:'Database ports should never be public. Bind to localhost.'},
  3389:{name:'RDP (Remote Desktop)', risk:'high', tip:'Top ransomware entry point. Use a VPN and strong passwords.'},
  5000:{name:'Dev server (Flask/Other)', risk:'low', tip:'Development server. Do not leave it open on a real network.'},
  5432:{name:'PostgreSQL',    risk:'high',   tip:'Database ports should never be public. Bind to localhost.'},
  5900:{name:'VNC',           risk:'high',   tip:'Remote screen with weak security. Tunnel it through SSH/VPN.'},
  6379:{name:'Redis',         risk:'high',   tip:'Redis often has no password by default. Bind to localhost and set a password.'},
  8000:{name:'HTTP (alt/dev)',risk:'low',    tip:'Alternate web or dev server. Close it if not needed.'},
  8080:{name:'HTTP proxy/alt',risk:'medium', tip:'Often a test server or admin panel. Close it if not needed.'},
  8081:{name:'HTTP (alt)',    risk:'low',    tip:'Alternate web port. Close it if not needed.'},
  8443:{name:'HTTPS (alt)',   risk:'low',    tip:'Alternate HTTPS port. Keep TLS updated.'},
  9000:{name:'Web service (alt)', risk:'medium', tip:'Used by many admin tools. Check what is running here.'},
  9200:{name:'Elasticsearch', risk:'high',   tip:'Often exposed without a password. Restrict access.'},
  27017:{name:'MongoDB',      risk:'high',   tip:'Many leaks came from open MongoDB. Bind to localhost and enable auth.'}
};
const COMMON_PORTS = [20,21,22,23,25,53,67,69,80,110,111,135,139,143,443,445,514,587,993,995,1433,1521,2049,3000,3306,3389,5000,5432,5900,6379,8000,8080,8081,8443,9000,9200,27017];
const MAX_RANGE = 1000;

function portService(p){return PORT_INFO[p]||{name:'Unknown service',risk:'info',tip:'Not a well-known port. Find out which program opened it.'};}

// true if an IPv4 address is loopback or private (RFC 1918)
function isPrivateIPv4(ip){
  const m=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip||'');
  if(!m) return false;
  const o=m.slice(1).map(Number);
  if(o.some(n=>n>255)) return false;
  if(o[0]===127) return true;
  if(o[0]===10) return true;
  if(o[0]===172&&o[1]>=16&&o[1]<=31) return true;
  if(o[0]===192&&o[1]===168) return true;
  return false;
}
function isPrivateAddress(ip){
  if(!ip) return false;
  if(ip==='::1') return true;
  const v4=/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if(v4) return isPrivateIPv4(v4[1]);
  if(/^f[cd][0-9a-f]{2}:/i.test(ip)) return true; // fc00::/7
  return isPrivateIPv4(ip);
}

// validates the scan request; returns {ports:[...]} or {error:'...'}
function buildPortList(mode,from,to){
  if(mode==='common') return {ports:COMMON_PORTS.slice()};
  from=Number(from);to=Number(to);
  if(!Number.isInteger(from)||!Number.isInteger(to)) return {error:'Port numbers must be whole numbers.'};
  if(from<1||to>65535||from>to) return {error:'Use a range between 1 and 65535 (start must be less than or equal to end).'};
  if(to-from+1>MAX_RANGE) return {error:'Range too large. Scan at most '+MAX_RANGE+' ports at a time.'};
  const ports=[];for(let p=from;p<=to;p++)ports.push(p);
  return {ports};
}

if (typeof module !== 'undefined') module.exports = { PORT_INFO, COMMON_PORTS, MAX_RANGE, portService, isPrivateIPv4, isPrivateAddress, buildPortList };
