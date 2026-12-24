// Opens some fake "services" on this computer so you can show the Port Scanner in your demo.
// Run in a second terminal:   node tests/demo-ports.js
// Then scan  localhost  with "Common ports" in ShieldX. Press Ctrl+C here to close them.
const net = require('net');
const DEMO = [
  [5000, 'Fake dev server'],
  [8000, 'Fake web server'],
  [8081, 'Fake alt web port'],
  [9000, 'Fake admin tool'],
  [6379, 'Fake Redis (high risk)'],
  [3306, 'Fake MySQL (high risk)']
];
let opened = 0;
DEMO.forEach(([port, label]) => {
  const s = net.createServer(sock => {
    sock.on('error', () => {});            // scanner closes the connection quickly: ignore reset errors
    sock.end('ShieldX demo: ' + label + '\r\n');
  });
  s.on('error', e => console.log('  Port ' + port + ' could not be opened (' + e.code + '). Probably a real service is already using it.'));
  s.listen(port, '127.0.0.1', () => { opened++; console.log('  Port ' + port + ' open  -  ' + label); });
});
setTimeout(() => console.log('\nDemo ports are open. Now scan "localhost" in ShieldX. Press Ctrl+C to close them.\n'), 600);
