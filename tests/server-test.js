// Run with: node tests/server-test.js   (starts the server on a spare port and tests the Port Scanner API)
process.env.PORT = '3917';
const http = require('http');
const net = require('net');
const assert = require('assert');
const { server, HOST, PORT } = require('../server.js');

function get(path, headers) {
  return new Promise((resolve, reject) => {
    http.get({ host: HOST, port: PORT, path, headers: Object.assign({ Host: 'localhost:' + PORT }, headers || {}) }, res => {
      let d = ''; res.on('data', c => d += c); res.on('end', () => resolve({ code: res.statusCode, body: d }));
    }).on('error', reject);
  });
}
const listen = port => new Promise((ok, no) => { const s = net.createServer(c => { c.on('error', () => {}); c.end(); }); s.once('error', no); s.listen(port, '127.0.0.1', () => ok(s)); });

(async () => {
  await new Promise(r => server.listen(PORT, HOST, r));
  const open1 = await listen(45101), open2 = await listen(45102);
  try {
    let r = await get('/api/ping'); assert.strictEqual(r.code, 200, "ping"); assert.ok(JSON.parse(r.body).ok);
    r = await get('/'); assert.strictEqual(r.code, 200); assert.ok(r.body.includes('ShieldX'));
    for (const f of ['/css/style.css', '/js/app.js', '/js/logic.js', '/js/ports.js']) assert.strictEqual((await get(f)).code, 200, f);

    // scan finds the two open ports and a closed one
    r = await get('/api/scan?host=localhost&ports=45101,45102,45103'); assert.strictEqual(r.code, 200, r.body);
    let j = JSON.parse(r.body); const st = {}; j.results.forEach(x => st[x.port] = x.status);
    assert.deepStrictEqual(st, { 45101: 'open', 45102: 'open', 45103: 'closed' });
    assert.strictEqual(j.ip, '127.0.0.1');
    // service info attached
    r = await get('/api/scan?host=127.0.0.1&ports=23'); j = JSON.parse(r.body);
    assert.strictEqual(j.results[0].service, 'Telnet'); assert.strictEqual(j.results[0].risk, 'high');

    // safety rules
    assert.strictEqual((await get('/api/scan?host=8.8.8.8&ports=80')).code, 403);          // public IP refused
    assert.strictEqual((await get('/api/scan?host=1.1.1.1&ports=80')).code, 403);
    assert.strictEqual((await get('/api/scan?host=localhost&ports=80', { Origin: 'http://evil.com' })).code, 403); // other website
    assert.strictEqual((await get('/api/ping', { Host: 'evil.com' })).code, 403);          // DNS rebinding
    assert.strictEqual((await get('/api/scan?host=localhost&ports=0')).code, 400);
    assert.strictEqual((await get('/api/scan?host=localhost&ports=70000')).code, 400);
    assert.strictEqual((await get('/api/scan?host=localhost&ports=abc')).code, 400);
    assert.strictEqual((await get('/api/scan?host=&ports=80')).code, 400);
    assert.strictEqual((await get('/api/scan?host=bad%20host&ports=80')).code, 400);
    assert.strictEqual((await get('/api/scan?host=localhost&ports=' + Array.from({ length: 1001 }, (_, i) => i + 1).join(','))).code, 400);
    // private files are not served
    for (const f of ['/server.js', '/package.json', '/tests/test.js', '/%2e%2e/server.js', '/css/../server.js']) assert.strictEqual((await get(f)).code, 404, f);
    console.log('Server tests passed');
  } finally {
    open1.close(); open2.close(); server.close();
  }
})().catch(e => { console.error('SERVER TEST FAILED:', e.message); process.exit(1); });
