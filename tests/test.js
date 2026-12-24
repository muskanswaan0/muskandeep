// Run with: node tests/test.js
const m = require('../js/logic.js');
const p = require('../js/ports.js');
const assert = require('assert');
(async () => {
  // password
  assert.strictEqual(m.analyzePassword('password').level, 'Very weak');
  assert.strictEqual(m.analyzePassword('Xk9#mQ2$vL8@pR4z').level, 'Very strong');
  // url
  assert.strictEqual(m.analyzeURL('https://www.google.com').verdict, 'Looks Safe');
  assert.strictEqual(m.analyzeURL('http://paypa1-secure-login.xyz/verify').verdict, 'Not Safe');
  // text hash (kept)
  assert.strictEqual(await m.sha('SHA-256', 'abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  const a = await m.rotatingHash('SHA-256', 'hi', 0), b = await m.rotatingHash('SHA-256', 'hi', 60000);
  assert.notStrictEqual(a.hash, b.hash);
  // FILE hash (bytes)
  const abc = new TextEncoder().encode('abc');
  assert.strictEqual(await m.hashBytes('SHA-256', abc), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.strictEqual(await m.hashBytes('SHA-1', abc), 'a9993e364706816aba3e25717850c26c9cd0d89d');
  assert.strictEqual(await m.hashBytes('SHA-256', new Uint8Array(0)), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  const f1 = await m.rotatingHashBytes('SHA-256', abc, 0), f2 = await m.rotatingHashBytes('SHA-256', abc, 60000), f3 = await m.rotatingHashBytes('SHA-256', abc, 0);
  assert.notStrictEqual(f1.hash, f2.hash);            // changes every window
  assert.strictEqual(f1.hash, f3.hash);               // same window = same hash
  assert.strictEqual(f1.hash, await m.sha('SHA-256', 'abc|' + f1.salt)); // = HASH(file bytes + "|" + salt)
  assert.notStrictEqual(await m.hashBytes('SHA-256', new TextEncoder().encode('abd')), await m.hashBytes('SHA-256', abc)); // 1 letter changes hash
  // generator
  const g = m.generatePassword(20, { low: 1, up: 1, num: 1, sym: 1 });
  assert.strictEqual(g.password.length, 20);
  assert.strictEqual(m.generatePassword(8, {}), null);
  // ports: address rules
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '::1', '::ffff:192.168.0.5']) assert.ok(p.isPrivateAddress(ip), ip);
  for (const ip of ['8.8.8.8', '172.32.0.1', '172.15.0.1', '192.169.0.1', '11.0.0.1', '1.1.1.1', '300.1.1.1', '', 'google.com']) assert.ok(!p.isPrivateAddress(ip), ip);
  // ports: list builder
  assert.strictEqual(p.buildPortList('common').ports.length, p.COMMON_PORTS.length);
  assert.deepStrictEqual(p.buildPortList('range', 20, 22).ports, [20, 21, 22]);
  assert.ok(p.buildPortList('range', 0, 10).error);
  assert.ok(p.buildPortList('range', 10, 5).error);
  assert.ok(p.buildPortList('range', 1, 70000).error);
  assert.ok(p.buildPortList('range', 1, 2000).error);
  assert.ok(p.buildPortList('range', 'a', 5).error);
  assert.ok(!p.buildPortList('range', 1, 1000).error);
  assert.strictEqual(p.portService(23).risk, 'high');
  assert.strictEqual(p.portService(54321).risk, 'info');
  console.log('All tests passed');
})().catch(e => { console.error('TEST FAILED:', e.message); process.exit(1); });
