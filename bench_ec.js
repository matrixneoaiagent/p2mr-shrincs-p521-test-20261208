// Median-of-5 ECDSA sign/verify, secp256k1 vs P-521, Node crypto (OpenSSL 3.6.5).
const crypto = require('crypto');
function one(curve, hash, n) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: curve });
  const msg = Buffer.alloc(64, 7);
  for (let i = 0; i < 100; i++) crypto.sign(hash, msg, privateKey);
  let t0 = process.hrtime.bigint();
  let sig;
  for (let i = 0; i < n; i++) sig = crypto.sign(hash, msg, privateKey);
  let t1 = process.hrtime.bigint();
  for (let i = 0; i < 100; i++) crypto.verify(hash, msg, publicKey, sig);
  let t2 = process.hrtime.bigint();
  for (let i = 0; i < n; i++) crypto.verify(hash, msg, publicKey, sig);
  let t3 = process.hrtime.bigint();
  return { sign_us: Number(t1 - t0) / 1e3 / n, verify_us: Number(t3 - t2) / 1e3 / n, der: sig.length };
}
const med = a => a.slice().sort((x, y) => x - y)[Math.floor(a.length / 2)];
const out = {};
for (const [curve, hash] of [['secp256k1', 'sha256'], ['secp521r1', 'sha512']]) {
  const rs = [];
  for (let i = 0; i < 5; i++) rs.push(one(curve, hash, 4000));
  out[curve] = {
    hash, n_per_run: 4000, runs: 5,
    sign_us_median: +med(rs.map(r => r.sign_us)).toFixed(1),
    verify_us_median: +med(rs.map(r => r.verify_us)).toFixed(1),
    sign_us_all: rs.map(r => +r.sign_us.toFixed(1)),
    verify_us_all: rs.map(r => +r.verify_us.toFixed(1)),
    der_bytes: rs.map(r => r.der),
  };
}
out.host = { cpu: 'Intel Core i5-7260U @ 2.20GHz', arch: 'x86_64',
             openssl: '3.6.5', node: process.version, date: new Date().toISOString() };
console.log(JSON.stringify(out, null, 1));
