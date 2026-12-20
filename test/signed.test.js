// Tests with attestations signed by a throwaway test key, so every policy path can be exercised with VALID signatures.
import test from 'node:test';
import assert from 'node:assert/strict';
import { ethers } from '../scripts/ethers-node.js';
import { attestationDigest, evaluate } from '../public/lib/attestation.js';
import { Notary, verifyReceipt } from '../public/lib/notary.js';
import { MerkleTree, leafHash, verifyInclusion, verifyConsistency } from '../public/lib/merkle.js';
import { canonical } from '../public/lib/canonical.js';

// small deterministic generator (mulberry32)
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const TEST_KEY = '0x' + '7a'.repeat(32);
const TEST_ADDR = new ethers.Wallet(TEST_KEY).address;
const NOW = 1_800_000_000_000;

function sign(over = {}) {
  const att = {
    recipient: '0x' + '0'.repeat(40),
    request: { url: 'https://api.example.com/v1/me', header: '', method: 'GET', body: '' },
    reponseResolve: [{ keyName: 'a', parseType: '', parsePath: '$.a' }],
    data: '{"a":"1"}',
    attConditions: '[{"op":"REVEAL_STRING","field":"$.a","reveal_id":"a"}]',
    timestamp: NOW - 1000,
    additionParams: '{"algorithmType":"proxytls"}',
    attestors: [{ attestorAddr: TEST_ADDR, url: 'https://test' }],
    ...over,
  };
  const digest = attestationDigest(att, ethers);
  att.signatures = [ethers.utils.joinSignature(new ethers.utils.SigningKey(TEST_KEY).signDigest(digest))];
  return att;
}
const ev = (att, policy = {}, now = NOW, seen) => evaluate(att, { attestors: [TEST_ADDR], ...policy }, { ethers, now, seen });

test('a validly signed attestation is accepted under its own attestor and rejected under the default one', () => {
  const a = sign();
  assert.equal(ev(a).verdict, 'accepted');
  assert.deepEqual(evaluate(a, {}, { ethers, now: NOW }).reasons, ['attestor-mismatch'], 'only the Primus attestor is trusted by default');
});

test('https is required by default and can be switched off explicitly', () => {
  const http = sign({ request: { url: 'http://api.example.com/v1/me', header: '', method: 'GET', body: '' } });
  assert.deepEqual(ev(http).reasons, ['https-required']);
  assert.deepEqual(ev(http, { requireHttps: true }).reasons, ['https-required']);
  assert.deepEqual(ev(http, { requireHttps: false }).reasons, []);
  assert.equal(ev(http, { requireHttps: false }).facts.https, false);
  assert.equal(ev(sign()).facts.https, true);
  const ftp = sign({ request: { url: 'ftp://example.com/x', header: '', method: 'GET', body: '' } });
  assert.deepEqual(ev(ftp).reasons, ['https-required']);
});

test('an unparseable URL under a valid signature is malformed, not accepted', () => {
  const a = sign({ request: { url: 'not a url', header: '', method: 'GET', body: '' } });
  assert.ok(ev(a).reasons.includes('malformed'));
  assert.equal(ev(a).verdict, 'rejected');
});

test('host and method rules with valid signatures; reasons accumulate', () => {
  const a = sign({ request: { url: 'https://evil.example.org/x', header: '', method: 'post', body: '' } });
  assert.deepEqual(ev(a, { allowedHosts: ['api.example.com'], allowedMethods: ['GET'] }).reasons, ['host-not-allowed', 'method-not-allowed']);
  assert.equal(ev(a, { allowedMethods: ['POST'] }).verdict, 'accepted');
  assert.equal(ev(a).facts.method, 'POST', 'method is normalized to upper case');
});

test('age: exact boundaries with valid signatures', () => {
  const a = sign({ timestamp: NOW - 300_000 });
  assert.equal(ev(a, { maxAgeSeconds: 300 }).verdict, 'accepted');
  assert.deepEqual(ev(a, { maxAgeSeconds: 299 }).reasons, ['too-old']);
  assert.equal(ev(a).facts.ageSeconds, 300);
});

test('replay is by attestation identity, so changing only the signature encoding is still a replay', () => {
  const n = new Notary({ ethers, privateKey: '0x' + '22'.repeat(32), clock: () => NOW });
  const a = sign();
  const p = { attestors: [TEST_ADDR] };
  assert.equal(n.notarize(a, p).entry.verdict, 'accepted');
  const b = JSON.parse(JSON.stringify(a));
  b.signatures[0] = b.signatures[0].slice(0, -2) + (b.signatures[0].endsWith('1b') ? '00' : '01'); // equivalent recovery id
  const second = n.notarize(b, p);
  assert.deepEqual(second.entry.reasons, ['replay']);
  const c = sign({ timestamp: NOW - 999 });
  assert.equal(n.notarize(c, p).entry.verdict, 'accepted', 'a different attestation is not a replay');
});

test('a multi-attestor policy accepts either signer and the receipt records who signed', () => {
  const other = new ethers.Wallet('0x' + '5b'.repeat(32)).address;
  const n = new Notary({ ethers, privateKey: '0x' + '22'.repeat(32), clock: () => NOW });
  const { entry, receipt } = n.notarize(sign(), { attestors: [other, TEST_ADDR] });
  assert.equal(entry.verdict, 'accepted');
  assert.equal(entry.attestation.signer, TEST_ADDR.toLowerCase());
  assert.ok(verifyReceipt(receipt, { ethers }).ok);
});

test('data opening works for arbitrary data, including unicode and empty', () => {
  const n = new Notary({ ethers, privateKey: '0x' + '22'.repeat(32), clock: () => NOW });
  for (const data of ['', '{"name":"Zoë 日本語 🙂"}', 'x'.repeat(100000)]) {
    const a = sign({ data, timestamp: NOW - Math.floor(Math.random() * 1e6) - 1 });
    const { receipt } = n.notarize(a, { attestors: [TEST_ADDR] });
    assert.ok(verifyReceipt(receipt, { ethers }).ok, 'data length ' + data.length);
    assert.equal(receipt.opening.data, data);
  }
});

test('merkle: strict argument validation in the verifiers', () => {
  const t = new MerkleTree();
  for (let i = 0; i < 6; i++) t.append(leafHash(new Uint8Array([i])));
  const root = t.root(6);
  const proof = t.inclusionProof(5, 6);
  assert.equal(verifyInclusion(leafHash(new Uint8Array([5])), 5, 6, proof, root), true);
  assert.equal(verifyInclusion(leafHash(new Uint8Array([5])), 6, 6, proof, root), false, 'index equal to size');
  // (index 6 of 7 has the same path shape as index 5 of 6, so that pair is not rejected by the hash alone:
  //  the size comes from the signed tree head, and for a fixed size the index is determined by the path.)
  for (let wrongIndex = 0; wrongIndex < 6; wrongIndex++) if (wrongIndex !== 5) assert.equal(verifyInclusion(leafHash(new Uint8Array([5])), wrongIndex, 6, proof, root), false, 'index ' + wrongIndex);
  assert.equal(verifyInclusion(leafHash(new Uint8Array([5])), NaN, 6, proof, root), false);
  assert.equal(verifyInclusion(leafHash(new Uint8Array([5])), 5, NaN, proof, root), false);
  assert.equal(verifyInclusion(leafHash(new Uint8Array([5])), 5, Infinity, proof, root), false);
  assert.equal(verifyInclusion(leafHash(new Uint8Array([0])), 0, 0, [], root), false, 'empty tree has no leaves');
  const r3 = t.root(3);
  const cp = t.consistencyProof(3, 6);
  assert.equal(verifyConsistency(3, 6, r3, root, cp), true);
  assert.equal(verifyConsistency(-3, 6, r3, root, cp), false);
  assert.equal(verifyConsistency(3.5, 6, r3, root, cp), false);
  assert.equal(verifyConsistency(3, 6.5, r3, root, cp), false);
  assert.equal(verifyConsistency(NaN, 6, r3, root, cp), false);
  assert.equal(verifyConsistency(3, NaN, r3, root, cp), false);
  assert.equal(verifyConsistency(7, 6, r3, root, cp), false);
  assert.throws(() => t.consistencyProof(-1, 6), RangeError);
  assert.throws(() => t.consistencyProof(2.5, 6), RangeError);
  assert.throws(() => t.consistencyProof(NaN, 6), RangeError);
});

test('canonical: nesting limit is exactly 32 levels', () => {
  const nest = (n) => JSON.parse('['.repeat(n) + ']'.repeat(n));
  assert.doesNotThrow(() => canonical(nest(32)));
  assert.throws(() => canonical(nest(34)), TypeError);
});

test('randomized: signed random attestations are accepted exactly when the policy allows them', () => {
  const r = rng(99);
  const pick = (x) => x[Math.floor(r() * x.length)];
  for (let i = 0; i < 200; i++) {
    const host = pick(['api.example.com', 'data.example.org', 'x.test']);
    const scheme = pick(['https', 'https', 'http']);
    const method = pick(['GET', 'POST']);
    const age = Math.floor(r() * 1000);
    const a = sign({ request: { url: `${scheme}://${host}/p/${i}`, header: '', method, body: '' }, timestamp: NOW - age * 1000, data: `{"i":"${i}"}` });
    const policy = { allowedHosts: r() < 0.5 ? ['api.example.com'] : [], allowedMethods: r() < 0.5 ? ['GET'] : [], maxAgeSeconds: r() < 0.5 ? 500 : 0 };
    const expected = [];
    if (scheme !== 'https') expected.push('https-required');
    if (policy.allowedHosts.length && host !== 'api.example.com') expected.push('host-not-allowed');
    if (policy.allowedMethods.length && method !== 'GET') expected.push('method-not-allowed');
    if (policy.maxAgeSeconds && age > 500) expected.push('too-old');
    assert.deepEqual([...ev(a, policy).reasons].sort(), expected.sort(), JSON.stringify({ host, scheme, method, age, policy }));
  }
});
