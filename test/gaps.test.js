// Targeted tests added after mutation testing showed which behaviours were not pinned down.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ethers } from '../scripts/ethers-node.js';
import { Notary, verifyReceipt, verifyAppendOnly } from '../public/lib/notary.js';
import { evaluate, shapeProblems } from '../public/lib/attestation.js';
import { MerkleTree, leafHash, verifyConsistency, parseProof } from '../public/lib/merkle.js';
import { fromHex, toHex } from '../public/lib/bytes.js';

const REAL = JSON.parse(readFileSync(new URL('../examples/primus-live-attestation.json', import.meta.url), 'utf8'));
const clone = (x) => JSON.parse(JSON.stringify(x));
const KEY = '0x' + '11'.repeat(32);
const NOW = REAL.timestamp + 60_000;

test('shape: each structural rule fires on its own and only on its own', () => {
  const only = (mutate, expected) => {
    const a = clone(REAL);
    mutate(a);
    const p = shapeProblems(a);
    assert.equal(p.length, 1, JSON.stringify(p));
    assert.match(p[0], expected);
  };
  assert.deepEqual(shapeProblems(REAL), []);
  only((a) => (a.recipient = 'nope'), /recipient/);
  only((a) => (a.recipient = 5), /recipient/);
  only((a) => (a.recipient = '0x12'), /recipient/);
  only((a) => (a.request = null), /request is missing/);
  only((a) => (a.request = 'x'), /request is missing/);
  only((a) => (a.request.body = 1), /request\.body/);
  only((a) => delete a.request.method, /request\.method/);
  only((a) => (a.reponseResolve = {}), /reponseResolve must be an array/);
  only((a) => (a.reponseResolve[0].parsePath = 3), /parsePath/);
  only((a) => (a.data = {}), /data must be a string/);
  only((a) => delete a.attConditions, /attConditions/);
  only((a) => (a.additionParams = null), /additionParams/);
  only((a) => (a.timestamp = 0), /timestamp/);
  only((a) => (a.timestamp = -5), /timestamp/);
  only((a) => (a.timestamp = 1.5), /timestamp/);
  only((a) => (a.timestamp = '1'), /timestamp/);
  only((a) => (a.signatures = []), /signatures/);
  only((a) => (a.signatures = 'x'), /signatures/);
  only((a) => (a.signatures = [5]), /signatures/);
  only((a) => (a.signatures = [REAL.signatures[0], 'zz']), /signatures/);
  only((a) => (a.signatures = ['0x' + 'g'.repeat(130)]), /signatures/);
  for (const bad of [null, 5, 'x', []]) assert.deepEqual(shapeProblems(bad), ['not an object']);
});

test('reasons: malformed and signature-invalid are told apart', () => {
  const ev = (a) => evaluate(a, {}, { ethers, now: NOW });
  assert.deepEqual(ev({}).reasons, ['malformed']);
  const unrecoverable = clone(REAL);
  unrecoverable.signatures = ['0x' + '00'.repeat(65)];
  assert.deepEqual(ev(unrecoverable).reasons, ['signature-invalid']);
  assert.equal(ev({}).facts.id, null);
});

test('policy: age limit boundary is exact', () => {
  const at = (age, max) => evaluate(REAL, { maxAgeSeconds: max }, { ethers, now: REAL.timestamp + age * 1000 }).reasons;
  assert.deepEqual(at(300, 300), []);
  assert.deepEqual(at(301, 300), ['too-old']);
  assert.deepEqual(at(0, 300), []);
  assert.deepEqual(at(10 ** 6, 0), [], 'zero means no limit');
  assert.deepEqual(at(10 ** 6, undefined), []);
  assert.deepEqual(at(10 ** 6, NaN), []);
  assert.deepEqual(at(10 ** 6, -5), []);
  assert.deepEqual(at(10 ** 6, Infinity), [], 'infinite limit is no limit');
  const future = (s) => evaluate(REAL, {}, { ethers, now: REAL.timestamp - s * 1000 }).reasons;
  assert.deepEqual(future(300), [], 'five minutes of clock skew is tolerated');
  assert.deepEqual(future(301), ['from-the-future']);
});

test('policy: https, hosts and methods are case-insensitive and exact', () => {
  const ev = (p) => evaluate(REAL, p, { ethers, now: NOW }).reasons;
  assert.deepEqual(ev({ allowedHosts: ['API.GitHub.com'] }), []);
  assert.deepEqual(ev({ allowedHosts: ['github.com'] }), ['host-not-allowed'], 'a parent domain is not a match');
  assert.deepEqual(ev({ allowedHosts: ['xapi.github.com', 'api.github.com.evil.io'] }), ['host-not-allowed']);
  assert.deepEqual(ev({ allowedHosts: [] }), []);
  assert.deepEqual(ev({ allowedMethods: ['get', 'POST'] }), []);
  assert.deepEqual(ev({ attestors: ['0x5ED3176045F68617B0958A61AC1868875C98C14D'] }), []);
  assert.deepEqual(ev({ attestors: [] }), [], 'empty list falls back to the Primus attestor');
  assert.deepEqual(ev({ requireHttps: false }), []);
});

test('entry: the policy is recorded in the log in its pruned form', () => {
  const n = new Notary({ ethers, privateKey: KEY, clock: () => NOW });
  const { entry } = n.notarize(REAL, { allowedHosts: ['api.github.com'], allowedMethods: ['GET'], attestors: ['0x5ed3176045f68617b0958a61ac1868875c98c14d'], maxAgeSeconds: 600, requireHttps: false, junk: 1 });
  assert.deepEqual(entry.policy, { attestors: ['0x5ed3176045f68617b0958a61ac1868875c98c14d'], allowedHosts: ['api.github.com'], allowedMethods: ['GET'], maxAgeSeconds: 600, requireHttps: false });
  const { entry: e2 } = n.notarize({}, { maxAgeSeconds: -1, allowedHosts: [], requireHttps: true });
  assert.deepEqual(e2.policy, {});
});

test('entry: checkedAt, logId, signer and recipient are recorded lowercase and correct', () => {
  const n = new Notary({ ethers, privateKey: KEY, clock: () => NOW });
  const { entry, receipt } = n.notarize(REAL, {});
  assert.equal(entry.checkedAt, NOW);
  assert.equal(entry.attestation.signer, '0x5ed3176045f68617b0958a61ac1868875c98c14d');
  assert.equal(entry.attestation.attestedAt, REAL.timestamp);
  assert.equal(entry.attestation.method, 'GET');
  assert.equal(receipt.sth.logId, new ethers.Wallet(KEY).address.toLowerCase());
  assert.equal(receipt.sth.timestamp, NOW);
  assert.equal(receipt.sth.size, 1);
});

test('merkle: consistency with an empty proof is only valid when sizes are equal or first is 0', () => {
  const t = new MerkleTree();
  for (let i = 0; i < 9; i++) t.append(leafHash(new Uint8Array([i])));
  for (const first of [3, 5, 6, 7]) assert.equal(verifyConsistency(first, 9, t.root(first), t.root(9), []), false, 'non power of two, empty proof, first=' + first);
  assert.equal(verifyConsistency(4, 9, t.root(4), t.root(9), []), false, 'power of two, empty proof');
  assert.equal(verifyConsistency(0, 9, t.root(0), t.root(9), []), true);
  assert.equal(verifyConsistency(0, 9, t.root(0), t.root(9), [new Uint8Array(32)]), false);
});

test('merkle: parseProof limits', () => {
  assert.equal(parseProof(Array(64).fill('00'.repeat(32))).length, 64);
  assert.throws(() => parseProof(Array(65).fill('00'.repeat(32))), TypeError);
  assert.throws(() => parseProof('x'), TypeError);
  assert.throws(() => parseProof(['00']), TypeError);
  assert.throws(() => parseProof([5]), TypeError);
  assert.deepEqual(parseProof([]), []);
});

test('receipt: details and statuses of the individual checks', () => {
  const n = new Notary({ ethers, privateKey: KEY, clock: () => NOW });
  const { receipt } = n.notarize(REAL, {});
  const v = verifyReceipt(receipt, { ethers });
  const by = (id) => v.checks.find((c) => c.id === id);
  assert.match(by('inclusion').detail, /leaf 0 of 1 hashes up to the signed root/);
  assert.match(by('signature').detail, new RegExp(receipt.sth.logId));
  assert.equal(by('identity').ok, null, 'identity is reported as not checked, not as passed');
  assert.match(by('identity').detail, /not checked/);
  assert.match(by('opening').detail, /sha256/);
  const bad = clone(receipt);
  bad.sth.root = 'zz';
  assert.match(verifyReceipt(bad, { ethers }).checks.find((c) => c.id === 'inclusion').detail, /does not lead/);
  const noOpen = clone(receipt);
  delete noOpen.opening;
  assert.equal(verifyReceipt(noOpen, { ethers }).checks.find((c) => c.id === 'opening').ok, null);
  assert.equal(verifyReceipt(noOpen, { ethers }).ok, true, 'skipped checks do not fail a receipt');
  const wrongId = verifyReceipt(receipt, { ethers, expectedLogId: '0x' + '9'.repeat(40) });
  assert.match(wrongId.checks.find((c) => c.id === 'identity').detail, /expected 0x9+, got/);
  assert.equal(verifyReceipt(receipt, { ethers, expectedLogId: receipt.sth.logId.toUpperCase().replace('0X', '0x') }).ok, true, 'log address compares case-insensitively');
});

test('receipt: a signature from garbage never passes', () => {
  const n = new Notary({ ethers, privateKey: KEY, clock: () => NOW });
  const { receipt } = n.notarize(REAL, {});
  for (const sig of ['', '0x', 'nope', 12, null, '0x' + '00'.repeat(65), '0x' + 'ff'.repeat(65)]) {
    const r = clone(receipt);
    r.sth.signature = sig;
    const v = verifyReceipt(r, { ethers });
    assert.equal(v.checks.find((c) => c.id === 'signature').ok, false, String(sig));
    assert.equal(v.ok, false);
  }
  const r2 = clone(receipt);
  r2.sth.logId = 5;
  assert.equal(verifyReceipt(r2, { ethers }).ok, false);
  const r3 = clone(receipt);
  r3.opening = { data: 5, salt: 'x' };
  assert.equal(verifyReceipt(r3, { ethers }).checks.find((c) => c.id === 'opening').ok, false);
});

test('audit: garbage heads and proofs fail cleanly', () => {
  const n = new Notary({ ethers, privateKey: KEY, clock: () => NOW });
  for (let i = 0; i < 6; i++) n.notarize({ i }, {});
  const a = n.sth(2);
  const b = n.sth(6);
  const proof = n.consistencyProof(2, 6);
  assert.ok(verifyAppendOnly(a, b, proof, { ethers }).ok);
  assert.equal(verifyAppendOnly({ ...a, signature: '0x' }, b, proof, { ethers }).ok, false);
  assert.equal(verifyAppendOnly(a, { ...b, root: 'xx' }, proof, { ethers }).checks.find((c) => c.id === 'consistent').ok, false);
  assert.equal(verifyAppendOnly(a, b, [5], { ethers }).checks.find((c) => c.id === 'consistent').ok, false);
  assert.equal(verifyAppendOnly(a, b, [...proof].reverse(), { ethers }).ok, false);
  assert.equal(verifyAppendOnly(a, { ...b, size: 7 }, proof, { ethers }).ok, false);
  assert.equal(verifyAppendOnly(n.sth(6), n.sth(6), [], { ethers }).ok, true, 'a head is consistent with itself');
});

test('bytes: fromHex reads exactly the right number of bytes', () => {
  assert.equal(fromHex('0aff').length, 2);
  assert.equal(toHex(fromHex('00ff10')), '00ff10');
  assert.equal(fromHex('').length, 0);
});
