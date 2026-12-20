import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { ethers } from '../scripts/ethers-node.js';
import { Notary, verifyReceipt, verifyAppendOnly, verifyTreeHead, signTreeHead, entryLeaf, commit } from '../public/lib/notary.js';
import { verifySignature, evaluate, shapeProblems, PRIMUS_ATTESTOR, attestationDigest } from '../public/lib/attestation.js';
import { MerkleTree } from '../public/lib/merkle.js';
import { toHex } from '../public/lib/bytes.js';

const REAL = JSON.parse(readFileSync(new URL('../examples/primus-live-attestation.json', import.meta.url), 'utf8'));
const clone = (x) => JSON.parse(JSON.stringify(x));
const KEY = '0x' + '11'.repeat(32);
const NOW = REAL.timestamp + 60_000; // one minute after the attestation was made
const mk = (extra = {}) => {
  let t = NOW;
  return new Notary({ ethers, privateKey: KEY, clock: () => (t += 1000), ...extra });
};

test('the real Primus attestation verifies and was signed by the Primus attestor', () => {
  const r = verifySignature(REAL, ethers);
  assert.ok(r.ok, JSON.stringify(r));
  assert.equal(r.signer.toLowerCase(), PRIMUS_ATTESTOR.toLowerCase());
  assert.match(r.digest, /^0x[0-9a-f]{64}$/);
});

test('evaluate: accepts the real attestation under a matching policy and exposes facts', () => {
  const r = evaluate(REAL, { allowedHosts: ['api.github.com'], allowedMethods: ['get'], maxAgeSeconds: 300 }, { ethers, now: NOW });
  assert.equal(r.verdict, 'accepted');
  assert.deepEqual(r.reasons, []);
  assert.equal(r.facts.host, 'api.github.com');
  assert.equal(r.facts.path, '/users/octocat');
  assert.equal(r.facts.ageSeconds, 60);
  assert.equal(r.facts.https, true);
});

test('evaluate: every policy reason triggers on its own', () => {
  const run = (att, policy, now = NOW, seen = new Set()) => evaluate(att, policy, { ethers, now, seen });
  assert.deepEqual(run(REAL, { allowedHosts: ['example.com'] }).reasons, ['host-not-allowed']);
  assert.deepEqual(run(REAL, { allowedMethods: ['POST'] }).reasons, ['method-not-allowed']);
  assert.deepEqual(run(REAL, { maxAgeSeconds: 30 }).reasons, ['too-old']);
  assert.deepEqual(run(REAL, {}, REAL.timestamp - 10 * 60_000).reasons, ['from-the-future']);
  assert.deepEqual(run(REAL, { attestors: ['0x' + '22'.repeat(20)] }).reasons, ['attestor-mismatch']);
  assert.deepEqual(run(REAL, {}, NOW, new Set([attestationDigest(REAL, ethers).toLowerCase()])).reasons, ['replay']);
  const http = clone(REAL);
  http.request.url = 'http://api.github.com/users/octocat';
  assert.ok(run(http, {}).reasons.includes('signature-invalid') === false);
  assert.ok(run(http, {}).reasons.includes('attestor-mismatch'), 'changing the URL breaks the signature, so the signer differs');
});

test('evaluate: changing any signed field makes the recovered signer different', () => {
  const edits = [
    (a) => (a.data = a.data.replace('25723', '99999')),
    (a) => (a.recipient = '0x' + '1'.repeat(40)),
    (a) => (a.timestamp += 1),
    (a) => (a.request.url += 'x'),
    (a) => (a.request.method = 'POST'),
    (a) => (a.request.body = 'x'),
    (a) => (a.request.header = '{}'),
    (a) => (a.attConditions = a.attConditions.replace('login', 'logon')),
    (a) => (a.additionParams = '{"algorithmType":"mpctls"}'),
    (a) => (a.reponseResolve[0].parsePath = '$.name'),
    (a) => a.reponseResolve.reverse(),
    (a) => a.reponseResolve.pop(),
  ];
  for (const [i, edit] of edits.entries()) {
    const a = clone(REAL);
    edit(a);
    const r = evaluate(a, {}, { ethers, now: NOW });
    assert.equal(r.verdict, 'rejected', 'edit ' + i);
    assert.ok(r.reasons.includes('attestor-mismatch') || r.reasons.includes('signature-invalid'), 'edit ' + i + ' ' + r.reasons);
  }
});

test('evaluate: junk never throws and is always rejected', () => {
  const junk = [null, undefined, 0, 'x', [], {}, { request: 1 }, { ...clone(REAL), signatures: ['0x00'] }, { ...clone(REAL), signatures: [] }, { ...clone(REAL), timestamp: 'now' }, { ...clone(REAL), recipient: 'nope' }, { ...clone(REAL), reponseResolve: [null] }, { ...clone(REAL), request: { ...REAL.request, url: 'not a url' } }];
  for (const j of junk) {
    const r = evaluate(j, {}, { ethers, now: NOW });
    assert.equal(r.verdict, 'rejected');
    assert.ok(r.reasons.length > 0);
  }
  assert.ok(shapeProblems({}).length > 3);
  // random garbage signature of the right shape
  const bad = clone(REAL);
  bad.signatures = ['0x' + 'ab'.repeat(65)];
  assert.equal(evaluate(bad, {}, { ethers, now: NOW }).verdict, 'rejected');
});

test('notary: accepting the real attestation gives a receipt that verifies offline', () => {
  const n = mk();
  const { entry, receipt } = n.notarize(REAL, { allowedHosts: ['api.github.com'] });
  assert.equal(entry.verdict, 'accepted');
  assert.equal(n.size, 1);
  const v = verifyReceipt(receipt, { ethers, expectedLogId: n.logId });
  assert.ok(v.ok, JSON.stringify(v.checks));
  assert.deepEqual(v.checks.map((c) => c.id), ['shape', 'leaf', 'inclusion', 'signature', 'identity', 'opening']);
  assert.ok(v.checks.every((c) => c.ok === true));
  assert.equal(receipt.opening.data, REAL.data);
  assert.ok(!JSON.stringify(entry).includes('25723'), 'the data itself is never in the log');
  assert.ok(!JSON.stringify(entry).includes(receipt.opening.salt), 'the salt is never in the log');
});

test('notary: rejections are logged too, and a replay is caught', () => {
  const n = mk();
  const a = n.notarize(REAL, {});
  const b = n.notarize(REAL, {});
  assert.equal(a.entry.verdict, 'accepted');
  assert.equal(b.entry.verdict, 'rejected');
  assert.deepEqual(b.entry.reasons, ['replay']);
  const c = n.notarize(REAL, { allowedHosts: ['example.com'] });
  assert.deepEqual(c.entry.reasons, ['host-not-allowed', 'replay']);
  assert.equal(n.size, 3);
  for (const x of [a, b, c]) assert.ok(verifyReceipt(x.receipt, { ethers, expectedLogId: n.logId }).ok);
});

test('notary: rejected-before-accepted does not poison replay protection', () => {
  const n = mk();
  const r1 = n.notarize(REAL, { allowedHosts: ['example.com'] });
  assert.equal(r1.entry.verdict, 'rejected');
  const r2 = n.notarize(REAL, {});
  assert.equal(r2.entry.verdict, 'accepted', 'a policy rejection must not burn the attestation');
});

test('notary: junk is logged with a hash and no data commitment, and never throws', () => {
  const n = mk();
  for (const junk of [null, {}, 'text', [1, 2], { a: { b: 1 } }, 42, undefined]) {
    const { entry, receipt } = n.notarize(junk, {});
    assert.equal(entry.verdict, 'rejected');
    assert.equal(entry.attestation.signed, false);
    assert.equal(entry.attestation.dataCommitment, null);
    assert.equal(receipt.opening, undefined);
    assert.ok(verifyReceipt(receipt, { ethers }).checks.find((c) => c.id === 'inclusion').ok);
  }
  assert.equal(n.size, 7);
});

test('notary: the log is deterministic for a given sequence of entries', () => {
  const a = mk();
  a.notarize(REAL, {});
  a.notarize({}, {});
  const b = new Notary({ ethers, privateKey: KEY, entries: a.entries });
  assert.equal(toHex(b.tree.root()), toHex(a.tree.root()));
  assert.equal(b.size, 2);
  assert.ok(b.accepted.has(a.entries[0].attestation.id), 'replay memory is rebuilt from the log');
});

test('receipt: every kind of tampering is detected', () => {
  const n = mk();
  n.notarize({}, {});
  n.notarize(REAL, {});
  n.notarize({}, {});
  const { receipt } = { receipt: n.receipt(1) };
  receipt.opening = undefined;
  const ok = (r, opts = { ethers, expectedLogId: n.logId }) => verifyReceipt(r, opts);
  assert.ok(ok(receipt).ok);
  const failing = (mutate, id) => {
    const r = clone(receipt);
    mutate(r);
    const v = ok(r);
    assert.ok(!v.ok, 'tamper not detected for ' + id);
    assert.equal(v.checks.find((c) => c.id === id)?.ok, false, 'expected failing check ' + id + ' got ' + JSON.stringify(v.checks.map((c) => [c.id, c.ok])));
  };
  failing((r) => (r.entry.verdict = 'rejected'), 'inclusion');
  failing((r) => (r.entry.reasons = ['x']), 'inclusion');
  failing((r) => (r.entry.attestation.host = 'evil.example'), 'inclusion');
  failing((r) => (r.entry.checkedAt += 1), 'inclusion');
  failing((r) => (r.index = 0), 'inclusion');
  failing((r) => (r.index = 2), 'inclusion');
  failing((r) => (r.proof[0] = '00'.repeat(32)), 'inclusion');
  failing((r) => r.proof.pop(), 'inclusion');
  failing((r) => r.proof.push('00'.repeat(32)), 'inclusion');
  failing((r) => (r.sth.root = '00'.repeat(32)), 'inclusion');
  failing((r) => (r.sth.size = 2), 'inclusion');
  failing((r) => (r.sth.timestamp += 1), 'signature');
  // (the final byte is the recovery id, where 00 and 1b mean the same thing, so flip a byte inside r instead)
  failing((r) => (r.sth.signature = r.sth.signature.slice(0, 10) + (r.sth.signature[10] === 'a' ? 'b' : 'a') + r.sth.signature.slice(11)), 'signature');
  failing((r) => (r.sth.logId = '0x' + '33'.repeat(20)), 'signature');
  failing((r) => (r.proof = ['zz']), 'inclusion');
  // A different key signing a self-consistent receipt is caught by the identity check.
  const other = new Notary({ ethers, privateKey: '0x' + '22'.repeat(32), entries: n.entries, clock: () => NOW });
  const forged = other.receipt(1);
  assert.ok(verifyReceipt(forged, { ethers }).ok, 'internally consistent without an expected identity');
  const v = verifyReceipt(forged, { ethers, expectedLogId: n.logId });
  assert.ok(!v.ok);
  assert.equal(v.checks.find((c) => c.id === 'identity').ok, false);
});

test('receipt: junk input yields a failed result and never throws', () => {
  for (const j of [null, undefined, 1, 'x', [], {}, { entry: {}, index: 0, proof: [], sth: {} }, { entry: { a: 1.5 }, index: 0, proof: [], sth: { size: 1, root: 'aa' } }]) {
    const v = verifyReceipt(j, { ethers });
    assert.equal(v.ok, false);
  }
});

test('opening: the disclosed data proves the commitment, anything else does not', () => {
  const n = mk();
  const { receipt } = n.notarize(REAL, {});
  assert.ok(verifyReceipt(receipt, { ethers }).ok);
  for (const mutate of [(o) => (o.data = o.data.replace('octocat', 'octocaT')), (o) => (o.salt = '00'.repeat(16)), (o) => (o.data = ''), (o) => delete o.salt]) {
    const r = clone(receipt);
    mutate(r.opening);
    const v = verifyReceipt(r, { ethers });
    assert.equal(v.checks.find((c) => c.id === 'opening').ok, false);
    assert.ok(!v.ok);
  }
  assert.equal(commit('a', '00'), commit('a', '00'));
  assert.notEqual(commit('a', '00'), commit('a', '01'));
});

test('auditor: heads of a growing log are consistent; a rewritten history is caught', () => {
  const n = mk();
  n.notarize({}, {});
  n.notarize(REAL, {});
  n.notarize({ x: 1 }, {});
  const old = n.sth();
  for (let i = 0; i < 9; i++) n.notarize({ i }, {});
  const now = n.sth();
  const proof = n.consistencyProof(old.size, now.size);
  const good = verifyAppendOnly(old, now, proof, { ethers });
  assert.ok(good.ok, JSON.stringify(good.checks));

  // Operator quietly rewrites entry 1 and re-signs: the new head cannot extend the old one.
  const entries = clone(n.entries);
  entries[1].verdict = 'rejected';
  const rewritten = new Notary({ ethers, privateKey: KEY, entries, clock: () => NOW + 1e6 });
  const fork = rewritten.sth();
  assert.equal(fork.size, now.size);
  const bad = verifyAppendOnly(old, fork, rewritten.consistencyProof(old.size, fork.size), { ethers });
  assert.ok(!bad.ok);
  assert.equal(bad.checks.find((c) => c.id === 'consistent').ok, false);
  assert.ok(bad.checks.find((c) => c.id === 'sig-new').ok, 'the fork is validly signed; only the history check exposes it');

  // Truncation: a newer head smaller than the older one.
  const small = verifyAppendOnly(now, old, [], { ethers });
  assert.equal(small.checks.find((c) => c.id === 'order').ok, false);
  // Different log.
  const other = new Notary({ ethers, privateKey: '0x' + '44'.repeat(32), entries: n.entries, clock: () => NOW }).sth();
  assert.equal(verifyAppendOnly(old, other, proof, { ethers }).checks.find((c) => c.id === 'same-log').ok, false);
  // Corrupted proof.
  const corrupted = proof.slice();
  corrupted[0] = '00'.repeat(32);
  assert.equal(verifyAppendOnly(old, now, corrupted, { ethers }).ok, false);
  assert.equal(verifyAppendOnly(old, now, 'nope', { ethers }).ok, false);
});

test('tree head: signature round trip and tamper', () => {
  const head = { logId: new ethers.Wallet(KEY).address.toLowerCase(), size: 5, root: '00'.repeat(32), timestamp: 123 };
  const signed = signTreeHead(head, KEY, ethers);
  assert.ok(verifyTreeHead(signed, ethers));
  assert.ok(!verifyTreeHead({ ...signed, size: 6 }, ethers));
  assert.ok(!verifyTreeHead({ ...signed, signature: '0x1234' }, ethers));
  assert.ok(!verifyTreeHead({ ...signed, logId: '0x' + '55'.repeat(20) }, ethers));
});

test('stress: 300 mixed submissions, every receipt verifies and every pair of heads is consistent', () => {
  const n = mk();
  const heads = [];
  const receipts = [];
  for (let i = 0; i < 300; i++) {
    const which = i % 3;
    const att = which === 0 ? { junk: i } : which === 1 ? REAL : Object.assign(clone(REAL), { timestamp: REAL.timestamp + i });
    const { receipt } = n.notarize(att, which === 1 ? {} : { maxAgeSeconds: 5 });
    receipts.push(receipt);
    if (i % 50 === 49) heads.push(n.sth());
  }
  for (const r of receipts) assert.ok(verifyReceipt(r, { ethers, expectedLogId: n.logId }).ok);
  // Receipts issued early are still valid against much later heads via their own proofs.
  const first = n.receipt(0, 300);
  assert.ok(verifyReceipt(first, { ethers }).ok);
  for (let i = 0; i < heads.length; i++)
    for (let j = i; j < heads.length; j++) assert.ok(verifyAppendOnly(heads[i], heads[j], n.consistencyProof(heads[i].size, heads[j].size), { ethers }).ok);
  assert.equal(n.entries.filter((e) => e.verdict === 'accepted').length, 1, 'REAL is accepted exactly once');
});

test('entry leaf hashing is order and content sensitive', () => {
  const n = mk();
  n.notarize({}, {});
  n.notarize({ a: 1 }, {});
  const t = new MerkleTree([entryLeaf(n.entries[1]), entryLeaf(n.entries[0])]);
  assert.notEqual(toHex(t.root()), toHex(n.tree.root()));
});
