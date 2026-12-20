import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, appendFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ethers } from '../scripts/ethers-node.js';
import { openStore } from '../scripts/store.js';
import { createNotaryServer } from '../scripts/server.js';
import { verifyReceipt, verifyAppendOnly } from '../public/lib/notary.js';

const BIN = new URL('../bin/proof-notary.js', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const REAL = new URL('../examples/primus-live-attestation.json', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const tmp = () => mkdtempSync(join(tmpdir(), 'notary-test-'));
const run = (...args) => spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8' });

test('cli: help, version and usage errors', () => {
  assert.match(run('--help').stdout, /tamper-evident/);
  assert.match(run('--version').stdout, /^1\.0\.0/);
  assert.equal(run('bogus').status, 2);
  assert.equal(run('verify').status, 2);
  assert.equal(run('verify', join(tmp(), 'nope.json')).status, 2);
  assert.equal(run('notarize', REAL, '--port').status, 2);
});

test('cli: check, notarize, verify, consistency and audit work end to end', () => {
  const dir = tmp();
  try {
    assert.equal(run('check', REAL).status, 0);
    const out = join(dir, 'r.json');
    const n1 = run('notarize', REAL, '--dir', join(dir, 'data'), '--out', out);
    assert.equal(n1.status, 0, n1.stderr);
    assert.match(n1.stderr, /ACCEPTED/);
    const receipt = JSON.parse(readFileSync(out, 'utf8'));
    const logId = receipt.sth.logId;

    const v = run('verify', out, '--log-id', logId);
    assert.equal(v.status, 0, v.stderr);
    assert.match(v.stderr, /RECEIPT VALID/);
    assert.equal(run('verify', out, '--log-id', '0x' + '77'.repeat(20)).status, 1);

    // tamper with the receipt on disk
    const bad = JSON.parse(readFileSync(out, 'utf8'));
    bad.entry.verdict = 'rejected';
    writeFileSync(join(dir, 'bad.json'), JSON.stringify(bad));
    const vb = run('verify', join(dir, 'bad.json'));
    assert.equal(vb.status, 1);
    assert.match(vb.stderr, /RECEIPT INVALID/);

    // second submission of the same attestation is a replay: exit 1, but still logged
    const n2 = run('notarize', REAL, '--dir', join(dir, 'data'));
    assert.equal(n2.status, 1);
    assert.match(n2.stderr, /REJECTED \(replay\)/);

    // the log persisted across processes and kept its identity
    const sth = JSON.parse(run('sth', '--dir', join(dir, 'data')).stdout);
    assert.equal(sth.size, 2);
    assert.equal(sth.logId, logId);

    run('notarize', join(dir, 'bad.json'), '--dir', join(dir, 'data'));
    const c = run('consistency', '1', '3', '--dir', join(dir, 'data'));
    assert.equal(c.status, 0, c.stderr);
    writeFileSync(join(dir, 'c.json'), c.stdout);
    const a = run('audit', join(dir, 'c.json'));
    assert.equal(a.status, 0, a.stderr);
    assert.match(a.stderr, /LOG ONLY GREW/);
    const forged = JSON.parse(c.stdout);
    forged.proof[0] = '00'.repeat(32);
    writeFileSync(join(dir, 'c2.json'), JSON.stringify(forged));
    assert.equal(run('audit', join(dir, 'c2.json')).status, 1);
    assert.equal(run('consistency', '5', '2', '--dir', join(dir, 'data')).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('cli: an attestation with a broken signature is rejected and exit code is 1', () => {
  const dir = tmp();
  try {
    const att = JSON.parse(readFileSync(REAL, 'utf8'));
    att.data = att.data.replace('25723', '1');
    writeFileSync(join(dir, 'a.json'), JSON.stringify(att));
    assert.equal(run('check', join(dir, 'a.json')).status, 0, 'recovers some other signer, so the shape is fine');
    const n = run('notarize', join(dir, 'a.json'), '--dir', join(dir, 'd'));
    assert.equal(n.status, 1);
    assert.match(n.stderr, /attestor-mismatch/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('store: the log and key persist, and a corrupted log is refused', () => {
  const dir = tmp();
  try {
    const a = openStore(dir);
    a.notarize({ x: 1 }, {});
    const b = openStore(dir);
    assert.equal(b.notary.size, 1);
    assert.equal(b.notary.logId, a.notary.logId);
    appendFileSync(join(dir, 'log.jsonl'), '{not json\n');
    assert.throws(() => openStore(dir), /corrupted/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

async function withServer(fn) {
  const dir = tmp();
  const store = openStore(dir);
  const server = createNotaryServer(store);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try {
    await fn(base, store);
  } finally {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  }
}
const post = (base, body, headers = { 'Content-Type': 'application/json' }) => fetch(base + '/v1/notarize', { method: 'POST', headers, body: typeof body === 'string' ? body : JSON.stringify(body) });

test('server: notarize, read back proofs and verify everything client side', async () => {
  await withServer(async (base, store) => {
    const real = JSON.parse(readFileSync(REAL, 'utf8'));
    const r = await post(base, { attestation: real, policy: { allowedHosts: ['api.github.com'] } });
    assert.equal(r.status, 200);
    const body = await r.json();
    assert.equal(body.verdict, 'accepted');
    assert.ok(verifyReceipt(body.receipt, { ethers, expectedLogId: store.notary.logId }).ok);
    for (let i = 0; i < 6; i++) await post(base, { attestation: { n: i } });
    const log = await (await fetch(base + '/v1/log')).json();
    assert.equal(log.size, 7);
    assert.equal(log.logId, store.notary.logId);
    const inc = await (await fetch(base + '/v1/inclusion?index=3&size=7')).json();
    assert.ok(verifyReceipt(inc, { ethers, expectedLogId: log.logId }).ok);
    const cons = await (await fetch(base + '/v1/consistency?first=1&second=7')).json();
    assert.ok(verifyAppendOnly(cons.first, cons.second, cons.proof, { ethers }).ok);
    const page = await (await fetch(base + '/v1/entries?start=2&end=5')).json();
    assert.equal(page.entries.length, 3);
    const sth = await (await fetch(base + '/v1/sth')).json();
    assert.equal(sth.size, 7);
  });
});

test('server: bad requests get clean 4xx answers, never a crash', async () => {
  await withServer(async (base) => {
    const code = async (p, init) => (await fetch(base + p, init)).status;
    assert.equal((await post(base, '{nope')).status, 400);
    assert.equal((await post(base, [1])).status, 400);
    assert.equal((await post(base, {})).status, 400);
    assert.equal((await post(base, '{}', { 'Content-Type': 'text/plain' })).status, 415);
    assert.equal((await post(base, JSON.stringify({ attestation: { pad: 'x'.repeat(300_000) } }))).status, 413);
    assert.equal(await code('/v1/inclusion?index=5'), 400);
    assert.equal(await code('/v1/inclusion?index=abc'), 400);
    assert.equal(await code('/v1/inclusion'), 400);
    assert.equal(await code('/v1/consistency?first=3&second=1'), 400);
    assert.equal(await code('/v1/consistency?first=-1'), 400);
    assert.equal(await code('/v1/nope'), 404);
    assert.equal(await code('/v1/sth', { method: 'DELETE' }), 405);
    assert.equal(await code('/', { method: 'POST' }), 405);
    assert.equal((await fetch(base + '/v1/log')).status, 200, 'still alive after all of that');
    for (const p of ['/../package.json', '/%2e%2e/package.json', '/..%2fpackage.json', '/%00', '/lib/..%2f..%2fpackage.json']) {
      const r = await fetch(base + p);
      assert.ok([400, 403, 404].includes(r.status), p + ' -> ' + r.status);
      assert.ok(!(await r.text()).includes('proof-notary'), p);
    }
    assert.equal(await code('/index.html'), 200);
    assert.equal(await code('/lib/merkle.js'), 200);
  });
});
