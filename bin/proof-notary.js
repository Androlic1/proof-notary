#!/usr/bin/env node
import { readFileSync, writeFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ethers } from '../scripts/ethers-node.js';
import { openStore } from '../scripts/store.js';
import { createNotaryServer } from '../scripts/server.js';
import { verifyReceipt, verifyAppendOnly } from '../public/lib/notary.js';
import { verifySignature } from '../public/lib/attestation.js';

const VERSION = '1.0.0';
const HELP = `proof-notary ${VERSION}

A tamper-evident log of attestation verdicts with receipts that verify offline.

  proof-notary notarize <attestation.json> [--policy p.json] [--dir ./notary-data] [--out receipt.json]
  proof-notary verify <receipt.json> [--log-id 0x...]       check a receipt offline
  proof-notary check <attestation.json>                      check an attestation signature only
  proof-notary sth [--dir ./notary-data]                     print the current signed tree head
  proof-notary consistency <first> <second> [--dir ...]      proof that the log only grew
  proof-notary audit <consistency.json>                      verify such a proof
  proof-notary serve [--dir ./notary-data] [--port 8787] [--host 127.0.0.1]

Exit codes: 0 ok, 1 verification failed or attestation rejected, 2 usage or I/O error.`;

class Usage extends Error {}

function parse(argv) {
  const flags = {};
  const pos = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const [k, v] = a.slice(2).split('=');
      flags[k] = v ?? argv[++i];
      if (flags[k] === undefined) throw new Usage(`--${k} needs a value`);
    } else pos.push(a);
  }
  return { flags, pos };
}

function load(path) {
  try {
    return JSON.parse(readFileSync(path, 'utf8').replace(/^﻿/, ''));
  } catch (e) {
    throw new Usage(`cannot read ${path}: ${e.code === 'ENOENT' ? 'file not found' : e.message}`);
  }
}

const print = (x) => console.log(JSON.stringify(x, null, 2));

function showChecks(result) {
  for (const c of result.checks) console.error(`${c.ok === true ? '  ok ' : c.ok === false ? ' FAIL' : ' skip'}  ${c.label}${c.detail ? ' (' + c.detail + ')' : ''}`);
}

export async function main(argv) {
  const cmd = argv[0];
  if (!cmd || cmd === '--help' || cmd === '-h' || cmd === 'help') return console.log(HELP), 0;
  if (cmd === '--version' || cmd === '-v') return console.log(VERSION), 0;
  const { flags, pos } = parse(argv.slice(1));
  const dir = flags.dir || './notary-data';

  if (cmd === 'check') {
    if (pos.length !== 1) throw new Usage('check needs <attestation.json>');
    const r = verifySignature(load(pos[0]), ethers);
    print({ ok: r.ok, signer: r.signer, digest: r.digest, problems: r.problems });
    return r.ok ? 0 : 1;
  }
  if (cmd === 'notarize') {
    if (pos.length !== 1) throw new Usage('notarize needs <attestation.json>');
    const att = load(pos[0]);
    const policy = flags.policy ? load(flags.policy) : {};
    const store = openStore(dir);
    const { entry, receipt } = store.notarize(att, policy);
    if (flags.out) writeFileSync(flags.out, JSON.stringify(receipt, null, 2) + '\n');
    else print(receipt);
    console.error(`${entry.verdict.toUpperCase()}${entry.reasons.length ? ' (' + entry.reasons.join(', ') + ')' : ''}  entry #${receipt.index}  log ${store.notary.logId}`);
    return entry.verdict === 'accepted' ? 0 : 1;
  }
  if (cmd === 'verify') {
    if (pos.length !== 1) throw new Usage('verify needs <receipt.json>');
    const result = verifyReceipt(load(pos[0]), { ethers, expectedLogId: flags['log-id'] });
    showChecks(result);
    console.error(result.ok ? 'RECEIPT VALID' : 'RECEIPT INVALID');
    return result.ok ? 0 : 1;
  }
  if (cmd === 'sth') return print(openStore(dir).notary.sth()), 0;
  if (cmd === 'consistency') {
    if (pos.length !== 2) throw new Usage('consistency needs <first> <second>');
    const { notary } = openStore(dir);
    const first = Number(pos[0]);
    const second = Number(pos[1]);
    if (!Number.isInteger(first) || !Number.isInteger(second) || first < 0 || first > second || second > notary.size) throw new Usage(`sizes must satisfy 0 <= first <= second <= ${notary.size}`);
    print({ first: notary.sth(first), second: notary.sth(second), proof: notary.consistencyProof(first, second) });
    return 0;
  }
  if (cmd === 'audit') {
    if (pos.length !== 1) throw new Usage('audit needs <consistency.json>');
    const d = load(pos[0]);
    if (!d || !d.first || !d.second) throw new Usage('file must contain "first", "second" and "proof"');
    const result = verifyAppendOnly(d.first, d.second, d.proof, { ethers });
    showChecks(result);
    console.error(result.ok ? 'LOG ONLY GREW' : 'LOG WAS ALTERED');
    return result.ok ? 0 : 1;
  }
  if (cmd === 'serve') {
    const port = Number(flags.port ?? 8787);
    const host = flags.host || '127.0.0.1';
    if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Usage('--port must be 0-65535');
    const store = openStore(dir);
    const server = createNotaryServer(store);
    await new Promise((resolve) => server.listen(port, host, resolve));
    console.error(`proof-notary on http://${host}:${server.address().port}  log ${store.notary.logId}  entries ${store.notary.size}`);
    return new Promise(() => {});
  }
  throw new Usage(`unknown command "${cmd}". Run proof-notary --help`);
}

const entry = process.argv[1] && realpathSync(process.argv[1]);
if (entry && entry === realpathSync(fileURLToPath(import.meta.url))) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      console.error(e instanceof Usage ? 'error: ' + e.message : 'error: ' + (e && e.message ? e.message : e));
      process.exit(2);
    },
  );
}
