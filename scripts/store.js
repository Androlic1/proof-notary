// A file-backed log: <dir>/key.json holds the signing key, <dir>/log.jsonl holds one entry per line.
import { existsSync, mkdirSync, readFileSync, writeFileSync, appendFileSync } from 'node:fs';
import { join } from 'node:path';
import { ethers } from './ethers-node.js';
import { Notary } from '../public/lib/notary.js';

export function openStore(dir, { clock } = {}) {
  mkdirSync(dir, { recursive: true });
  const keyFile = join(dir, 'key.json');
  const logFile = join(dir, 'log.jsonl');
  let privateKey;
  if (existsSync(keyFile)) {
    privateKey = JSON.parse(readFileSync(keyFile, 'utf8')).privateKey;
  } else {
    privateKey = ethers.Wallet.createRandom().privateKey;
    writeFileSync(keyFile, JSON.stringify({ privateKey }, null, 2) + '\n', { mode: 0o600 });
  }
  const entries = existsSync(logFile)
    ? readFileSync(logFile, 'utf8')
        .split('\n')
        .filter(Boolean)
        .map((line, i) => {
          try {
            return JSON.parse(line);
          } catch {
            throw new Error(`${logFile} line ${i + 1} is not valid JSON; the log is corrupted`);
          }
        })
    : [];
  const notary = new Notary({ ethers, privateKey, entries, ...(clock ? { clock } : {}) });
  return {
    notary,
    dir,
    notarize(att, policy) {
      const out = notary.notarize(att, policy);
      appendFileSync(logFile, JSON.stringify(out.entry) + '\n');
      return out;
    },
  };
}
