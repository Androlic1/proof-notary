# Proof Notary

**A tamper-evident ledger for zkTLS attestation verdicts, with receipts anyone can verify offline.**

Verifying a Primus attestation tells you something at one moment. Proof Notary makes that moment provable later. It checks the attestation, records the verdict (accepted or rejected) in an append-only Merkle log, signs the log's head with its own key, and returns a receipt that holds everything needed to check the entry without asking the notary again.

Runs in the browser, as a CLI and as a small HTTP service. One dependency, vendored: ethers v5 for signature recovery.

## What it gives you

- **Verification with a policy.** Signature recovery against the accepted attestor, then host allow-list, method, maximum age, https, and replay protection.
- **A log that cannot be quietly rewritten.** RFC 6962 Merkle tree. Rejections are logged too, so the log is a complete account of what was examined.
- **Receipts.** Entry, position, audit path and the signed tree head. Verifying one needs no network and no account.
- **Private by construction.** The attested data is committed with a random salt (`sha256(salt ‖ data)`). The log shows nothing about it. The holder of the receipt can disclose the data later and prove it matches.
- **Audit.** Two signed heads plus a consistency proof show that the older log is a prefix of the newer one. A rewritten history cannot produce that proof.

## Web app

Open `public/index.html` through a static server (`npm start` serves it together with the API). The log and its key live in the browser's storage. Four tabs: Notarize, Ledger (with a live Merkle tree), Verify (with a tamper demo) and Audit (with a rewrite-history demo).

## CLI

```
proof-notary notarize attestation.json --policy policy.json --out receipt.json
proof-notary verify receipt.json --log-id 0x...
proof-notary check attestation.json
proof-notary sth
proof-notary consistency 3 10 > c.json
proof-notary audit c.json
proof-notary serve --port 8787
```

Exit codes: `0` ok, `1` rejected or verification failed, `2` usage or I/O error. The log lives in `./notary-data` (`key.json`, `log.jsonl`). Keep `key.json` private.

## HTTP

| | |
|---|---|
| `POST /v1/notarize` | `{ attestation, policy? }` returns `{ verdict, reasons, receipt }` |
| `GET /v1/sth` | the current signed tree head |
| `GET /v1/inclusion?index=&size=` | a receipt for an entry |
| `GET /v1/consistency?first=&second=` | two heads and the proof between them |
| `GET /v1/entries?start=&end=` | entries (at most 100 per call) |
| `GET /v1/log` | log address and size |

The server binds to `127.0.0.1` by default and has no authentication. Put it behind your own gateway before exposing it.

## Policy

```json
{ "attestors": ["0x..."], "allowedHosts": ["api.github.com"], "allowedMethods": ["GET"], "maxAgeSeconds": 300, "requireHttps": true }
```

All fields are optional. With no `attestors`, only the Primus attestor address is accepted.

## What this does and does not prove

A receipt proves that this log, identified by its signing address, recorded this verdict at this position. It does not prove that the verdict is correct beyond what the signature check and policy rules say, and it does not stop an operator from running two different logs. Auditors who keep signed heads and check consistency are what catch an operator who shows different histories to different people.

## Tests

```
npm test
```

47 tests: SHA-256 against `node:crypto`; Merkle roots against the published RFC 6962 vectors and a naive reference implementation; every inclusion proof for every tree up to 70 leaves; every consistency proof for every pair up to 40; bit-flip tampering on every proof element; the real Primus attestation verifying against the real attestor; every policy reason; tampering with each signed field; receipt, opening and audit tamper cases; a 300-entry stress run; CLI and server behaviour including malformed and oversized requests; static-site checks.

MIT licensed. ethers v5 is bundled under its own MIT license (`public/vendor/LICENSE-ethers.txt`).
