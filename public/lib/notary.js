// The notary: an append-only Merkle log of verification verdicts, signed tree heads and receipts.
import { sha256, sha256Hex, concat, utf8, toHex, fromHex, randomHex, sameHex } from './bytes.js';
import { MerkleTree, leafHash, verifyInclusion, verifyConsistency, hexProof, parseProof } from './merkle.js';
import { canonical } from './canonical.js';
import { evaluate } from './attestation.js';

export const VERSION = 1;

// ---------- signing (secp256k1 via the injected ethers, so a log has an Ethereum style identity) ----------

export function sthMessage({ logId, size, root, timestamp }) {
  return canonical({ v: VERSION, kind: 'proof-notary-tree-head', logId: logId.toLowerCase(), size, root: root.toLowerCase(), timestamp });
}

export function signTreeHead(head, privateKey, ethers) {
  const key = new ethers.utils.SigningKey(privateKey);
  const sig = key.signDigest(ethers.utils.hashMessage(sthMessage(head)));
  return { ...head, signature: ethers.utils.joinSignature(sig) };
}

/** @returns {string|null} the address that signed the tree head, or null if the signature is unusable */
export function recoverTreeHeadSigner(sth, ethers) {
  try {
    return ethers.utils.recoverAddress(ethers.utils.hashMessage(sthMessage(sth)), sth.signature);
  } catch {
    return null;
  }
}

export const verifyTreeHead = (sth, ethers) => {
  const who = recoverTreeHeadSigner(sth, ethers);
  return who !== null && sameHex(who, sth.logId);
};

// ---------- entries ----------

/** Commit to the attested data with a random salt. Only the commitment goes in the log. */
export function commit(data, salt) {
  return sha256Hex(concat(fromHex(salt), utf8(data)));
}

export function entryBytes(entry) {
  return utf8(canonical(entry));
}

export const entryLeaf = (entry) => leafHash(entryBytes(entry));

// ---------- the log ----------

export class Notary {
  /**
   * @param {{ethers: object, privateKey: string, entries?: object[], clock?: () => number}} o
   */
  constructor({ ethers, privateKey, entries = [], clock = Date.now }) {
    this.ethers = ethers;
    this.clock = clock;
    this.wallet = new ethers.Wallet(privateKey);
    this.privateKey = privateKey;
    this.logId = this.wallet.address.toLowerCase();
    this.entries = [];
    this.tree = new MerkleTree();
    this.accepted = new Set();
    for (const e of entries) this.#push(e);
  }

  #push(entry) {
    this.entries.push(entry);
    const i = this.tree.append(entryLeaf(entry));
    if (entry.verdict === 'accepted') this.accepted.add(entry.attestation.id);
    return i;
  }

  get size() {
    return this.entries.length;
  }

  /** A signed commitment to the whole log as of now. */
  sth(size = this.size) {
    const root = toHex(this.tree.root(size));
    return signTreeHead({ logId: this.logId, size, root, timestamp: this.clock() }, this.privateKey, this.ethers);
  }

  /**
   * Check an attestation under a policy and record the verdict, accepted or rejected.
   * Rejections are logged too, so the log is a complete account of what was examined.
   */
  notarize(att, policy = {}) {
    const now = this.clock();
    const result = evaluate(att, policy, { ethers: this.ethers, now, seen: this.accepted });
    const valid = result.facts.id !== null;
    const salt = randomHex(16);
    let host = result.facts.host;
    let path = result.facts.path;
    if (!valid) {
      // An unsigned or malformed document has no trustworthy identity; log a hash of what was submitted.
      let raw;
      try {
        raw = canonical(JSON.parse(JSON.stringify(att ?? null)));
      } catch {
        raw = String(att);
      }
      result.facts.id = '0x' + sha256Hex(raw);
      host = null;
      path = null;
    }
    const data = valid ? att.data : '';
    const entry = {
      v: VERSION,
      kind: 'attestation-verdict',
      verdict: result.verdict,
      reasons: result.reasons,
      checkedAt: now,
      policy: pruned(policy),
      attestation: {
        id: result.facts.id.toLowerCase(),
        signed: valid,
        signer: result.facts.signer ? result.facts.signer.toLowerCase() : null,
        recipient: valid ? att.recipient.toLowerCase() : null,
        host,
        path,
        method: result.facts.method || null,
        attestedAt: valid ? att.timestamp : null,
        dataCommitment: valid ? commit(data, salt) : null,
      },
    };
    const index = this.#push(entry);
    const sth = this.sth();
    const receipt = this.receipt(index, sth.size);
    receipt.sth = sth;
    if (valid) receipt.opening = { salt, data };
    return { entry, index, receipt, result };
  }

  receipt(index, size = this.size) {
    return {
      v: VERSION,
      entry: this.entries[index],
      index,
      proof: hexProof(this.tree.inclusionProof(index, size)),
      sth: this.sth(size),
    };
  }

  inclusionProof(index, size = this.size) {
    return hexProof(this.tree.inclusionProof(index, size));
  }

  consistencyProof(first, second = this.size) {
    return hexProof(this.tree.consistencyProof(first, second));
  }

  toJSON() {
    return { v: VERSION, logId: this.logId, entries: this.entries };
  }
}

function pruned(policy) {
  const out = {};
  for (const k of ['attestors', 'allowedHosts', 'allowedMethods']) if (Array.isArray(policy[k]) && policy[k].length) out[k] = policy[k].map(String);
  if (Number.isSafeInteger(policy.maxAgeSeconds) && policy.maxAgeSeconds > 0) out.maxAgeSeconds = policy.maxAgeSeconds;
  if (policy.requireHttps === false) out.requireHttps = false;
  return out;
}

// ---------- offline verification of a receipt ----------

/**
 * Verify a receipt without contacting anyone.
 * @returns {{ok: boolean, checks: {id: string, label: string, ok: boolean|null, detail: string}[]}}
 */
export function verifyReceipt(receipt, { ethers, expectedLogId } = {}) {
  const checks = [];
  const add = (id, label, ok, detail) => checks.push({ id, label, ok, detail });
  let leaf = null;
  let proof = null;

  const r = receipt;
  const shaped = r && typeof r === 'object' && r.entry && typeof r.entry === 'object' && Number.isSafeInteger(r.index) && r.index >= 0 && Array.isArray(r.proof) && r.sth && typeof r.sth === 'object';
  add('shape', 'The receipt is complete', !!shaped, shaped ? 'entry, index, proof and signed tree head are present' : 'a field is missing or has the wrong type');
  if (!shaped) return { ok: false, checks };

  try {
    leaf = entryLeaf(r.entry);
    add('leaf', 'The entry hashes to a leaf', true, 'leaf ' + toHex(leaf).slice(0, 16) + '…');
  } catch (e) {
    add('leaf', 'The entry hashes to a leaf', false, String(e.message));
    return { ok: false, checks };
  }
  try {
    proof = parseProof(r.proof);
  } catch (e) {
    add('inclusion', 'The leaf is in the tree', false, 'the proof is malformed: ' + e.message);
    return { ok: false, checks };
  }
  const size = r.sth.size;
  const rootOk = typeof r.sth.root === 'string' && /^[0-9a-f]{64}$/i.test(r.sth.root);
  const included = rootOk && Number.isSafeInteger(size) && verifyInclusion(leaf, r.index, size, proof, fromHex(r.sth.root));
  add('inclusion', 'The leaf is in the tree', included, included ? `leaf ${r.index} of ${size} hashes up to the signed root` : 'the audit path does not lead to the signed root');

  let signerOk = false;
  try {
    signerOk = typeof r.sth.logId === 'string' && verifyTreeHead(r.sth, ethers);
  } catch {
    signerOk = false;
  }
  add('signature', 'The tree head is signed by the log', signerOk, signerOk ? 'signature recovers to ' + r.sth.logId : 'the signature does not match the log address');

  if (expectedLogId) {
    const same = sameHex(expectedLogId, r.sth.logId);
    add('identity', 'It is the log you expect', same, same ? 'log address matches' : `expected ${expectedLogId}, got ${r.sth.logId}`);
  } else {
    add('identity', 'It is the log you expect', null, 'not checked: pass the log address you trust');
  }

  if (r.opening) {
    let opened = false;
    try {
      opened = typeof r.opening.data === 'string' && sameHex(commit(r.opening.data, r.opening.salt), r.entry.attestation && r.entry.attestation.dataCommitment);
    } catch {
      opened = false;
    }
    add('opening', 'The disclosed data matches the logged commitment', opened, opened ? 'sha256(salt ‖ data) equals the commitment in the log' : 'the salt and data do not open the commitment');
  } else {
    add('opening', 'The disclosed data matches the logged commitment', null, 'no data disclosed in this receipt');
  }
  return { ok: checks.every((c) => c.ok !== false), checks };
}

/**
 * An auditor's check that the log only ever grew: two signed heads and a consistency proof.
 */
export function verifyAppendOnly(older, newer, proofHex, { ethers }) {
  const checks = [];
  const add = (id, label, ok, detail) => checks.push({ id, label, ok, detail });
  const okSig = (s) => {
    try {
      return verifyTreeHead(s, ethers);
    } catch {
      return false;
    }
  };
  add('sig-old', 'The older tree head is signed by the log', okSig(older), '');
  add('sig-new', 'The newer tree head is signed by the log', okSig(newer), '');
  add('same-log', 'Both heads belong to the same log', sameHex(older.logId, newer.logId), '');
  add('order', 'The newer head is not smaller', newer.size >= older.size, `${older.size} → ${newer.size}`);
  let ok = false;
  try {
    ok = verifyConsistency(older.size, newer.size, fromHex(older.root), fromHex(newer.root), parseProof(proofHex));
  } catch {
    ok = false;
  }
  add('consistent', 'The older log is a prefix of the newer log', ok, ok ? 'nothing was removed or rewritten' : 'the proof does not connect the two roots');
  return { ok: checks.every((c) => c.ok), checks };
}
