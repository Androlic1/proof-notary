// RFC 6962 / RFC 9162 Merkle tree: root, inclusion proofs and consistency proofs.
// Leaf hash = SHA-256(0x00 || data), node hash = SHA-256(0x01 || left || right).
import { sha256, concat, toHex, fromHex } from './bytes.js';

const ZERO = new Uint8Array([0]);
const ONE = new Uint8Array([1]);

export const leafHash = (data) => sha256(concat(ZERO, data));
export const nodeHash = (l, r) => sha256(concat(ONE, l, r));
export const EMPTY_ROOT = sha256(new Uint8Array(0));

/** Largest power of two strictly smaller than n (n >= 2). */
function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

const isPow2 = (n) => n > 0 && (n & (n - 1)) === 0;

export class MerkleTree {
  /** @param {Uint8Array[]} leafHashes */
  constructor(leafHashes = []) {
    this.leaves = leafHashes.slice();
    this.cache = new Map();
  }

  get size() {
    return this.leaves.length;
  }

  append(leaf) {
    this.leaves.push(leaf);
    return this.leaves.length - 1;
  }

  /** MTH of leaves[lo, hi) */
  hashRange(lo, hi) {
    const n = hi - lo;
    if (n === 0) return EMPTY_ROOT;
    if (n === 1) return this.leaves[lo];
    const key = lo + ':' + hi;
    const hit = this.cache.get(key);
    if (hit) return hit;
    const k = split(n);
    const out = nodeHash(this.hashRange(lo, lo + k), this.hashRange(lo + k, hi));
    this.cache.set(key, out); // leaves are append only, so a finished range never changes
    return out;
  }

  root(size = this.size) {
    this.#checkSize(size);
    return this.hashRange(0, size);
  }

  #checkSize(size) {
    if (!Number.isInteger(size) || size < 0 || size > this.size) throw new RangeError(`tree size ${size} out of range 0..${this.size}`);
  }

  /** Audit path for leaf `index` in the tree of the first `size` leaves. */
  inclusionProof(index, size = this.size) {
    this.#checkSize(size);
    if (!Number.isInteger(index) || index < 0 || index >= size) throw new RangeError(`leaf index ${index} out of range 0..${size - 1}`);
    const path = (m, lo, hi) => {
      const n = hi - lo;
      if (n === 1) return [];
      const k = split(n);
      return m < k ? [...path(m, lo, lo + k), this.hashRange(lo + k, hi)] : [...path(m - k, lo + k, hi), this.hashRange(lo, lo + k)];
    };
    return path(index, 0, size);
  }

  /** Proof that the tree of `first` leaves is a prefix of the tree of `second` leaves. */
  consistencyProof(first, second = this.size) {
    this.#checkSize(second);
    if (!Number.isInteger(first) || first < 0 || first > second) throw new RangeError(`first size ${first} out of range 0..${second}`);
    if (first === 0 || first === second) return [];
    const sub = (m, lo, hi, complete) => {
      const n = hi - lo;
      if (m === n) return complete ? [] : [this.hashRange(lo, hi)];
      const k = split(n);
      return m <= k ? [...sub(m, lo, lo + k, complete), this.hashRange(lo + k, hi)] : [...sub(m - k, lo + k, hi, false), this.hashRange(lo, lo + k)];
    };
    return sub(first, 0, second, true);
  }
}

const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);

/** True if `proof` shows that leaf hash `leaf` sits at `index` of a tree of `size` leaves with root `root`. */
export function verifyInclusion(leaf, index, size, proof, root) {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn & 1 || fn === sn) {
      r = nodeHash(p, r);
      if (!(fn & 1)) {
        while (!(fn & 1) && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && eq(r, root);
}

/** True if the tree (firstSize, firstRoot) is a prefix of the tree (secondSize, secondRoot). */
export function verifyConsistency(firstSize, secondSize, firstRoot, secondRoot, proof) {
  if (!Number.isInteger(firstSize) || !Number.isInteger(secondSize) || firstSize < 0 || firstSize > secondSize) return false;
  if (firstSize === secondSize) return proof.length === 0 && eq(firstRoot, secondRoot);
  if (firstSize === 0) return proof.length === 0; // the empty tree is a prefix of everything
  const nodes = isPow2(firstSize) ? [firstRoot, ...proof] : proof.slice();
  if (nodes.length === 0) return false;
  let fn = firstSize - 1;
  let sn = secondSize - 1;
  while (fn & 1) {
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  let fr = nodes[0];
  let sr = nodes[0];
  for (const c of nodes.slice(1)) {
    if (sn === 0) return false;
    if (fn & 1 || fn === sn) {
      fr = nodeHash(c, fr);
      sr = nodeHash(c, sr);
      if (!(fn & 1)) {
        while (!(fn & 1) && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      sr = nodeHash(sr, c);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && eq(fr, firstRoot) && eq(sr, secondRoot);
}

export const hexProof = (proof) => proof.map(toHex);
export const parseProof = (hexes) => {
  if (!Array.isArray(hexes) || hexes.length > 64) throw new TypeError('proof must be an array of at most 64 hashes');
  return hexes.map((h) => {
    const b = fromHex(h);
    if (b.length !== 32) throw new TypeError('proof element must be 32 bytes');
    return b;
  });
};
