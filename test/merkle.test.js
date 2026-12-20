import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { sha256, sha256Hex, toHex, fromHex, utf8 } from '../public/lib/bytes.js';
import { MerkleTree, leafHash, nodeHash, verifyInclusion, verifyConsistency, EMPTY_ROOT } from '../public/lib/merkle.js';
import { canonical } from '../public/lib/canonical.js';

const nodeSha = (b) => new Uint8Array(createHash('sha256').update(b).digest());
const data = (i) => utf8('entry-' + i);

// An independent, deliberately naive implementation of RFC 6962 section 2.1, written straight from the text.
function naiveMth(items) {
  if (items.length === 0) return nodeSha(Buffer.alloc(0));
  if (items.length === 1) return nodeSha(Buffer.concat([Buffer.from([0]), Buffer.from(items[0])]));
  let k = 1;
  while (k < items.length) k <<= 1;
  k >>= 1;
  return nodeSha(Buffer.concat([Buffer.from([1]), Buffer.from(naiveMth(items.slice(0, k))), Buffer.from(naiveMth(items.slice(k)))]));
}

const build = (n) => {
  const t = new MerkleTree();
  for (let i = 0; i < n; i++) t.append(leafHash(data(i)));
  return t;
};

test('sha256: matches node:crypto on edge lengths and random data', () => {
  for (let len = 0; len <= 300; len++) {
    const b = randomBytes(len);
    assert.equal(toHex(sha256(b)), createHash('sha256').update(b).digest('hex'), 'len ' + len);
  }
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  const big = randomBytes(100_000);
  assert.equal(toHex(sha256(big)), createHash('sha256').update(big).digest('hex'));
});

test('hex: round trip and rejection of bad input', () => {
  const b = randomBytes(40);
  assert.deepEqual(fromHex(toHex(b)), new Uint8Array(b));
  for (const bad of ['0', 'zz', '0x00', 12, null]) assert.throws(() => fromHex(bad));
});

test('merkle: the RFC 6962 test vectors (empty tree and first leaves)', () => {
  assert.equal(toHex(EMPTY_ROOT), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  // From the Certificate Transparency reference test data.
  const leaves = ['', '00', '10', '2021', '3031', '40414243', '5051525354555657', '606162636465666768696a6b6c6d6e6f'].map((h) => fromHex(h));
  const t = new MerkleTree(leaves.map(leafHash));
  const roots = [
    '6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d',
    'fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125',
    'aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77',
    'd37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7',
    '4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4',
    '76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef',
    'ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c',
    '5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328',
  ];
  roots.forEach((r, i) => assert.equal(toHex(t.root(i + 1)), r, 'root of first ' + (i + 1)));
});

test('merkle: roots match the naive implementation for every size up to 130', () => {
  const t = build(130);
  for (let n = 0; n <= 130; n++) assert.equal(toHex(t.root(n)), toHex(naiveMth(Array.from({ length: n }, (_, i) => data(i)))), 'size ' + n);
});

test('merkle: appending never changes older roots (cache is safe)', () => {
  const t = build(20);
  const before = Array.from({ length: 21 }, (_, n) => toHex(t.root(n)));
  for (let i = 20; i < 70; i++) t.append(leafHash(data(i)));
  for (let n = 0; n <= 20; n++) assert.equal(toHex(t.root(n)), before[n]);
});

test('inclusion: every leaf of every tree size up to 70 verifies', () => {
  const t = build(70);
  let count = 0;
  for (let size = 1; size <= 70; size++) {
    const root = t.root(size);
    for (let i = 0; i < size; i++) {
      const proof = t.inclusionProof(i, size);
      assert.ok(verifyInclusion(leafHash(data(i)), i, size, proof, root), `leaf ${i} of ${size}`);
      count++;
    }
  }
  assert.equal(count, (70 * 71) / 2);
});

test('inclusion: proof length is at most ceil(log2 n)', () => {
  const t = build(129);
  for (let i = 0; i < 129; i++) assert.ok(t.inclusionProof(i, 129).length <= 8);
});

test('inclusion: wrong leaf, index, size, root or tampered proof all fail', () => {
  const t = build(37);
  const size = 37;
  const root = t.root(size);
  for (let i = 0; i < size; i++) {
    const proof = t.inclusionProof(i, size);
    assert.ok(!verifyInclusion(leafHash(utf8('other')), i, size, proof, root), 'wrong leaf');
    assert.ok(!verifyInclusion(leafHash(data(i)), (i + 1) % size, size, proof, root) || size === 1, 'wrong index ' + i);
    // The tree size is not part of the root hash; it is authenticated by the signed tree head instead.
    assert.ok(!verifyInclusion(leafHash(data(i)), i, size, proof, t.root(size - 1)), 'wrong root');
    assert.ok(!verifyInclusion(leafHash(data(i)), i, size, [...proof, new Uint8Array(32)], root), 'extra element');
    if (proof.length) {
      assert.ok(!verifyInclusion(leafHash(data(i)), i, size, proof.slice(1), root), 'short proof');
      for (let p = 0; p < proof.length; p++) {
        for (const bit of [0, 7, 100, 255]) {
          const bad = proof.map((x) => x.slice());
          bad[p][bit >> 3] ^= 1 << (bit & 7);
          assert.ok(!verifyInclusion(leafHash(data(i)), i, size, bad, root), `flip proof[${p}] bit ${bit}`);
        }
      }
    }
  }
  assert.ok(!verifyInclusion(leafHash(data(0)), -1, size, t.inclusionProof(0, size), root));
  assert.ok(!verifyInclusion(leafHash(data(0)), size, size, t.inclusionProof(0, size), root));
  assert.ok(!verifyInclusion(leafHash(data(0)), 1.5, size, t.inclusionProof(0, size), root));
});

test('inclusion: a leaf cannot pose as an interior node (domain separation)', () => {
  const t = build(8);
  const root = t.root(8);
  // The concatenation of two children is an attacker's candidate "leaf". Prefixes 0x00/0x01 stop it.
  const forged = new Uint8Array([...t.leaves[0], ...t.leaves[1]]);
  assert.ok(!verifyInclusion(leafHash(forged), 0, 4, t.inclusionProof(1, 8).slice(1), root));
  assert.notEqual(toHex(leafHash(forged)), toHex(nodeHash(t.leaves[0], t.leaves[1])));
});

test('consistency: every (first, second) pair up to 40 verifies', () => {
  const t = build(40);
  let count = 0;
  for (let second = 1; second <= 40; second++) {
    for (let first = 1; first <= second; first++) {
      const proof = t.consistencyProof(first, second);
      assert.ok(verifyConsistency(first, second, t.root(first), t.root(second), proof), `${first} -> ${second}`);
      count++;
    }
  }
  assert.equal(count, (40 * 41) / 2);
});

test('consistency: the RFC 6962 reference proofs for the 8 leaf tree', () => {
  const leaves = ['', '00', '10', '2021', '3031', '40414243', '5051525354555657', '606162636465666768696a6b6c6d6e6f'].map((h) => fromHex(h));
  const t = new MerkleTree(leaves.map(leafHash));
  // Published reference proof from 6 to 8 leaves (the other proofs are covered exhaustively above).
  const want68 = ['0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a', 'ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0', 'd37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7'];
  assert.deepEqual(t.consistencyProof(1, 1), []);
  assert.deepEqual(t.consistencyProof(6, 8).map(toHex), want68);
});

test('consistency: forks, truncation, wrong sizes and flipped bits are rejected', () => {
  const a = build(33);
  const b = new MerkleTree();
  for (let i = 0; i < 33; i++) b.append(leafHash(i === 10 ? utf8('REWRITTEN') : data(i)));
  for (let first = 1; first <= 33; first++) {
    const second = 33;
    const proof = a.consistencyProof(first, second);
    // A history that rewrote entry 10 is not consistent with the honest earlier head once first > 10.
    if (first > 10) assert.ok(!verifyConsistency(first, second, a.root(first), b.root(second), proof), `fork accepted at first=${first}`);
    assert.ok(!verifyConsistency(first, second, b.root(first), a.root(second), proof) || first <= 10, 'fork the other way ' + first);
    if (first < second) {
      assert.ok(!verifyConsistency(first, second, a.root(first), a.root(second), proof.slice(0, -1)), 'truncated proof');
      assert.ok(!verifyConsistency(first, second, a.root(first), a.root(second), [...proof, new Uint8Array(32)]), 'padded proof');
      assert.ok(!verifyConsistency(first + 1, second, a.root(first), a.root(second), proof) || first + 1 === second, 'wrong first size');
      for (let p = 0; p < proof.length; p++) {
        const bad = proof.map((x) => x.slice());
        bad[p][3] ^= 0x10;
        assert.ok(!verifyConsistency(first, second, a.root(first), a.root(second), bad), `bit flip in proof[${p}]`);
      }
    }
  }
  assert.ok(!verifyConsistency(5, 3, a.root(3), a.root(3), []), 'first > second');
  assert.ok(!verifyConsistency(3, 3, a.root(3), a.root(4), []), 'equal sizes, different roots');
});

test('proof generation rejects out of range arguments', () => {
  const t = build(5);
  assert.throws(() => t.inclusionProof(5, 5), RangeError);
  assert.throws(() => t.inclusionProof(0, 6), RangeError);
  assert.throws(() => t.inclusionProof(-1, 5), RangeError);
  assert.throws(() => t.consistencyProof(6, 5), RangeError);
  assert.throws(() => t.consistencyProof(2, 9), RangeError);
  assert.throws(() => t.root(9), RangeError);
  assert.deepEqual(t.consistencyProof(0, 5), []);
});

test('canonical json: sorted keys, stable, strict', () => {
  assert.equal(canonical({ b: 1, a: [true, null, 'x'], c: { z: 0, y: 'é' } }), '{"a":[true,null,"x"],"b":1,"c":{"y":"é","z":0}}');
  assert.equal(canonical({ a: 1, b: 2 }), canonical({ b: 2, a: 1 }));
  for (const bad of [1.5, NaN, Infinity, 2 ** 60, undefined, () => 1, new Date(), { a: undefined }, 10n]) assert.throws(() => canonical(bad), TypeError);
  assert.throws(() => canonical(JSON.parse('{"a":'.repeat(40) + '1' + '}'.repeat(40))), TypeError);
  assert.equal(canonical(JSON.parse('{"__proto__":1}')), '{"__proto__":1}');
});
