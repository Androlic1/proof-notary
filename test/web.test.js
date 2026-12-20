import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync, readdirSync, statSync } from 'node:fs';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { layout, pathIds, peaks, renderTree } from '../public/lib/treeview.js';
import { REAL_ATTESTATION } from '../public/lib/real-attestation.js';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const PUB = join(ROOT, 'public');
const html = readFileSync(join(PUB, 'index.html'), 'utf8');
const walk = (d) => readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));

test('index.html: every local reference exists', () => {
  const refs = [...html.matchAll(/(?:src|href)="([^"#?]+)"/g)].map((m) => m[1]).filter((u) => !/^(https?:|mailto:|\.\/$)/.test(u));
  assert.ok(refs.length >= 4);
  for (const r of refs) assert.ok(existsSync(join(PUB, r)), 'missing ' + r);
});

test('web: nothing third party is loaded and there are no inline scripts', () => {
  assert.deepEqual([...html.matchAll(/<(?:script|img|link|iframe)[^>]+(?:src|href)="(https?:[^"]+)"/g)].filter((m) => !/rel="noopener"/.test(m[0])).map((m) => m[1]), []);
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>[\s\S]*?\S[\s\S]*?<\/script>/.test(html));
  assert.ok(!/\son(click|load|error|input|change)=/i.test(html));
  assert.ok(!/\sstyle="/.test(html), 'inline style attributes would be blocked by the CSP');
  for (const f of walk(PUB).filter((p) => /\.(js|css)$/.test(p) && !p.includes('vendor'))) {
    const src = readFileSync(f, 'utf8');
    assert.ok(!/url\(\s*['"]?https?:/.test(src) && !/(?:import|from)\s+['"]https?:/.test(src), f);
    if (f.endsWith('.js')) assert.ok(!/\sstyle=["'\\]/.test(src.replace(/\.style\./g, '')), f + ' builds inline style attributes (CSP)');
  }
});

test('web: every id used by app.js exists in the page', () => {
  const app = readFileSync(join(PUB, 'app.js'), 'utf8');
  const ids = new Set([...app.matchAll(/\$\('([\w-]+)'\)/g)].map((m) => m[1]));
  assert.ok(ids.size > 30);
  for (const id of ids) assert.ok(html.includes(`id="${id}"`), 'no #' + id);
  for (const m of html.matchAll(/aria-controls="([\w-]+)"/g)) assert.ok(html.includes(`id="${m[1]}"`), m[1]);
  const seen = [...html.matchAll(/\sid="([\w-]+)"/g)].map((m) => m[1]);
  assert.equal(new Set(seen).size, seen.length, 'duplicate ids');
});

test('web: basic accessibility', () => {
  assert.match(html, /<html lang="en"/);
  assert.match(html, /<meta name="viewport"/);
  for (const m of html.matchAll(/<img\b[^>]*>/g)) assert.match(m[0], /alt=/);
  for (const m of html.matchAll(/<(textarea|input type="text")\b[^>]*id="([\w-]+)"/g)) assert.ok(html.includes(`for="${m[2]}"`), 'no label for #' + m[2]);
  for (const m of html.matchAll(/<button\b[^>]*>/g)) assert.match(m[0], /type="button"/);
});

test('web: vercel.json is valid and strict', () => {
  const v = JSON.parse(readFileSync(join(ROOT, 'vercel.json'), 'utf8'));
  assert.equal(v.outputDirectory, 'public');
  const csp = v.headers[0].headers.find((h) => h.key === 'Content-Security-Policy').value;
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.ok(!/unsafe-/.test(csp));
});

test('web: the vendored ethers build is present with its license and is the file the page loads', () => {
  assert.ok(statSync(join(PUB, 'vendor/ethers.umd.min.js')).size > 500_000);
  assert.match(readFileSync(join(PUB, 'vendor/LICENSE-ethers.txt'), 'utf8'), /MIT License/);
  assert.match(html, /src="vendor\/ethers\.umd\.min\.js"/);
});

test('web: the bundled demo attestation is byte-identical to the example file', () => {
  assert.deepEqual(REAL_ATTESTATION, JSON.parse(readFileSync(join(ROOT, 'examples/primus-live-attestation.json'), 'utf8')));
});

test('treeview: layout has the right shape for every size', () => {
  for (let n = 1; n <= 40; n++) {
    const L = layout(n);
    assert.equal(L.nodes.filter((x) => x.kind === 'leaf').length, n);
    assert.equal(L.nodes.length, 2 * n - 1, 'a binary tree with n leaves has 2n-1 nodes');
    assert.equal(L.edges.length, 2 * n - 2);
    for (const x of L.nodes) assert.ok(x.x >= 0 && x.x <= L.width && x.y >= 0 && x.y <= L.height);
    const root = L.nodes.find((x) => x.lo === 0 && x.hi === n);
    assert.ok(root);
    assert.equal(root.y, Math.min(...L.nodes.map((x) => x.y)), 'root is on top');
  }
  assert.deepEqual(layout(0).nodes, []);
  assert.deepEqual(layout(-3).nodes, []);
  assert.deepEqual(layout(2.5).nodes, []);
});

test('treeview: highlighted path matches the audit path length of the real tree', async () => {
  const { MerkleTree, leafHash } = await import('../public/lib/merkle.js');
  for (let n = 1; n <= 33; n++) {
    const t = new MerkleTree();
    for (let i = 0; i < n; i++) t.append(leafHash(new Uint8Array([i])));
    for (let i = 0; i < n; i++) assert.equal(pathIds(n, i).sib.size, t.inclusionProof(i, n).length, `n=${n} i=${i}`);
  }
});

test('treeview: peaks decompose the size, svg is escaped and well formed', () => {
  for (const n of [1, 2, 3, 7, 8, 100, 1023, 1024, 65537]) {
    const p = peaks(n);
    assert.equal(p.reduce((a, b) => a + b.count, 0), n);
    assert.equal(p[0].lo, 0);
  }
  const svg = renderTree(5, [{ verdict: 'accepted' }, { verdict: '<img onerror=1>' }], 2);
  assert.match(svg, /^<svg[\s\S]*<\/svg>$/);
  assert.ok(!svg.includes('<img'));
  assert.equal((svg.match(/data-index=/g) || []).length, 5);
  assert.equal(renderTree(0), '');
});
