// Layout of a Merkle tree as SVG. Pure functions: easy to test, no DOM needed.

function split(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * Build the node/edge layout of the RFC 6962 tree over `size` leaves.
 * Returns { nodes: [{id,x,y,kind,lo,hi}], edges: [{from,to}], width, height }.
 * `kind` is "leaf" or "node". Coordinates are in a viewBox of `width` x `height`.
 */
export function layout(size, { gapX = 64, gapY = 58, padX = 36, padY = 30 } = {}) {
  if (!Number.isInteger(size) || size < 1) return { nodes: [], edges: [], width: 0, height: 0, depth: 0 };
  const nodes = [];
  const edges = [];
  let leafCount = 0;
  const depthOf = (n) => (n === 1 ? 0 : 1 + Math.max(depthOf(split(n)), depthOf(n - split(n))));
  const depth = depthOf(size);
  const build = (lo, hi, level) => {
    const n = hi - lo;
    const id = lo + '-' + hi;
    if (n === 1) {
      const node = { id, x: padX + leafCount * gapX, y: padY + depth * gapY, kind: 'leaf', lo, hi };
      leafCount++;
      nodes.push(node);
      return node;
    }
    const k = split(n);
    const left = build(lo, lo + k, level + 1);
    const right = build(lo + k, hi, level + 1);
    const node = { id, x: (left.x + right.x) / 2, y: padY + level * gapY, kind: 'node', lo, hi };
    nodes.push(node);
    edges.push({ from: id, to: left.id }, { from: id, to: right.id });
    return node;
  };
  build(0, size, 0);
  return { nodes, edges, width: padX * 2 + (size - 1) * gapX, height: padY * 2 + depth * gapY, depth };
}

/** The ids of the nodes on the audit path of leaf `index`, including the siblings that the proof supplies. */
export function pathIds(size, index) {
  const on = new Set();
  const sib = new Set();
  const walk = (lo, hi) => {
    on.add(lo + '-' + hi);
    const n = hi - lo;
    if (n === 1) return;
    const k = split(n);
    if (index < lo + k) {
      sib.add(lo + k + '-' + hi);
      walk(lo, lo + k);
    } else {
      sib.add(lo + '-' + (lo + k));
      walk(lo + k, hi);
    }
  };
  walk(0, size);
  return { on, sib };
}

const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[c]);

/** Render to an SVG string. `leaves` is an array of {verdict} per leaf. */
export function renderTree(size, leaves = [], selected = -1) {
  const L = layout(size);
  if (!L.nodes.length) return '';
  const byId = new Map(L.nodes.map((n) => [n.id, n]));
  const hl = selected >= 0 && selected < size ? pathIds(size, selected) : { on: new Set(), sib: new Set() };
  const edges = L.edges
    .map((e) => {
      const a = byId.get(e.from);
      const b = byId.get(e.to);
      const lit = hl.on.has(e.from) && hl.on.has(e.to);
      return `<line class="t-edge${lit ? ' lit' : ''}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}"/>`;
    })
    .join('');
  const nodes = L.nodes
    .map((n) => {
      const cls = ['t-node', n.kind, hl.on.has(n.id) ? 'lit' : '', hl.sib.has(n.id) ? 'sib' : ''];
      if (n.kind === 'leaf') {
        const v = leaves[n.lo] && leaves[n.lo].verdict;
        cls.push(v === 'accepted' ? 'ok' : v === 'rejected' ? 'no' : '');
        return `<g class="${cls.filter(Boolean).join(' ')}" data-index="${n.lo}" tabindex="0" role="button" aria-label="Entry ${n.lo}${v ? ', ' + esc(v) : ''}"><rect x="${n.x - 17}" y="${n.y - 17}" width="34" height="34" rx="6"/><text x="${n.x}" y="${n.y + 5}" text-anchor="middle">${n.lo}</text></g>`;
      }
      return `<g class="${cls.filter(Boolean).join(' ')}"><circle cx="${n.x}" cy="${n.y}" r="${n.id === '0-' + size ? 9 : 6}"/></g>`;
    })
    .join('');
  return `<svg class="tree" viewBox="0 0 ${L.width} ${L.height}" role="img" aria-label="Merkle tree over ${size} entries" preserveAspectRatio="xMidYMid meet">${edges}${nodes}</svg>`;
}

/** For big logs: the perfect subtrees ("peaks") that make up the tree, largest first. */
export function peaks(size) {
  const out = [];
  let lo = 0;
  for (let bit = 30; bit >= 0; bit--) {
    const n = 2 ** bit;
    if (size & n) {
      out.push({ lo, hi: lo + n, count: n });
      lo += n;
    }
  }
  return out;
}
