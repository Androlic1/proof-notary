import { Notary, verifyReceipt, verifyAppendOnly } from './lib/notary.js';
import { REASONS } from './lib/attestation.js';
import { REAL_ATTESTATION } from './lib/real-attestation.js';
import { renderTree, peaks } from './lib/treeview.js';

const ethers = window.ethers;
const $ = (id) => document.getElementById(id);
const STORE_KEY = 'proof-notary:v1';
const MAX_TREE = 16;

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
const short = (h, a = 10, b = 6) => (h && h.length > a + b + 3 ? h.slice(0, a) + '…' + h.slice(-b) : h || '');

// ---------- persistence (this browser only) ----------
const memory = {};
const storage = {
  get(k) {
    try {
      return localStorage.getItem(k);
    } catch {
      return memory[k] ?? null;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem(k, v);
    } catch {
      memory[k] = v;
    }
  },
};

function newKey() {
  const b = new Uint8Array(32);
  crypto.getRandomValues(b);
  return '0x' + Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
}

let state = (() => {
  try {
    const s = JSON.parse(storage.get(STORE_KEY) || 'null');
    if (s && typeof s.privateKey === 'string' && Array.isArray(s.entries)) return { privateKey: s.privateKey, entries: s.entries, openings: s.openings || {} };
  } catch {
    /* fall through to a fresh log */
  }
  return { privateKey: newKey(), entries: [], openings: {} };
})();
let notary = build();

function build() {
  try {
    return new Notary({ ethers, privateKey: state.privateKey, entries: state.entries });
  } catch {
    state = { privateKey: newKey(), entries: [], openings: {} };
    return new Notary({ ethers, privateKey: state.privateKey });
  }
}
const save = () => storage.set(STORE_KEY, JSON.stringify({ privateKey: state.privateKey, entries: notary.entries, openings: state.openings }));

let toastTimer;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('on');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('on'), 2200);
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement('textarea');
    ta.value = text;
    document.body.append(ta);
    ta.select();
    document.execCommand('copy');
    ta.remove();
  }
  toast(label + ' copied');
}

// ---------- tabs ----------
const tabs = [...document.querySelectorAll('.tab')];
function openTab(name) {
  const tab = tabs.find((t) => t.id === 't-' + name) || tabs[0];
  tabs.forEach((t) => {
    const on = t === tab;
    t.classList.toggle('on', on);
    t.setAttribute('aria-selected', String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute('aria-controls')).hidden = !on;
  });
  if (tab.id === 't-ledger') renderLedger();
  if (tab.id === 't-audit') prepAudit();
  if (location.hash !== '#' + tab.id.slice(2)) history.replaceState(null, '', '#' + tab.id.slice(2));
}
tabs.forEach((t, i) => {
  t.addEventListener('click', () => openTab(t.id.slice(2)));
  t.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
      const n = tabs[(i + (e.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
      openTab(n.id.slice(2));
      n.focus();
    }
  });
});

// ---------- I. notarize ----------
let lastReceipt = null;

function readPolicy() {
  const policy = {};
  const hosts = $('pol-hosts')
    .value.split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (hosts.length) policy.allowedHosts = hosts;
  const age = $('pol-age').value.trim();
  if (age) {
    if (!/^\d{1,9}$/.test(age) || Number(age) < 1) throw new Error('Maximum age must be a whole number of seconds.');
    policy.maxAgeSeconds = Number(age);
  }
  if (!$('pol-https').checked) policy.requireHttps = false;
  return policy;
}

function setNote(id, text, cls) {
  const n = $(id);
  n.textContent = text;
  n.className = 'hint' + (cls ? ' ' + cls : '');
}

function notarize() {
  let att;
  try {
    att = JSON.parse($('att').value);
  } catch (e) {
    setNote('att-note', 'That is not valid JSON: ' + e.message, 'bad');
    return;
  }
  let policy;
  try {
    policy = readPolicy();
  } catch (e) {
    setNote('att-note', e.message, 'bad');
    return;
  }
  setNote('att-note', '');
  if (Array.isArray(att)) return notarizeBatch(att, policy);
  const out = notary.notarize(att, policy);
  state.openings[out.index] = out.receipt.opening || null;
  save();
  lastReceipt = out.receipt;
  showResult(out);
  toast(out.entry.verdict === 'accepted' ? 'Sealed as entry #' + out.index : 'Rejection recorded as entry #' + out.index);
}

const MAX_BATCH = 200;

function notarizeBatch(list, policy) {
  if (!list.length) return setNote('att-note', 'The list is empty.', 'bad');
  if (list.length > MAX_BATCH) return setNote('att-note', `At most ${MAX_BATCH} attestations per batch.`, 'bad');
  const outs = list.map((a) => {
    const o = notary.notarize(a, policy);
    state.openings[o.index] = o.receipt.opening || null;
    return o;
  });
  save();
  // Every receipt is re-issued against the final head, so they all verify against the same signed root.
  const final = notary.size;
  const receipts = outs.map((o) => {
    const r = receiptFor(o.index);
    r.proof = notary.inclusionProof(o.index, final);
    r.sth = notary.sth(final);
    return r;
  });
  lastReceipt = receipts;
  const ok = outs.filter((o) => o.entry.verdict === 'accepted').length;
  $('result-empty').hidden = true;
  $('result-body').hidden = false;
  const stamp = $('stamp');
  stamp.textContent = `${ok} OF ${outs.length} ACCEPTED`;
  stamp.className = 'stamp ' + (ok === outs.length ? 'ok' : 'no');
  $('reasons').innerHTML = outs
    .map((o) => `<li class="${o.entry.verdict === 'accepted' ? 'fine' : ''}"><code>#${o.index}</code>${esc(o.entry.verdict)}${o.entry.reasons.length ? ': ' + esc(o.entry.reasons.join(', ')) : ''}</li>`)
    .join('');
  $('facts').innerHTML = `<dt>Batch</dt><dd>${outs.length} attestations</dd><dt>Accepted</dt><dd>${ok}</dd><dt>Rejected</dt><dd>${outs.length - ok}</dd><dt>Log size</dt><dd>${final}</dd>`;
  $('receipt-view').textContent = JSON.stringify(receipts, null, 2);
  toast(`Sealed ${outs.length} entries (${ok} accepted)`);
}

function showResult({ entry, receipt, result }) {
  $('result-empty').hidden = true;
  $('result-body').hidden = false;
  const ok = entry.verdict === 'accepted';
  const stamp = $('stamp');
  stamp.textContent = ok ? 'ACCEPTED' : 'REJECTED';
  stamp.className = 'stamp ' + (ok ? 'ok' : 'no');
  stamp.style.animation = 'none';
  void stamp.offsetWidth;
  stamp.style.animation = '';
  $('reasons').innerHTML = ok
    ? '<li class="fine">The signature is by an accepted attestor and every policy rule holds.</li>'
    : entry.reasons.map((r) => `<li><code>${esc(r)}</code>${esc(REASONS[r] || r)}</li>`).join('');
  const f = result.facts;
  const rows = [
    ['Entry', '#' + receipt.index + ' of ' + receipt.sth.size],
    ['Signer', f.signer || 'none recovered'],
    ['Subject', f.host ? f.host + f.path : 'not available'],
    ['Age', f.ageSeconds === null ? 'unknown' : ageText(f.ageSeconds)],
    ['Attestation id', short(entry.attestation.id, 14, 8)],
    ['Log', short(receipt.sth.logId, 10, 6)],
  ];
  $('facts').innerHTML = rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('');
  $('receipt-view').textContent = JSON.stringify(receipt, null, 2);
}

function ageText(s) {
  const a = Math.abs(s);
  const t = a < 120 ? a + ' seconds' : a < 7200 ? Math.round(a / 60) + ' minutes' : a < 172800 ? Math.round(a / 3600) + ' hours' : Math.round(a / 86400) + ' days';
  return s < 0 ? t + ' in the future' : t + ' old';
}

function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// A copy of the attestation with one signed number changed, so the signature no longer matches.
function forge(att) {
  const a = JSON.parse(JSON.stringify(att));
  if (typeof a.data === 'string') {
    const m = /\d/.exec(a.data);
    if (m) {
      const d = a.data;
      a.data = d.slice(0, m.index) + ((Number(m[0]) + 1) % 10) + d.slice(m.index + 1);
      return a;
    }
    a.data += ' ';
    return a;
  }
  a.timestamp = (a.timestamp || 0) + 1;
  return a;
}

// ---------- II. ledger ----------
let selected = -1;

function renderLedger() {
  const size = notary.size;
  $('l-size').textContent = String(size);
  $('l-id').textContent = notary.logId;
  const sth = size ? notary.sth() : null;
  $('l-root').textContent = sth ? sth.root : 'empty log';
  const tree = $('tree');
  if (!size) {
    tree.innerHTML = '<div class="empty"><p>The log is empty. Notarize an attestation to place the first leaf.</p></div>';
    setNote('tree-note', '');
  } else if (size <= MAX_TREE) {
    tree.innerHTML = renderTree(size, notary.entries, selected);
    setNote('tree-note', selected >= 0 ? `Entry ${selected} is highlighted. The dashed nodes are the hashes its receipt carries to reach the signed root.` : 'Click an entry to light up the audit path that proves it is in the tree.');
  } else {
    tree.innerHTML = '<div class="peaks">' + peaks(size).map((p) => `<span class="peak">entries ${p.lo}–${p.hi - 1} · ${p.count} leaves</span>`).join('') + '</div>';
    setNote('tree-note', `A tree of ${size} entries is shown as its perfect subtrees. Receipts still prove any single entry in at most ${Math.ceil(Math.log2(size))} hashes.`);
  }
  const body = $('entries').querySelector('tbody');
  body.innerHTML = notary.entries
    .map((e, i) => {
      const ok = e.verdict === 'accepted';
      const subject = e.attestation.host ? `${esc(e.attestation.host)}${esc(e.attestation.path)}<small>${esc(short(e.attestation.id, 12, 6))}</small>` : `unsigned input<small>${esc(short(e.attestation.id, 12, 6))}</small>`;
      return `<tr data-index="${i}" class="${i === selected ? 'sel' : ''}"><td class="mono">${i}</td><td><span class="chip ${ok ? 'ok' : 'no'}">${ok ? 'accepted' : 'rejected'}</span></td><td class="sub">${subject}</td><td>${e.reasons.map((r) => `<code>${esc(r)}</code>`).join(' ') || '<span class="hint">none</span>'}</td><td>${esc(new Date(e.checkedAt).toLocaleString())}</td><td><button class="link" data-receipt="${i}" type="button">Receipt</button></td></tr>`;
    })
    .join('');
  setNote('ledger-note', size ? '' : 'No entries yet.');
}

function receiptFor(i) {
  const r = notary.receipt(i);
  const o = state.openings[i];
  if (o) r.opening = o;
  return r;
}

$('tree').addEventListener('click', (e) => {
  const g = e.target.closest('[data-index]');
  if (g) {
    selected = Number(g.dataset.index);
    renderLedger();
  }
});
$('tree').addEventListener('keydown', (e) => {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const g = e.target.closest('[data-index]');
  if (g) {
    e.preventDefault();
    selected = Number(g.dataset.index);
    renderLedger();
  }
});
$('entries').addEventListener('click', (e) => {
  const b = e.target.closest('[data-receipt]');
  if (b) {
    const i = Number(b.dataset.receipt);
    $('rcpt').value = JSON.stringify(receiptFor(i), null, 2);
    openTab('verify');
    runVerify();
    return;
  }
  const tr = e.target.closest('tr[data-index]');
  if (tr) {
    selected = Number(tr.dataset.index);
    renderLedger();
  }
});

$('btn-export').addEventListener('click', () => {
  if (!notary.size) return toast('The log is empty');
  download('proof-notary-log.json', JSON.stringify({ v: 1, logId: notary.logId, entries: notary.entries }, null, 2));
});
$('file-import').addEventListener('change', async (e) => {
  const file = e.target.files[0];
  e.target.value = '';
  if (!file) return;
  try {
    if (file.size > 5_000_000) throw new Error('file is too large');
    const data = JSON.parse(await file.text());
    if (!data || !Array.isArray(data.entries)) throw new Error('no "entries" array');
    if (!confirm(`Replace the current log (${notary.size} entries) with ${data.entries.length} imported entries? Receipts and heads signed by the old log will no longer match its new key.`)) return;
    // An import brings entries only. They are re-hashed under this browser's own key, which is why the confirmation above matters.
    state = { privateKey: newKey(), entries: data.entries, openings: {} };
    notary = new Notary({ ethers, privateKey: state.privateKey, entries: state.entries });
    selected = -1;
    save();
    renderLedger();
    toast('Imported ' + notary.size + ' entries');
  } catch (err) {
    toast('Import failed: ' + err.message);
  }
});
$('btn-reset').addEventListener('click', () => {
  if (!confirm('Start a new log with a new key? The current log and its receipts stay valid only if you exported them.')) return;
  state = { privateKey: newKey(), entries: [], openings: {} };
  notary = build();
  selected = -1;
  lastReceipt = null;
  save();
  $('result-empty').hidden = false;
  $('result-body').hidden = true;
  renderLedger();
  toast('New log started');
});

// ---------- III. verify ----------
function renderChecks(list, verdictEl, listEl, emptyEl, result, okText, badText) {
  emptyEl.hidden = true;
  listEl.hidden = false;
  verdictEl.hidden = false;
  listEl.innerHTML = result.checks
    .map((c, i) => {
      const cls = c.ok === true ? 'ok' : c.ok === false ? 'no' : 'skip';
      return `<li class="${cls}"><span class="mark" aria-hidden="true">${c.ok === true ? '✓' : c.ok === false ? '✕' : '–'}</span><div><b>${esc(c.label)}</b><small>${esc(c.detail || '')}</small></div></li>`;
    })
    .join('');
  [...listEl.children].forEach((li, i) => (li.style.animationDelay = i * 70 + 'ms'));
  verdictEl.textContent = result.ok ? okText : badText;
  verdictEl.className = 'verdict ' + (result.ok ? 'ok' : 'no');
}

function expectedId() {
  const typed = $('expect').value.trim();
  if (typed) return typed;
  return $('expect-mine').checked ? notary.logId : undefined;
}

function runVerify() {
  let receipt;
  try {
    receipt = JSON.parse($('rcpt').value);
  } catch (e) {
    renderChecks(null, $('verify-verdict'), $('checks'), $('verify-empty'), { ok: false, checks: [{ ok: false, label: 'The receipt is valid JSON', detail: e.message }] }, '', 'NOT A VALID RECEIPT');
    return;
  }
  const result = verifyReceipt(receipt, { ethers, expectedLogId: expectedId() });
  renderChecks(null, $('verify-verdict'), $('checks'), $('verify-empty'), result, 'RECEIPT VALID', 'RECEIPT REJECTED');
  return result;
}

function tamper(receipt) {
  const r = JSON.parse(JSON.stringify(receipt));
  if (r.entry && r.entry.verdict) r.entry.verdict = r.entry.verdict === 'accepted' ? 'rejected' : 'accepted';
  else if (r.entry) r.entry.tampered = true;
  return r;
}

// ---------- IV. audit ----------
function prepAudit() {
  const n = notary.size;
  if (!$('a-second').value || Number($('a-second').value) > n) $('a-second').value = String(n);
  if (!$('a-first').value || Number($('a-first').value) > n) $('a-first').value = String(Math.max(1, Math.floor(n / 2)));
  setNote('audit-note', n < 2 ? 'The log has fewer than two entries. Notarize a few more first.' : '');
}

function readSizes() {
  const a = $('a-first').value.trim();
  const b = $('a-second').value.trim();
  if (!/^\d{1,9}$/.test(a) || !/^\d{1,9}$/.test(b)) throw new Error('Both sizes must be whole numbers.');
  const first = Number(a);
  const second = Number(b);
  if (first < 1 || first > second || second > notary.size) throw new Error(`Sizes must satisfy 1 ≤ older ≤ newer ≤ ${notary.size}.`);
  return { first, second };
}

function audit(rewrite) {
  let sizes;
  try {
    sizes = readSizes();
  } catch (e) {
    setNote('audit-note', e.message, 'bad');
    return;
  }
  setNote('audit-note', '');
  const older = notary.sth(sizes.first);
  let source = notary;
  if (rewrite) {
    // The operator edits the oldest entry (flips its verdict) and signs a fresh head with the same key.
    const entries = JSON.parse(JSON.stringify(notary.entries));
    entries[0].verdict = entries[0].verdict === 'accepted' ? 'rejected' : 'accepted';
    source = new Notary({ ethers, privateKey: state.privateKey, entries });
  }
  const newer = source.sth(sizes.second);
  const proof = source.consistencyProof(sizes.first, sizes.second);
  const result = verifyAppendOnly(older, newer, proof, { ethers });
  renderChecks(null, $('audit-verdict'), $('audit-checks'), $('audit-empty'), result, 'THE LOG ONLY GREW', rewrite ? 'HISTORY WAS REWRITTEN. THE PROOF CANNOT EXIST.' : 'THE LOG WAS ALTERED');
}

// ---------- wiring ----------
$('btn-real').addEventListener('click', () => {
  $('att').value = JSON.stringify(REAL_ATTESTATION, null, 2);
  setNote('att-note', 'Signed by the Primus attestor for GET api.github.com/users/octocat.', 'good');
});
$('btn-forge').addEventListener('click', () => {
  try {
    const a = forge(JSON.parse($('att').value));
    $('att').value = JSON.stringify(a, null, 2);
    setNote('att-note', 'One number inside the signed data was changed. The signature no longer matches.', 'bad');
  } catch {
    setNote('att-note', 'Load or paste an attestation first.', 'bad');
  }
});
$('btn-notarize').addEventListener('click', notarize);
$('btn-copy-receipt').addEventListener('click', () => lastReceipt && copy(JSON.stringify(lastReceipt, null, 2), 'Receipt'));
$('btn-dl-receipt').addEventListener('click', () => lastReceipt && download(Array.isArray(lastReceipt) ? 'receipts.json' : `receipt-${lastReceipt.index}.json`, JSON.stringify(lastReceipt, null, 2)));
$('btn-to-verify').addEventListener('click', () => {
  if (!lastReceipt) return;
  $('rcpt').value = JSON.stringify(Array.isArray(lastReceipt) ? lastReceipt[0] : lastReceipt, null, 2);
  openTab('verify');
  runVerify();
});
$('btn-verify').addEventListener('click', runVerify);
$('btn-tamper').addEventListener('click', () => {
  try {
    $('rcpt').value = JSON.stringify(tamper(JSON.parse($('rcpt').value)), null, 2);
    runVerify();
  } catch {
    renderChecks(null, $('verify-verdict'), $('checks'), $('verify-empty'), { ok: false, checks: [{ ok: false, label: 'There is a receipt to tamper with', detail: 'Paste a receipt first, or open one from the ledger.' }] }, '', 'NOTHING TO CHECK');
  }
});
$('btn-audit').addEventListener('click', () => audit(false));
$('btn-rewrite').addEventListener('click', () => audit(true));
$('expect').addEventListener('input', () => ($('expect-mine').disabled = $('expect').value.trim() !== ''));
document.addEventListener('keydown', (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && !$('p-notarize').hidden) {
    e.preventDefault();
    notarize();
  }
});

openTab((location.hash || '#notarize').slice(1));
window.addEventListener('hashchange', () => openTab(location.hash.slice(1) || 'notarize'));
