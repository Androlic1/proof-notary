// HTTP front for a file-backed log, plus the static web app. Binds to localhost unless told otherwise.
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('../public/', import.meta.url));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.json': 'application/json; charset=utf-8', '.png': 'image/png' };
const MAX_BODY = 256 * 1024;
const MAX_PAGE = 100;

const json = (res, code, body) => {
  const text = JSON.stringify(body);
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': Buffer.byteLength(text), 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
  res.end(text);
};

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > 16 * MAX_BODY) req.destroy(); // a flood, not a mistake: drop the connection
      else if (size <= MAX_BODY) chunks.push(c); // otherwise keep reading and discard, so the 413 can be delivered
    });
    req.on('end', () => (size > MAX_BODY ? reject(Object.assign(new Error('body too large'), { status: 413 })) : resolve(Buffer.concat(chunks).toString('utf8'))));
    req.on('error', reject);
  });
}

const int = (v, name) => {
  if (v === null || !/^\d{1,9}$/.test(v)) throw Object.assign(new Error(`${name} must be a non-negative integer`), { status: 400 });
  return Number(v);
};

export function createNotaryServer(store) {
  const { notary } = store;
  return createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://localhost');
      const q = url.searchParams;
      if (url.pathname.startsWith('/v1/')) {
        if (url.pathname === '/v1/log' && req.method === 'GET') return json(res, 200, { logId: notary.logId, size: notary.size, version: 1 });
        if (url.pathname === '/v1/sth' && req.method === 'GET') return json(res, 200, notary.sth());
        if (url.pathname === '/v1/entries' && req.method === 'GET') {
          const start = q.has('start') ? int(q.get('start'), 'start') : 0;
          const end = Math.min(q.has('end') ? int(q.get('end'), 'end') : notary.size, notary.size, start + MAX_PAGE);
          return json(res, 200, { start, entries: notary.entries.slice(start, Math.max(start, end)) });
        }
        if (url.pathname === '/v1/inclusion' && req.method === 'GET') {
          const index = int(q.get('index'), 'index');
          const size = q.has('size') ? int(q.get('size'), 'size') : notary.size;
          if (size > notary.size || index >= size) throw Object.assign(new Error('index or size out of range'), { status: 400 });
          return json(res, 200, notary.receipt(index, size));
        }
        if (url.pathname === '/v1/consistency' && req.method === 'GET') {
          const first = int(q.get('first'), 'first');
          const second = q.has('second') ? int(q.get('second'), 'second') : notary.size;
          if (first > second || second > notary.size) throw Object.assign(new Error('sizes out of range'), { status: 400 });
          return json(res, 200, { first: notary.sth(first), second: notary.sth(second), proof: notary.consistencyProof(first, second) });
        }
        if (url.pathname === '/v1/notarize' && req.method === 'POST') {
          if (!/^application\/json/i.test(req.headers['content-type'] || '')) throw Object.assign(new Error('send application/json'), { status: 415 });
          let body;
          try {
            body = JSON.parse(await readBody(req));
          } catch (e) {
            if (e.status) throw e;
            throw Object.assign(new Error('body is not valid JSON'), { status: 400 });
          }
          if (!body || typeof body !== 'object' || Array.isArray(body) || !('attestation' in body)) throw Object.assign(new Error('expected { attestation, policy? }'), { status: 400 });
          const policy = body.policy && typeof body.policy === 'object' && !Array.isArray(body.policy) ? body.policy : {};
          const { receipt, entry } = store.notarize(body.attestation, policy);
          return json(res, 200, { verdict: entry.verdict, reasons: entry.reasons, receipt });
        }
        if (['GET', 'POST'].includes(req.method)) return json(res, 404, { error: 'unknown endpoint' });
        return json(res, 405, { error: 'method not allowed' });
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'method not allowed' });
      let rel = decodeURIComponent(url.pathname);
      if (rel.includes('\0')) return json(res, 400, { error: 'bad path' });
      if (rel.endsWith('/')) rel += 'index.html';
      const file = normalize(join(ROOT, rel));
      if (!file.startsWith(ROOT)) return json(res, 403, { error: 'forbidden' });
      const info = await stat(file);
      const target = info.isDirectory() ? join(file, 'index.html') : file;
      const body = await readFile(target);
      res.writeHead(200, { 'Content-Type': TYPES[extname(target)] || 'application/octet-stream', 'Content-Length': body.length, 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-cache' });
      res.end(req.method === 'HEAD' ? undefined : body);
    } catch (e) {
      const status = e.status || (e.code === 'ENOENT' || e.code === 'ENOTDIR' ? 404 : e instanceof URIError ? 400 : 500);
      if (res.headersSent) return res.destroy();
      json(res, status, { error: status === 500 ? 'server error' : status === 404 ? 'not found' : e.message });
    }
  });
}
