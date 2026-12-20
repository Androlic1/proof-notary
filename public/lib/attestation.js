// Offline verification of a Primus attestation (signature, attestor, shape) and policy checks.
// `ethers` (v5) is injected so the same code runs in the browser (window.ethers) and in Node.

export const PRIMUS_ATTESTOR = '0x5Ed3176045F68617B0958a61ac1868875C98C14d';
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const SIG = /^0x[0-9a-fA-F]{130}$/;

const isStr = (x) => typeof x === 'string';

/** Structural check. Returns a list of problems (empty if the attestation is well formed). */
export function shapeProblems(att) {
  const p = [];
  if (!att || typeof att !== 'object' || Array.isArray(att)) return ['not an object'];
  if (!isStr(att.recipient) || !ADDRESS.test(att.recipient)) p.push('recipient is not an address');
  const r = att.request;
  if (!r || typeof r !== 'object') p.push('request is missing');
  else for (const k of ['url', 'header', 'method', 'body']) if (!isStr(r[k])) p.push(`request.${k} must be a string`);
  if (!Array.isArray(att.reponseResolve)) p.push('reponseResolve must be an array');
  else
    att.reponseResolve.forEach((x, i) => {
      for (const k of ['keyName', 'parseType', 'parsePath']) if (!x || !isStr(x[k])) p.push(`reponseResolve[${i}].${k} must be a string`);
    });
  for (const k of ['data', 'attConditions', 'additionParams']) if (!isStr(att[k])) p.push(`${k} must be a string`);
  if (!Number.isSafeInteger(att.timestamp) || att.timestamp <= 0) p.push('timestamp must be a positive integer (milliseconds)');
  if (!Array.isArray(att.signatures) || !att.signatures.length || !att.signatures.every((s) => isStr(s) && SIG.test(s))) p.push('signatures must be a non-empty array of 65-byte hex signatures');
  return p;
}

/** The digest the attestor signs: keccak256 over the packed request, resolves, data, conditions, time and params. */
export function attestationDigest(att, ethers) {
  const { solidityPack, keccak256 } = ethers.utils;
  const request = keccak256(solidityPack(['string', 'string', 'string', 'string'], [att.request.url, att.request.header, att.request.method, att.request.body]));
  let packed = '0x';
  for (const r of att.reponseResolve) packed = solidityPack(['bytes', 'string', 'string', 'string'], [packed, r.keyName, r.parseType, r.parsePath]);
  const response = keccak256(packed);
  return keccak256(solidityPack(['address', 'bytes32', 'bytes32', 'string', 'string', 'uint64', 'string'], [att.recipient, request, response, att.data, att.attConditions, att.timestamp, att.additionParams]));
}

/**
 * Verify the signature and shape.
 * @returns {{ok: boolean, problems: string[], digest: string|null, signer: string|null}}
 */
export function verifySignature(att, ethers) {
  const problems = shapeProblems(att);
  if (problems.length) return { ok: false, problems, digest: null, signer: null };
  try {
    const digest = attestationDigest(att, ethers);
    const signer = ethers.utils.recoverAddress(digest, att.signatures[0]);
    return { ok: true, problems: [], digest, signer };
  } catch (e) {
    return { ok: false, problems: ['signature could not be recovered: ' + String(e.message || e).split('\n')[0].slice(0, 120)], digest: null, signer: null };
  }
}

export const REASONS = {
  malformed: 'The attestation is missing fields or has the wrong types',
  'signature-invalid': 'The signature could not be recovered',
  'attestor-mismatch': 'The signer is not one of the accepted attestors',
  'https-required': 'The attested request is not https',
  'host-not-allowed': 'The attested host is not on the allow list',
  'method-not-allowed': 'The attested HTTP method is not allowed',
  'too-old': 'The attestation is older than the policy allows',
  'from-the-future': 'The attestation is dated in the future',
  replay: 'This attestation was already accepted earlier in this log',
};

/**
 * Decide on an attestation under a policy. Pure: pass `now` and the set of already accepted ids.
 * policy: { attestors?: string[], allowedHosts?: string[], allowedMethods?: string[], maxAgeSeconds?: number, requireHttps?: boolean }
 */
export function evaluate(att, policy = {}, { ethers, now = Date.now(), seen = new Set() } = {}) {
  const sig = verifySignature(att, ethers);
  const reasons = [];
  const facts = { id: sig.digest, signer: sig.signer, host: null, path: null, method: null, https: null, ageSeconds: null };
  if (!sig.ok) {
    reasons.push(sig.digest === null && shapeProblems(att).length ? 'malformed' : 'signature-invalid');
    return { verdict: 'rejected', reasons, facts, problems: sig.problems };
  }
  const attestors = (policy.attestors && policy.attestors.length ? policy.attestors : [PRIMUS_ATTESTOR]).map((a) => a.toLowerCase());
  if (!attestors.includes(sig.signer.toLowerCase())) reasons.push('attestor-mismatch');
  let url = null;
  try {
    url = new URL(att.request.url);
  } catch {
    reasons.push('malformed');
  }
  if (url) {
    facts.host = url.hostname.toLowerCase();
    facts.path = url.pathname;
    facts.https = url.protocol === 'https:';
    if (policy.requireHttps !== false && !facts.https) reasons.push('https-required');
    if (policy.allowedHosts && policy.allowedHosts.length && !policy.allowedHosts.map((h) => h.toLowerCase()).includes(facts.host)) reasons.push('host-not-allowed');
  }
  facts.method = String(att.request.method || '').toUpperCase();
  if (policy.allowedMethods && policy.allowedMethods.length && !policy.allowedMethods.map((m) => m.toUpperCase()).includes(facts.method)) reasons.push('method-not-allowed');
  facts.ageSeconds = Math.floor((now - att.timestamp) / 1000);
  if (facts.ageSeconds < -300) reasons.push('from-the-future');
  if (Number.isFinite(policy.maxAgeSeconds) && policy.maxAgeSeconds > 0 && facts.ageSeconds > policy.maxAgeSeconds) reasons.push('too-old');
  if (seen.has(sig.digest.toLowerCase())) reasons.push('replay');
  return { verdict: reasons.length ? 'rejected' : 'accepted', reasons: [...new Set(reasons)], facts, problems: [] };
}
