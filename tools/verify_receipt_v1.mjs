#!/usr/bin/env node
import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { TextDecoder } from 'node:util';

const SPEC = 'runtimetrust-receipt-v1';
const KEYSET_SPEC = 'runtimetrust-keyset-v1';
const SAFE = Number.MAX_SAFE_INTEGER;
const fail = (code) => { throw new Error(code); };
const exactKeys = (value, expected, code = 'SCHEMA_INVALID') => {
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).sort().join('\0') !== [...expected].sort().join('\0')) fail(code);
};
const scalarString = (s) => !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(s);

// A strict recursive-descent JSON parser: unlike JSON.parse alone, it rejects duplicate names.
function parseStrict(text) {
  let i = 0;
  const ws = () => { while (i < text.length && /[\u0020\u0009\u000a\u000d]/.test(text[i])) i++; };
  function string() {
    const start = i++;
    while (i < text.length) {
      const c = text.charCodeAt(i++);
      if (c === 0x22) {
        let out;
        try { out = JSON.parse(text.slice(start, i)); } catch { fail('JSON_INVALID'); }
        if (!scalarString(out)) fail('JSON_INVALID_UNICODE');
        return out;
      }
      if (c < 0x20) fail('JSON_INVALID');
      if (c === 0x5c) {
        if (i >= text.length) fail('JSON_INVALID');
        const esc = text[i++];
        if (esc === 'u') {
          if (!/^[0-9a-fA-F]{4}$/.test(text.slice(i, i + 4))) fail('JSON_INVALID');
          i += 4;
        } else if (!'"\\/bfnrt'.includes(esc)) fail('JSON_INVALID');
      }
    }
    fail('JSON_INVALID');
  }
  function value() {
    ws();
    const c = text[i];
    if (c === '"') return string();
    if (c === '{') {
      i++; ws(); const out = Object.create(null); const seen = new Set();
      if (text[i] === '}') { i++; return out; }
      while (true) {
        ws(); if (text[i] !== '"') fail('JSON_INVALID');
        const k = string(); if (seen.has(k)) fail('JSON_DUPLICATE_MEMBER'); seen.add(k);
        ws(); if (text[i++] !== ':') fail('JSON_INVALID');
        out[k] = value(); ws();
        if (text[i] === '}') { i++; return out; }
        if (text[i++] !== ',') fail('JSON_INVALID');
      }
    }
    if (c === '[') {
      i++; ws(); const out = [];
      if (text[i] === ']') { i++; return out; }
      while (true) {
        out.push(value()); ws();
        if (text[i] === ']') { i++; return out; }
        if (text[i++] !== ',') fail('JSON_INVALID');
      }
    }
    for (const [token, result] of [['true', true], ['false', false], ['null', null]]) {
      if (text.startsWith(token, i)) { i += token.length; return result; }
    }
    const m = text.slice(i).match(/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/);
    if (!m) fail('JSON_INVALID');
    i += m[0].length;
    const n = Number(m[0]);
    if (!Number.isFinite(n) || (Number.isInteger(n) && !Number.isSafeInteger(n))) fail('JSON_INVALID');
    return n;
  }
  const out = value(); ws(); if (i !== text.length) fail('JSON_INVALID');
  return out;
}
function parseBytes(bytes) {
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { fail('JSON_INVALID'); }
  if (text.charCodeAt(0) === 0xfeff) fail('JSON_INVALID');
  return parseStrict(text);
}
function canonical(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'string') {
    if (!scalarString(value)) fail('JSON_INVALID_UNICODE');
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || (Number.isInteger(value) && !Number.isSafeInteger(value))) fail('JSON_INVALID');
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object') {
    const keys = Object.keys(value);
    if (keys.some(k => !scalarString(k))) fail('JSON_INVALID_UNICODE');
    keys.sort(); // ECMAScript string ordering is lexicographic UTF-16 code-unit order.
    return '{' + keys.map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  fail('JSON_INVALID');
}
function strictBase64(s) {
  if (typeof s !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) fail('SIGNATURE_ENCODING_INVALID');
  const b = Buffer.from(s, 'base64');
  if (b.toString('base64') !== s) fail('SIGNATURE_ENCODING_INVALID');
  return b;
}
function loadKeyset(keysetBytes) {
  const k = parseBytes(keysetBytes);
  try { exactKeys(k, ['spec', 'keys'], 'KEYSET_INVALID'); } catch { fail('KEYSET_INVALID'); }
  if (k.spec !== KEYSET_SPEC || !Array.isArray(k.keys) || k.keys.length === 0) fail('KEYSET_INVALID');
  const map = new Map();
  for (const row of k.keys) {
    try { exactKeys(row, ['key_id', 'algorithm', 'public_key'], 'KEYSET_INVALID'); } catch { fail('KEYSET_INVALID'); }
    if (typeof row.key_id !== 'string' || !row.key_id || Buffer.byteLength(row.key_id, 'utf8') > 128 || map.has(row.key_id)) fail('KEYSET_INVALID');
    if (!['Ed25519', 'ECDSA-P256-SHA256'].includes(row.algorithm)) fail('KEYSET_INVALID');
    if (typeof row.public_key !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(row.public_key)) fail('KEYSET_INVALID');
    const der = Buffer.from(row.public_key, 'base64');
    if (der.toString('base64') !== row.public_key) fail('KEYSET_INVALID');
    const derivedId = createHash('sha256').update(der).digest('hex').slice(0, 16);
    if (row.key_id !== derivedId) fail('KEYSET_INVALID');
    try {
      const key = createPublicKey({ key: der, format: 'der', type: 'spki' });
      if (row.algorithm === 'Ed25519' && key.asymmetricKeyType !== 'ed25519') fail('KEYSET_INVALID');
      if (row.algorithm === 'ECDSA-P256-SHA256' && (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1')) fail('KEYSET_INVALID');
      map.set(row.key_id, { algorithm: row.algorithm, key });
    } catch { fail('KEYSET_INVALID'); }
  }
  return map;
}
function validEcdsaDer(sig) {
  if (sig.length < 8 || sig.length > 72 || sig[0] !== 0x30 || sig[1] !== sig.length - 2) return false;
  let p = 2;
  for (let n = 0; n < 2; n++) {
    if (sig[p++] !== 0x02) return false;
    const len = sig[p++];
    if (len < 1 || p + len > sig.length) return false;
    if ((sig[p] & 0x80) !== 0) return false; // positive INTEGER only
    if (len > 1 && sig[p] === 0 && (sig[p + 1] & 0x80) === 0) return false; // minimal DER
    p += len;
  }
  return p === sig.length;
}
function verifyReceipt(receiptBytes, keysetBytes) {
  const receipt = parseBytes(receiptBytes);
  exactKeys(receipt, ['spec', 'entries']);
  if (receipt.spec !== SPEC) fail('SPEC_UNKNOWN');
  if (!Array.isArray(receipt.entries) || receipt.entries.length === 0) fail('SCHEMA_INVALID');
  const keys = loadKeyset(keysetBytes);
  let previous = null;
  for (let index = 0; index < receipt.entries.length; index++) {
    const e = receipt.entries[index];
    exactKeys(e, ['spec', 'seq', 'prev_hash', 'record', 'record_hash', 'signature']);
    if (e.spec !== SPEC) fail('SPEC_UNKNOWN');
    if (!Number.isSafeInteger(e.seq) || e.seq < 0 || e.seq !== index) fail('CHAIN_INVALID');
    if (typeof e.prev_hash !== 'string' || (index === 0 ? e.prev_hash !== '' : e.prev_hash !== previous)) fail('CHAIN_INVALID');
    if (!e.record || typeof e.record !== 'object' || Array.isArray(e.record)) fail('SCHEMA_INVALID');
    const expected = createHash('sha256').update(Buffer.from(canonical({ record: e.record, seq: e.seq, prev_hash: e.prev_hash }), 'utf8')).digest('hex');
    if (typeof e.record_hash !== 'string' || !/^[0-9a-f]{64}$/.test(e.record_hash) || e.record_hash !== expected) fail('HASH_MISMATCH');
    exactKeys(e.signature, ['algorithm', 'key_id', 'signed_over', 'value']);
    const s = e.signature;
    if (typeof s.signed_over !== 'string' || s.signed_over !== 'record_hash') fail('SIGNATURE_INVALID');
    if (!['Ed25519', 'ECDSA-P256-SHA256'].includes(s.algorithm)) fail('ALGORITHM_UNSUPPORTED');
    const trusted = keys.get(s.key_id); if (!trusted) fail('KEY_UNKNOWN');
    if (trusted.algorithm !== s.algorithm) fail('ALGORITHM_UNSUPPORTED');
    const sig = strictBase64(s.value);
    if (s.algorithm === 'Ed25519' && sig.length !== 64) fail('SIGNATURE_ENCODING_INVALID');
    if (s.algorithm === 'ECDSA-P256-SHA256' && !validEcdsaDer(sig)) fail('SIGNATURE_ENCODING_INVALID');
    const msg = Buffer.from(e.record_hash, 'ascii');
    let ok = false;
    try {
      ok = s.algorithm === 'Ed25519'
        ? verifySignature(null, msg, trusted.key, sig)
        : verifySignature('sha256', msg, trusted.key, sig);
    } catch { fail('SIGNATURE_INVALID'); }
    if (!ok) fail('SIGNATURE_INVALID');
    previous = e.record_hash;
  }
  return 'VALID';
}

function runVectors(path) {
  const suite = JSON.parse(readFileSync(path, 'utf8'));
  const keyset = Buffer.from(suite.keyset_json, 'utf8');
  let bad = 0;
  for (const c of suite.cases) {
    let actual;
    try { actual = verifyReceipt(Buffer.from(c.receipt_json, 'utf8'), keyset); }
    catch (e) { actual = e.message; }
    if (actual !== c.expected) { bad++; process.stdout.write(`FAIL ${c.id}: expected=${c.expected} actual=${actual}\n`); }
    else process.stdout.write(`PASS ${c.id}: ${actual}\n`);
  }
  process.stdout.write(`${suite.cases.length - bad}/${suite.cases.length} vectors passed\n`);
  process.exitCode = bad ? 1 : 0;
}
if (process.argv[2] === '--vectors') {
  try { runVectors(process.argv[3] ?? 'vectors/receipt-v1.json'); }
  catch (e) { process.stderr.write('VECTOR_IO_ERROR\n'); process.exitCode = 2; }
} else if (process.argv.length === 4) {
  let receiptBytes, keysetBytes;
  try {
    receiptBytes = readFileSync(process.argv[2]);
    keysetBytes = readFileSync(process.argv[3]);
  } catch {
    process.stderr.write('IO_ERROR\n'); process.exitCode = 2;
  }
  if (receiptBytes && keysetBytes) {
    try { process.stdout.write(verifyReceipt(receiptBytes, keysetBytes) + '\n'); }
    catch (e) { process.stderr.write((e.message || 'INVALID') + '\n'); process.exitCode = 1; }
  }
} else {
  process.stderr.write('usage: node tools/verify_receipt_v1.mjs RECEIPT.json KEYSET.json | --vectors [vectors.json]\n');
  process.exitCode = 2;
}
