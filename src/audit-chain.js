import { createHash } from 'node:crypto';
import { ed25519 } from '@noble/curves/ed25519';

const textEncoder = new TextEncoder();

function sha256Hex(input) {
  return createHash('sha256').update(input, 'utf8').digest('hex');
}

function bytesCompare(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i += 1) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function utf8Compare(a, b) {
  return bytesCompare(textEncoder.encode(a), textEncoder.encode(b)) < 0;
}

function quoteGoJSONString(value) {
  // encoding/json string quoting: short control escapes, HTML characters
  // escaped, and U+2028/U+2029 escaped. This is deliberately different
  // from AgentEnvelope canonical JSON.
  let out = '"';
  for (const ch of value) {
    const cp = ch.codePointAt(0);
    switch (ch) {
      case '"': out += '\\"'; break;
      case '\\': out += '\\\\'; break;
      case '\b': out += '\\b'; break;
      case '\f': out += '\\f'; break;
      case '\n': out += '\\n'; break;
      case '\r': out += '\\r'; break;
      case '\t': out += '\\t'; break;
      case '<': out += '\\u003c'; break;
      case '>': out += '\\u003e'; break;
      case '&': out += '\\u0026'; break;
      case '\u2028': out += '\\u2028'; break;
      case '\u2029': out += '\\u2029'; break;
      default:
        if (cp < 0x20) out += `\\u${cp.toString(16).padStart(4, '0')}`;
        else out += ch;
    }
  }
  return `${out}"`;
}

function goJSONNumber(value) {
  if (!Number.isFinite(value)) throw new Error('Go canonical JSON numbers must be finite');
  if (Object.is(value, -0)) return '-0';
  if (Number.isSafeInteger(value)) return String(value);
  // Audit metadata in scope for this bridge is operational data; non-integral
  // numbers are represented with JavaScript's shortest round-trip form, which
  // matches encoding/json for ordinary finite float64 values in this range.
  return JSON.stringify(value);
}

// canonicalGoAuditJSON reproduces encoding/json's deterministic marshal of
// a value previously unmarshalled into map[string]any: byte-lexicographic
// key ordering, arrays in order, no whitespace, and Go string escaping.
export function canonicalGoAuditJSON(value) {
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'string') return quoteGoJSONString(value);
  if (typeof value === 'number') return goJSONNumber(value);
  if (Array.isArray(value)) return `[${value.map((item) => canonicalGoAuditJSON(item)).join(',')}]`;
  if (typeof value === 'object') {
    const keys = Object.keys(value).sort((a, b) => (utf8Compare(a, b) ? -1 : utf8Compare(b, a) ? 1 : 0));
    return `{${keys.map((key) => `${quoteGoJSONString(key)}:${canonicalGoAuditJSON(value[key])}`).join(',')}}`;
  }
  throw new Error(`unsupported audit metadata value type ${typeof value}`);
}

export function canonicalAuditTimestamp(ts) {
  if (ts instanceof Date) ts = ts.toISOString();
  if (typeof ts !== 'string') return '';
  const match = ts.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z)?$/);
  if (!match) {
    // Go time.Time JSON in the bundle is RFC3339/RFC3339Nano UTC. If a
    // numeric timezone form ever appears, Date normalization is still safer
    // than silently concatenating a noncanonical representation.
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return ts;
    return d.toISOString().replace(/\.000Z$/, 'Z');
  }
  const base = match[1];
  let fraction = match[2] ?? '';
  if (fraction) {
    // Postgres timestamptz stores microseconds. RFC3339Nano then omits
    // trailing zeroes after truncation to that storage precision.
    fraction = fraction.padEnd(6, '0').slice(0, 6).replace(/0+$/, '');
  }
  return `${base}${fraction ? `.${fraction}` : ''}Z`;
}

function canonicalChainString(value) {
  if (value === null || value === undefined) return '';
  return String(value);
}

function rowMetadataCanonical(metadata) {
  if (metadata === null || metadata === undefined) return '{}';
  if (typeof metadata === 'string') {
    try {
      return canonicalGoAuditJSON(JSON.parse(metadata));
    } catch {
      return metadata;
    }
  }
  return canonicalGoAuditJSON(metadata);
}

export function auditEntryHash(prevHash, row) {
  const fields = [
    canonicalAuditTimestamp(row.ts),
    row.event_type,
    row.outcome,
    row.code,
    row.actor_user_id ?? '',
    canonicalChainString(row.agent_subject_id),
    canonicalChainString(row.org_id),
    canonicalChainString(row.cc_entity_id),
    canonicalChainString(row.scope_id),
    canonicalChainString(row.tool_id),
    canonicalChainString(row.tool_family),
    canonicalChainString(row.action),
    canonicalChainString(row.catalog_id),
    canonicalChainString(row.persona),
    canonicalChainString(row.reason),
    rowMetadataCanonical(row.metadata),
  ];
  return sha256Hex(`${prevHash}|${row.chain_seq}|${fields.join('|')}`);
}

function base64ToBytes(value) {
  return Uint8Array.from(Buffer.from(value, 'base64'));
}

function base64UrlToBytes(value) {
  return Uint8Array.from(Buffer.from(value, 'base64url'));
}

function goJSONInteger(value, name) {
  if (!Number.isSafeInteger(value)) throw new Error(`checkpoint ${name} must be a safe integer`);
  return String(value);
}

export function checkpointCanonicalBody(checkpoint) {
  // Historical Idio checkpoint canonicalization: struct field order, not
  // alphabetical order; signed_at at whole-second RFC3339 UTC precision;
  // string escaping is Go encoding/json, not JavaScript JSON.stringify.
  const signedAt = canonicalAuditTimestamp(checkpoint.signed_at).replace(/\.\d+Z$/, 'Z');
  const fields = [
    ['entity_id', quoteGoJSONString(String(checkpoint.entity_id ?? ''))],
    ['tip_seq', goJSONInteger(checkpoint.tip_seq, 'tip_seq')],
    ['tip_hash', quoteGoJSONString(String(checkpoint.tip_hash ?? ''))],
    ['chain_rows', goJSONInteger(checkpoint.chain_rows, 'chain_rows')],
    ['signed_at', quoteGoJSONString(signedAt)],
    ['purpose', quoteGoJSONString(String(checkpoint.purpose ?? ''))],
  ];
  return `{${fields.map(([key, value]) => `${quoteGoJSONString(key)}:${value}`).join(',')}}`;
}


export function attestationKeyMaterialConsistent(key) {
  try {
    const kid = Buffer.from(key?.kid ?? '', 'base64');
    const x = Buffer.from(key?.x ?? '', 'base64url');
    return kid.length === 32 && x.length === 32 && kid.equals(x);
  } catch {
    return false;
  }
}

export function verifyCheckpointSignature(checkpoint, attestationKeys) {
  if (!checkpoint) return { ok: false, reason: 'checkpoint absent' };
  const key = (attestationKeys ?? []).find((candidate) => candidate.kid === checkpoint.key_id);
  if (!key?.x) return { ok: false, reason: 'checkpoint attestation key absent' };
  if (!attestationKeyMaterialConsistent(key)) return { ok: false, reason: 'checkpoint attestation key id/material mismatch' };
  if (key.kty !== 'OKP' || key.crv !== 'Ed25519') return { ok: false, reason: 'checkpoint attestation key type invalid' };
  try {
    const publicKey = base64UrlToBytes(key.x);
    const signature = base64ToBytes(checkpoint.signature);
    const body = textEncoder.encode(checkpointCanonicalBody(checkpoint));
    return ed25519.verify(signature, body, publicKey)
      ? { ok: true }
      : { ok: false, reason: 'checkpoint signature invalid' };
  } catch (err) {
    return { ok: false, reason: `checkpoint signature invalid: ${err.message}` };
  }
}


function ambiguousChainField(row) {
  // Idio's legacy preimage joins fields with '|' without escaping. That
  // format is frozen for existing chains, so this profile refuses ambiguous
  // rows instead of presenting them as independent proof. Metadata is the
  // final field and may contain the character safely inside JSON strings.
  const fields = [
    ['event_type', row.event_type],
    ['outcome', row.outcome],
    ['code', row.code],
    ['agent_subject_id', row.agent_subject_id],
    ['org_id', row.org_id],
    ['cc_entity_id', row.cc_entity_id],
    ['scope_id', row.scope_id],
    ['tool_id', row.tool_id],
    ['tool_family', row.tool_family],
    ['action', row.action],
    ['catalog_id', row.catalog_id],
    ['persona', row.persona],
    ['reason', row.reason],
  ];
  const hit = fields.find(([, value]) => String(value ?? '').includes('|'));
  return hit?.[0] ?? '';
}

export function verifyChainAnchor(bundle, attestationKeys = bundle.attestation_keys) {
  const rows = [...(bundle.source_rows ?? [])].sort((a, b) => a.chain_seq - b.chain_seq);
  if (rows.length === 0) return { ok: false, reason: 'no chained source rows', rows };
  const keys = attestationKeys ?? [];
  if (bundle.anchor_checkpoint) {
    const anchorSig = verifyCheckpointSignature(bundle.anchor_checkpoint, keys);
    if (!anchorSig.ok) return { ok: false, reason: `anchor ${anchorSig.reason}`, rows };
  }
  if (bundle.head_checkpoint) {
    const headSig = verifyCheckpointSignature(bundle.head_checkpoint, keys);
    if (!headSig.ok) return { ok: false, reason: `head ${headSig.reason}`, rows };
  } else {
    return { ok: false, reason: 'head checkpoint absent', rows };
  }

  let prev = bundle.anchor_checkpoint?.tip_hash ?? '';
  let expected = (bundle.anchor_checkpoint?.tip_seq ?? 0) + 1;
  for (const row of rows) {
    if (!Number.isSafeInteger(row.chain_seq)) return { ok: false, reason: 'unchained source row', rows };
    if (row.chain_seq !== expected) {
      return { ok: false, reason: `chain gap: expected seq ${expected}, got ${row.chain_seq}`, rows };
    }
    if (ambiguousChainField(row)) {
      return { ok: false, reason: `chain field ${ambiguousChainField(row)} at seq ${row.chain_seq} contains the unescaped legacy delimiter`, rows };
    }
    const recomputed = auditEntryHash(prev, row);
    if (recomputed !== row.entry_hash) {
      return { ok: false, reason: `entry hash mismatch at seq ${row.chain_seq}`, rows };
    }
    prev = row.entry_hash;
    expected += 1;
  }
  const last = rows[rows.length - 1];
  const head = bundle.head_checkpoint;
  if (head.tip_seq !== last.chain_seq || head.tip_hash !== last.entry_hash) {
    return { ok: false, reason: 'head checkpoint does not match terminal exported row', rows };
  }
  return { ok: true, rows };
}
