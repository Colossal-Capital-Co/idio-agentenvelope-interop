import { canonicalJSON, contentHash, verifyAction } from 'agent-envelope-sdk';
import { ed25519 } from '@noble/curves/ed25519';
import { attestationKeyMaterialConsistent, canonicalAuditTimestamp } from './audit-chain.js';
import { workflowGovernanceProfile } from './profile.js';

function base64ToBytes(value) {
  return Uint8Array.from(Buffer.from(value, 'base64'));
}

function base64UrlToBytes(value) {
  return Uint8Array.from(Buffer.from(value, 'base64url'));
}

const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function validRFC3339(value) {
  return typeof value === 'string' && RFC3339.test(value) && Number.isFinite(Date.parse(value));
}

export function unsignedEvidenceBody(evidence) {
  const { signature: _signature, ...body } = evidence;
  return body;
}

export function claimsObject(evidence) {
  const out = {};
  for (const claim of evidence.claims ?? []) {
    if (claim && typeof claim.name === 'string' && !Object.hasOwn(out, claim.name)) out[claim.name] = claim.value;
  }
  return out;
}

export function unsignedEndorsementBody(endorsement) {
  const { signature: _signature, ...body } = endorsement;
  return body;
}

export function verifyBridgeEndorsement(bundle, attestationKeys = bundle.attestation_keys) {
  const endorsement = bundle.bridge?.endorsement;
  if (!endorsement) return { ok: false, reason: 'bridge endorsement absent' };
  if (endorsement.type !== 'idio.agentenvelope.bridgeEndorsement') return { ok: false, reason: 'bridge endorsement type invalid' };
  if (endorsement.version !== 1 || endorsement.profile_id !== bundle.profile_id || endorsement.profile_version !== bundle.profile_version) {
    return { ok: false, reason: 'bridge endorsement profile/version mismatch' };
  }
  if (endorsement.bridge_actor_id !== 'idio.legitimacy-bridge'
    || endorsement.bridge_actor_id !== bundle.bridge?.actor_id
    || endorsement.key_scope !== 'instance') {
    return { ok: false, reason: 'bridge endorsement actor/scope invalid' };
  }
  if (endorsement.signature?.alg !== 'Ed25519'
    || endorsement.signature?.key_id !== endorsement.attestation_key_id) {
    return { ok: false, reason: 'bridge endorsement signature metadata invalid' };
  }
  const signer = bundle.bridge?.signer_address?.toLowerCase();
  if (!signer || endorsement.bridge_signer_address?.toLowerCase() !== signer) {
    return { ok: false, reason: 'bridge endorsement signer mismatch' };
  }
  const key = (attestationKeys ?? []).find((candidate) => candidate.kid === endorsement.attestation_key_id);
  if (!key?.x) return { ok: false, reason: 'endorsement attestation key absent' };
  if (!attestationKeyMaterialConsistent(key)) return { ok: false, reason: 'endorsement attestation key id/material mismatch' };
  if (key.kty !== 'OKP' || key.crv !== 'Ed25519' || key.alg !== 'Ed25519') return { ok: false, reason: 'endorsement attestation key type invalid' };
  if (!validRFC3339(endorsement.endorsed_at)) return { ok: false, reason: 'bridge endorsement time invalid' };
  try {
    const canonical = canonicalJSON(unsignedEndorsementBody(endorsement));
    const valid = ed25519.verify(
      base64ToBytes(endorsement.signature?.value ?? ''),
      new TextEncoder().encode(canonical),
      base64UrlToBytes(key.x),
    );
    return valid ? { ok: true } : { ok: false, reason: 'bridge endorsement signature invalid' };
  } catch (err) {
    return { ok: false, reason: `bridge endorsement signature invalid: ${err.message}` };
  }
}

function isExecutorProduced(evidence, action) {
  const claims = claimsObject(evidence);
  const executorIds = new Set([action.executor_actor_id, action.executorActorId, action.seat].filter(Boolean));
  return executorIds.has(evidence.producer?.actorId)
    || executorIds.has(evidence.producer?.signerAddress)
    || executorIds.has(claims.source_producer);
}

function normalizedPolicyOutcome(row) {
  // Error precedence beats the legacy approval_required hold
  // normalization: an operational failure is never a decision. The Go
  // bridge skips such rows before they can become evidence; this mirror
  // keeps the cross-check consistent if one is ever presented.
  if (row.outcome === 'error') return 'error';
  if (row.outcome === 'hold' || row.code === 'envelope.approval_required') return 'hold';
  return row.outcome;
}

function rowMetadata(row) {
  if (!row.metadata) return {};
  if (typeof row.metadata === 'string') {
    try { return JSON.parse(row.metadata); } catch { return {}; }
  }
  return row.metadata;
}

function sameInstant(a, b) {
  // Millisecond Date arithmetic is not enough here: Postgres stores
  // microsecond precision and the exact timestamp is part of the chained
  // row's hash preimage. Compare the canonical microsecond representation
  // instead of treating distinct instants inside one millisecond as equal.
  return canonicalAuditTimestamp(a) === canonicalAuditTimestamp(b);
}

// validateEvidenceChainLinkage is the cross-check that keeps the bridge
// format key from becoming a trust root. Every row-derived statement must
// point at the exact chained row it claims to translate, and normalized
// decision fields that exist in that row must match it. Fields sourced
// from the durable approval table (expiry, current status, approver role)
// remain operational context, but the approval decision itself is chained.
export function validateEvidenceChainLinkage(bundle) {
  const rowsBySeq = new Map((bundle.source_rows ?? []).map((row) => [row.chain_seq, row]));
  const head = bundle.head_checkpoint;
  for (const statement of bundle.evidence ?? []) {
    const claims = claimsObject(statement);
    if (statement.evidenceKind === 'chain.checkpoint') {
      if (!head || claims.checkpoint_id !== head.id || claims.tip_seq !== head.tip_seq || claims.tip_hash !== head.tip_hash) {
        return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'checkpoint evidence does not match the signed head checkpoint' };
      }
      continue;
    }
    const seq = Number(claims.source_chain_seq);
    const row = rowsBySeq.get(seq);
    if (!row) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence references no exported source row' };
    }
    if (claims.source_entry_hash !== row.entry_hash || claims.source_event_type !== row.event_type) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence source row hash/type mismatch' };
    }
    if (claims.entity_id !== bundle.entity_id || row.cc_entity_id !== bundle.entity_id) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence entity mismatch' };
    }
    if (!head || claims.checkpoint_id !== head.id || Number(claims.checkpoint_tip_seq) !== head.tip_seq) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence checkpoint coverage mismatch' };
    }
    if (!sameInstant(statement.observedAt, row.ts)) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence observation time mismatch' };
    }
    if (claims.action !== undefined && claims.action !== (row.action ?? '')) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence action mismatch' };
    }
    const metadata = rowMetadata(row);
    switch (statement.evidenceKind) {
      case 'policy.decision':
        if (claims.seat !== (row.agent_subject_id ?? '')) {
          return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'policy seat does not match chained row' };
        }
        if (claims.decision_outcome !== normalizedPolicyOutcome(row) || claims.decision_code !== row.code) {
          return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'policy decision does not match chained row' };
        }
        break;
      case 'approval.decision':
        if (metadata.approval_id && claims.approval_id !== metadata.approval_id) {
          return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'approval id does not match chained row' };
        }
        if (metadata.decision && claims.decision !== metadata.decision) {
          return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'approval decision does not match chained row' };
        }
        break;
      case 'seat.revocation':
        if (claims.seat !== (row.agent_subject_id ?? rowMetadata(row).agent_subject_id ?? '')) {
          return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'revocation seat does not match chained row' };
        }
        if (row.event_type !== 'seat.revoke' || claims.revoked !== true) {
          return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'revocation evidence does not match chained row' };
        }
        break;
      default:
        return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'unknown evidence kind' };
    }
  }
  return { ok: true };
}

const HEX64 = /^[0-9a-f]{64}$/;
const ARGS_HASH_ALGS = new Set([
  'ae-canonical-json-sha256',
  'idio-approval-request-sha256',
  'idio-use-receipt-params-sha256',
]);

function validateEvidenceShape(statement) {
  const seenNames = new Set();
  for (const claim of statement.claims ?? []) {
    if (!claim || typeof claim.name !== 'string' || seenNames.has(claim.name)) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'duplicate or malformed claim name' };
    }
    seenNames.add(claim.name);
  }
  const claims = claimsObject(statement);
  const fail = (detail) => ({ ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail });
  if (!validRFC3339(statement.observedAt)) return fail('observedAt missing or invalid');
  if (statement.evidenceKind !== 'chain.checkpoint') {
    if (typeof claims.source_chain_seq !== 'number' || !Number.isSafeInteger(claims.source_chain_seq) || claims.source_chain_seq < 1) return fail('source_chain_seq missing or invalid');
    if (!HEX64.test(String(claims.source_entry_hash ?? ''))) return fail('source_entry_hash missing or invalid');
    if (!claims.source_event_type || !claims.source_producer || !claims.entity_id || !claims.checkpoint_id) return fail('source provenance claims missing');
  }
  if (claims.args_hash !== undefined
    && (!HEX64.test(String(claims.args_hash)) || !ARGS_HASH_ALGS.has(String(claims.args_hash_alg)))) {
    return fail('argument hash or algorithm invalid');
  }
  switch (statement.evidenceKind) {
    case 'policy.decision':
      for (const name of ['action', 'args_hash', 'args_hash_alg', 'decision_code', 'decision_outcome', 'policy_version_digest', 'seat']) {
        if (claims[name] === undefined || claims[name] === '') return fail(`policy claim ${name} missing`);
      }
      if (!['allow', 'deny', 'hold'].includes(claims.decision_outcome)) return fail('policy decision outcome invalid');
      if (!HEX64.test(String(claims.policy_version_digest))) return fail('policy version digest invalid');
      break;
    case 'approval.decision':
      for (const name of ['action', 'approval_id', 'approval_status', 'approver_pairwise_id', 'approver_role', 'args_hash', 'args_hash_alg', 'decision', 'expires_at', 'seat']) {
        if (claims[name] === undefined || claims[name] === '') return fail(`approval claim ${name} missing`);
      }
      if (!['approved', 'denied'].includes(claims.decision)) return fail('approval decision invalid');
      if (!HEX64.test(String(claims.approver_pairwise_id))) return fail('approver pairwise id invalid');
      if (claims.single_use !== true) return fail('approval single_use invalid');
      if (!validRFC3339(claims.expires_at)) return fail('approval expiry invalid');
      break;
    case 'seat.revocation':
      if (!claims.seat || claims.revoked !== true || claims.revocation_state !== 'revoked') return fail('revocation claims invalid');
      break;
    case 'chain.checkpoint':
      for (const name of ['chain_rows', 'checkpoint_id', 'entity_id', 'key_id', 'purpose', 'tip_hash', 'tip_seq']) {
        if (claims[name] === undefined || claims[name] === '') return fail(`checkpoint claim ${name} missing`);
      }
      if (!HEX64.test(String(claims.tip_hash))) return fail('checkpoint tip hash invalid');
      if (!Number.isSafeInteger(claims.tip_seq) || claims.tip_seq < 1
        || !Number.isSafeInteger(claims.chain_rows) || claims.chain_rows < 1) return fail('checkpoint sequence/row count invalid');
      break;
    default:
      return fail('unknown evidence kind');
  }
  return { ok: true };
}

const TRUSTED_SOURCE_PRODUCERS = workflowGovernanceProfile.trustedSourceProducers;


function listOption(value) {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

// selectTrustedAttestationKeys applies an optional caller-supplied trust
// pin. With no pin the harness is deliberately self-contained (useful for
// the frozen demo, but not authentication of a production instance). With a
// pin, bundle-supplied keys outside the trusted set are ignored, so a
// bundle cannot choose its own root of trust.
export function selectTrustedAttestationKeys(bundle, trust = {}) {
  const keys = bundle.attestation_keys ?? [];
  const keyIds = new Set(listOption(trust.trustedAttestationKeyIds));
  const publicKeys = new Set(listOption(trust.trustedAttestationPublicKeys));
  if (keyIds.size === 0 && publicKeys.size === 0) return keys;
  return keys.filter((key) => attestationKeyMaterialConsistent(key) && (keyIds.has(key.kid) || publicKeys.has(key.x)));
}

// validateEvidenceTrust checks every statement independently. Executor-
// produced evidence is classified before signature validity because the
// profile's independence violation is more specific than a bad signature.
export function validateEvidenceTrust(bundle, action, attestationKeys = bundle.attestation_keys) {
  const evidence = bundle.evidence ?? [];
  const endorsedSigner = bundle.bridge?.signer_address?.toLowerCase();
  for (const statement of evidence) {
    if (isExecutorProduced(statement, action)) {
      return { ok: false, reasonCode: 'evidence.not_independent', evidenceId: statement.evidenceId };
    }
  }
  const endorsement = verifyBridgeEndorsement(bundle, attestationKeys);
  if (!endorsement.ok) {
    return { ok: false, reasonCode: 'evidence.untrusted_producer', detail: endorsement.reason };
  }
  for (const statement of evidence) {
    if (statement.type !== 'agentenvelope.evidenceStatement' || statement.version !== 1) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence type/version invalid' };
    }
    if (statement.producer?.actorId !== bundle.bridge?.actor_id) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'producer actor is not endorsed bridge' };
    }
    if (!endorsedSigner || statement.producer?.signerAddress?.toLowerCase() !== endorsedSigner) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'producer signer is not endorsed bridge' };
    }
    if (statement.signature?.alg !== 'secp256k1-keccak256'
      || statement.signature?.signerAddress?.toLowerCase() !== endorsedSigner) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'signature metadata invalid' };
    }
    const shape = validateEvidenceShape(statement);
    if (!shape.ok) return shape;
    const shapeClaims = claimsObject(statement);
    if (shapeClaims.source_producer !== TRUSTED_SOURCE_PRODUCERS[statement.evidenceKind]) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'source producer is not trusted for this evidence kind' };
    }
    const idInput = {
      claims: statement.claims,
      evidenceKind: statement.evidenceKind,
      observedAt: statement.observedAt,
      producer: statement.producer,
      subject: statement.subject,
    };
    const expectedId = `ae-evidence-${contentHash(idInput).slice(2, 18)}`;
    if (statement.evidenceId !== expectedId) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: 'evidence id is not the canonical content id' };
    }
    const verification = verifyAction({
      message: unsignedEvidenceBody(statement),
      signature: statement.signature.value,
      expectedAddress: endorsedSigner,
    });
    if (!verification.valid) {
      return { ok: false, reasonCode: 'evidence.untrusted_producer', evidenceId: statement.evidenceId, detail: verification.reason };
    }
  }
  return { ok: true };
}
