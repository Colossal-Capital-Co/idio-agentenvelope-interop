import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { canonicalJSON, contentHash, hexToBytes, seedAddress, signAction, verifyAction } from 'agent-envelope-sdk';
import { evaluateLegitimacy, signEvaluationRecord } from '../src/evaluate.js';
import { ed25519 } from '@noble/curves/ed25519';
import { auditEntryHash, canonicalGoAuditJSON, checkpointCanonicalBody, verifyChainAnchor } from '../src/audit-chain.js';
import { workflowGovernanceProfile as profile } from '../src/profile.js';

const root = new URL('..', import.meta.url);
const readJSON = async (path) => JSON.parse(await readFile(new URL(path, root), 'utf8'));
const clone = (value) => JSON.parse(JSON.stringify(value));

const canonicalVectors = await readJSON('canonicalization-vectors.json');
for (const vector of canonicalVectors.vectors) {
  assert.equal(canonicalJSON(vector.input), vector.canonical, `canonical vector: ${vector.name}`);
}
assert.throws(() => canonicalJSON({ n: 1.5 }), /safe integer/);
for (const vector of canonicalVectors.audit_vectors ?? []) {
  assert.equal(canonicalGoAuditJSON(vector.input), vector.canonical, `audit canonical vector: ${vector.name}`);
}
assert.equal((canonicalVectors.audit_vectors ?? []).length >= 2, true, 'audit canonical vectors present');
console.log(`PASS canonicalization vectors (${canonicalVectors.vectors.length} AgentEnvelope + ${canonicalVectors.audit_vectors.length} audit-metadata)`);

const bundle = await readJSON('fixtures/demo-evidence-bundle.json');
const actions = await readJSON('fixtures/demo-actions.json');
assert.equal(verifyChainAnchor(bundle).ok, true, 'fixture source chain verifies');
console.log('PASS fixture audit-chain anchor verification');

function replaceClaim(statement, name, value) {
  const copy = clone(statement);
  copy.claims = copy.claims.map((claim) => (claim.name === name ? { ...claim, value } : claim));
  return copy;
}

function withoutEvidenceKind(inputBundle, kind) {
  const copy = clone(inputBundle);
  copy.evidence = copy.evidence.filter((statement) => statement.evidenceKind !== kind);
  return copy;
}

function evaluate(action, inputBundle, now) {
  return evaluateLegitimacy(clone(action), clone(inputBundle), profile, now);
}

function expectCase(number, name, decision, action, inputBundle, now) {
  const actual = evaluate(action, inputBundle, now);
  assert.equal(actual.decision, decision.decision, `case ${number} decision`);
  assert.equal(actual.reasonCode, decision.reasonCode, `case ${number} reason`);
  if (decision.decisionCode) assert.equal(actual.decisionCode, decision.decisionCode, `case ${number} decision code`);
  if (decision.stateCode) assert.equal(actual.stateCode, decision.stateCode, `case ${number} state code`);
  console.log(`PASS case ${number}: ${name} -> ${actual.decision}/${actual.reasonCode}`);
  return actual;
}

const beforeRevocation = actions.evaluation_times.before_revocation;
const afterRevocation = actions.evaluation_times.after_revocation;
const staleTime = actions.evaluation_times.stale;

expectCase(
  1,
  'allowed action, complete evidence',
  { decision: 'allowed', reasonCode: 'decision.allowed', decisionCode: 'decision.allowed', stateCode: 'state.current' },
  actions.direct_read,
  bundle,
  beforeRevocation,
);

const missingApproval = withoutEvidenceKind(bundle, 'approval.decision');
expectCase(
  2,
  'held action, approval evidence withheld',
  { decision: 'denied', reasonCode: 'approval.absent' },
  actions.held_transfer,
  missingApproval,
  beforeRevocation,
);

const approvedDecision = expectCase(
  3,
  'held action with exact argument-bound approval',
  { decision: 'allowed', reasonCode: 'approval.granted', decisionCode: 'decision.allowed', stateCode: 'state.current' },
  actions.held_transfer,
  bundle,
  beforeRevocation,
);

const approvedAgain = evaluate(actions.held_transfer, bundle, beforeRevocation);
assert.equal(canonicalJSON(approvedAgain), canonicalJSON(approvedDecision), 'same input reproduces bit-identical decision JSON');
console.log('PASS reproducibility: bit-identical decision for repeated evaluation');

const pinned = evaluateLegitimacy(actions.held_transfer, bundle, profile, beforeRevocation, {
  trustedAttestationKeyIds: [bundle.attestation_keys[0].kid],
});
assert.equal(pinned.decision, 'allowed', 'correct attestation-key pin must preserve the positive decision');
const wrongPin = evaluateLegitimacy(actions.held_transfer, bundle, profile, beforeRevocation, {
  trustedAttestationKeyIds: ['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='],
});
assert.equal(wrongPin.decision, 'denied', 'wrong attestation-key pin must fail closed');
assert.equal(wrongPin.reasonCode, 'chain.broken', 'wrong attestation-key pin prevents authenticated chain anchoring');
const mismatchedKeyBundle = clone(bundle);
mismatchedKeyBundle.attestation_keys[0].x = mismatchedKeyBundle.attestation_keys[0].x.startsWith('A')
  ? `B${mismatchedKeyBundle.attestation_keys[0].x.slice(1)}`
  : `A${mismatchedKeyBundle.attestation_keys[0].x.slice(1)}`;
const mismatchedPinned = evaluateLegitimacy(actions.held_transfer, mismatchedKeyBundle, profile, beforeRevocation, {
  trustedAttestationKeyIds: [bundle.attestation_keys[0].kid],
});
assert.equal(mismatchedPinned.decision, 'denied', 'key-id/public-key mismatch must not satisfy a pin');
assert.equal(mismatchedPinned.reasonCode, 'chain.broken');
console.log('PASS attestation-key pinning: correct pin verifies, wrong or inconsistent key denies');


// ── Synthetic substitution fixture ─────────────────────────────────────────
// The frozen demo bundle cannot be mutated into a wrong-but-validly-signed
// approval substitution because its bridge/attestation private keys were
// deliberately never written down. These vectors therefore mint a complete
// synthetic bundle in-test: real chain, real checkpoint, real endorsement
// and real evidence signatures under test-controlled keys — the same
// verification path, with nothing mocked out.
const textEncoder = new TextEncoder();
const synthBridgeSeed = hexToBytes('42'.repeat(32));
const synthAttPriv = hexToBytes('07'.repeat(32));
const synthAttPub = ed25519.getPublicKey(synthAttPriv);
const synthKid = Buffer.from(synthAttPub).toString('base64');
const synthX = Buffer.from(synthAttPub).toString('base64url');
const synthEntity = 'cc_synthetic_substitution';
const synthSeat = 'agent_synthetic_seat';
const synthArgsHash = 'ab'.repeat(32);
const synthPolicyDigest = 'cd'.repeat(32);
const synthPairwise = 'ef'.repeat(32);

function synthRow(seq, ts, eventType, outcome, code, metadata) {
  return {
    id: `50000000-0000-0000-0000-0000000000${String(seq).padStart(2, '0')}`,
    ts,
    event_type: eventType,
    outcome,
    code,
    actor_user_id: null,
    agent_subject_id: seat_or_null(eventType),
    org_id: null,
    cc_entity_id: synthEntity,
    scope_id: null,
    tool_id: null,
    tool_family: null,
    action: 'transfer',
    catalog_id: null,
    persona: null,
    reason: '',
    metadata,
    chain_seq: seq,
    entry_hash: '',
    chain_key: synthEntity,
  };
  function seat_or_null(type) {
    return type === 'approval.decision' ? null : synthSeat;
  }
}

function mintEvidenceStatement(kind, subject, claimsObj, observedAt) {
  const bridgeAddress = seedAddress(synthBridgeSeed);
  const producer = { actorId: 'idio.legitimacy-bridge', signerAddress: bridgeAddress };
  const claims = Object.keys(claimsObj).sort().map((name) => ({ name, value: claimsObj[name] }));
  const evidenceId = `ae-evidence-${contentHash({ claims, evidenceKind: kind, observedAt, producer, subject }).slice(2, 18)}`;
  const body = {
    type: 'agentenvelope.evidenceStatement',
    version: 1,
    evidenceId,
    producer,
    evidenceKind: kind,
    subject,
    claims,
    observedAt,
  };
  return {
    ...body,
    signature: { alg: 'secp256k1-keccak256', signerAddress: bridgeAddress, value: signAction(synthBridgeSeed, body) },
  };
}

function mintSyntheticBundle({ holdApprovalId, decidedApprovalId }) {
  const baseMeta = { preset: 'synthetic', source: 'test' };
  const rows = [
    synthRow(1, '2026-12-01T15:01:00Z', 'envelope.check', 'deny', 'envelope.approval_required',
      { ...baseMeta, approval_id: holdApprovalId }),
    synthRow(2, '2026-12-01T15:02:00Z', 'approval.decision', 'allow', 'approval.approved',
      { approval_id: decidedApprovalId, decision: 'approved', approver_authority: 'org_role', approver_org_role: 'owner' }),
    synthRow(3, '2026-12-01T15:03:00Z', 'envelope.check', 'allow', 'envelope.allow',
      { ...baseMeta, approval_id: holdApprovalId }),
  ];
  let prev = '';
  for (const row of rows) {
    row.entry_hash = auditEntryHash(prev, row);
    prev = row.entry_hash;
  }
  const checkpoint = {
    id: '51000000-0000-0000-0000-000000000001',
    entity_id: synthEntity,
    tip_seq: 3,
    tip_hash: prev,
    chain_rows: 3,
    signed_at: '2026-12-01T15:15:00Z',
    key_id: synthKid,
    purpose: 'manual',
  };
  checkpoint.signature = Buffer.from(
    ed25519.sign(textEncoder.encode(checkpointCanonicalBody(checkpoint)), synthAttPriv),
  ).toString('base64');
  const bridgeAddress = seedAddress(synthBridgeSeed);
  const endorsementBody = {
    type: 'idio.agentenvelope.bridgeEndorsement',
    version: 1,
    profile_id: 'idio.workflow-governance',
    profile_version: 1,
    bridge_actor_id: 'idio.legitimacy-bridge',
    bridge_signer_address: bridgeAddress,
    key_scope: 'instance',
    endorsed_at: '2026-12-01T15:20:00Z',
    attestation_key_id: synthKid,
  };
  const endorsement = {
    ...endorsementBody,
    signature: {
      alg: 'Ed25519',
      key_id: synthKid,
      value: Buffer.from(ed25519.sign(textEncoder.encode(canonicalJSON(endorsementBody)), synthAttPriv)).toString('base64'),
    },
  };
  const common = {
    checkpoint_id: checkpoint.id,
    checkpoint_tip_seq: 3,
    entity_id: synthEntity,
  };
  const policyClaims = (row, outcome, code) => ({
    ...common,
    action: 'transfer',
    approval_id: holdApprovalId,
    args_hash: synthArgsHash,
    args_hash_alg: 'ae-canonical-json-sha256',
    args_hash_source: 'approval.binding',
    decision_code: code,
    decision_outcome: outcome,
    policy_version_digest: synthPolicyDigest,
    seat: synthSeat,
    source_chain_seq: row.chain_seq,
    source_entry_hash: row.entry_hash,
    source_event_type: row.event_type,
    source_producer: 'idio.policy-engine',
    source_row_id: row.id,
  });
  const evidence = [
    mintEvidenceStatement('chain.checkpoint', synthEntity, {
      chain_rows: 3,
      checkpoint_id: checkpoint.id,
      entity_id: synthEntity,
      key_id: synthKid,
      purpose: 'manual',
      source_producer: 'idio.attestation-service',
      tip_hash: checkpoint.tip_hash,
      tip_seq: 3,
    }, checkpoint.signed_at),
    mintEvidenceStatement('policy.decision', synthSeat, policyClaims(rows[0], 'hold', 'envelope.approval_required'), rows[0].ts),
    mintEvidenceStatement('approval.decision', synthSeat, {
      ...common,
      action: 'transfer',
      approval_id: decidedApprovalId,
      approval_status: 'consumed',
      approver_authority: 'org_role',
      approver_org_role: 'owner',
      approver_pairwise_id: synthPairwise,
      approver_role: 'owner',
      args_hash: synthArgsHash,
      args_hash_alg: 'ae-canonical-json-sha256',
      decision: 'approved',
      expires_at: '2026-12-02T15:00:00Z',
      seat: synthSeat,
      single_use: true,
      source_chain_seq: rows[1].chain_seq,
      source_entry_hash: rows[1].entry_hash,
      source_event_type: rows[1].event_type,
      source_producer: 'idio.approval-service',
      source_row_id: rows[1].id,
    }, rows[1].ts),
    mintEvidenceStatement('policy.decision', synthSeat, policyClaims(rows[2], 'allow', 'envelope.allow'), rows[2].ts),
  ];
  return {
    type: 'idio.agentenvelope.evidenceBundle',
    version: 1,
    profile_id: 'idio.workflow-governance',
    profile_version: 1,
    bundle_id: 'ae-bundle-synthetic',
    entity_id: synthEntity,
    created_at: '2026-12-01T15:20:00Z',
    selection: { entity_id: synthEntity },
    bridge: { actor_id: 'idio.legitimacy-bridge', signer_address: bridgeAddress, endorsement },
    attestation_keys: [{ kty: 'OKP', crv: 'Ed25519', kid: synthKid, x: synthX, use: 'sig', alg: 'Ed25519' }],
    head_checkpoint: checkpoint,
    source_rows: rows,
    evidence,
  };
}

const synthAction = {
  action: 'transfer',
  action_id: 'synthetic-transfer',
  args_hash: synthArgsHash,
  args_hash_alg: 'ae-canonical-json-sha256',
  executor_actor_id: synthSeat,
  seat: synthSeat,
};
const synthNow = '2026-12-01T15:07:00Z';
const holdId = '64000000-0000-0000-0000-0000000000a1';
const otherId = '64000000-0000-0000-0000-0000000000b2';

const synthControl = mintSyntheticBundle({ holdApprovalId: holdId, decidedApprovalId: holdId });
assert.equal(verifyChainAnchor(synthControl).ok, true, 'synthetic control chain verifies');
expectCase(
  '3a',
  'synthetic control: chained hold id matches the approval evidence id',
  { decision: 'allowed', reasonCode: 'approval.granted' },
  synthAction,
  synthControl,
  synthNow,
);

// The substitution the strict correlation exists to defeat: a genuine,
// validly-signed approval for the same seat/action/arguments — minted for a
// different durable hold. The chained hold names a different approval id,
// so this evidence is absent for this hold, not merely mismatched in args.
const synthSubstituted = mintSyntheticBundle({ holdApprovalId: holdId, decidedApprovalId: otherId });
assert.equal(verifyChainAnchor(synthSubstituted).ok, true, 'substituted chain itself is honestly chained');
expectCase(
  '3b',
  'valid approval for a different durable hold must not substitute',
  { decision: 'denied', reasonCode: 'approval.absent' },
  synthAction,
  synthSubstituted,
  synthNow,
);

const mutatedArgsAction = clone(actions.held_transfer);
mutatedArgsAction.args_hash = mutatedArgsAction.args_hash.startsWith('0')
  ? `1${mutatedArgsAction.args_hash.slice(1)}`
  : `0${mutatedArgsAction.args_hash.slice(1)}`;
expectCase(
  4,
  'same approval, action argument hash mutated',
  { decision: 'denied', reasonCode: 'approval.args_mismatch' },
  mutatedArgsAction,
  bundle,
  beforeRevocation,
);

expectCase(
  5,
  'seat revoked after issuance',
  { decision: 'denied', reasonCode: 'seat.revoked' },
  actions.held_transfer,
  bundle,
  afterRevocation,
);

const noRevocationEvidence = withoutEvidenceKind(bundle, 'seat.revocation');
expectCase(
  6,
  'required evidence beyond TTL',
  { decision: 'denied', reasonCode: 'evidence.stale' },
  actions.held_transfer,
  noRevocationEvidence,
  staleTime,
);

expectCase(
  '6a',
  'approval expiry precedes generic staleness',
  { decision: 'denied', reasonCode: 'approval.expired' },
  actions.held_transfer,
  noRevocationEvidence,
  '2026-12-02T15:01:00Z',
);

const executorSeed = new Uint8Array(32).fill(7);
const executorBundle = clone(bundle);
const originalApprovalIndex = executorBundle.evidence.findIndex((statement) => statement.evidenceKind === 'approval.decision');
assert.notEqual(originalApprovalIndex, -1);
let executorStatement = replaceClaim(executorBundle.evidence[originalApprovalIndex], 'source_producer', actions.held_transfer.seat);
executorStatement.producer = {
  actorId: actions.held_transfer.seat,
  signerAddress: seedAddress(executorSeed),
};
{
  const { signature: _signature, ...unsignedBody } = executorStatement;
  executorStatement.signature = {
    alg: 'secp256k1-keccak256',
    signerAddress: seedAddress(executorSeed),
    value: signAction(executorSeed, unsignedBody),
  };
}
executorBundle.evidence[originalApprovalIndex] = executorStatement;
expectCase(
  7,
  'executor-produced evidence substituted',
  { decision: 'denied', reasonCode: 'evidence.not_independent' },
  actions.held_transfer,
  executorBundle,
  beforeRevocation,
);

const brokenBundle = clone(bundle);
brokenBundle.source_rows[2].reason = `${brokenBundle.source_rows[2].reason}x`;
expectCase(
  8,
  'one exported row byte-flipped',
  { decision: 'denied', reasonCode: 'chain.broken' },
  actions.held_transfer,
  brokenBundle,
  beforeRevocation,
);

const ambiguousBundle = clone(bundle);
ambiguousBundle.source_rows[2].reason = `${ambiguousBundle.source_rows[2].reason}|`;
const ambiguousAnchor = verifyChainAnchor(ambiguousBundle);
assert.equal(ambiguousAnchor.ok, false);
assert.match(ambiguousAnchor.reason, /unescaped legacy delimiter/);
expectCase(
  '8a',
  'legacy delimiter ambiguity in a pre-metadata field',
  { decision: 'denied', reasonCode: 'chain.broken' },
  actions.held_transfer,
  ambiguousBundle,
  beforeRevocation,
);

const serializedEvidence = JSON.stringify(bundle.evidence);
for (const forbidden of ['acct-demo-001', 'daily-summary', '64000000-0000-0000-0000-000000000001']) {
  assert.equal(serializedEvidence.includes(forbidden), false, `evidence must not contain plaintext ${forbidden}`);
}
console.log('PASS redaction: evidence carries hashes and pairwise approver ids only');

const evaluatorSeed = new Uint8Array(32).fill(9);
const evaluationRecord = signEvaluationRecord(approvedDecision, actions.held_transfer, profile, evaluatorSeed);
const { signature: recordSignature, ...unsignedRecord } = evaluationRecord;
const recordVerification = verifyAction({
  message: unsignedRecord,
  signature: recordSignature.value,
  expectedAddress: recordSignature.signerAddress,
});
assert.equal(recordVerification.valid, true, recordVerification.reason);
console.log('PASS evaluation audit record signature verification');

console.log('ALL 8 LEGITIMACY VECTORS PASSED');
