# `idio.workflow-governance` v1 — AgentEnvelope legitimacy profile

**Profile id:** `idio.workflow-governance`
**Profile version:** `1`
**Status:** published-in-repo, experimental interop profile
**Authority substrate:** AgentEnvelope v1 (`draft-mcphillips-agentenvelope-derived-authority-01`)
**Evaluator reference point:** unmodified `agent-envelope-sdk` primitives for canonical JSON, SHA-256 content hashes, Keccak-256 digests, secp256k1 signature verification and address recovery.

This profile governs whether an action performed by an Idio seat remains admissible under Idio workflow-governance evidence. It is a legitimacy profile only: it does not change, replace, weaken or redefine the AgentEnvelope v1 authority substrate. Policy versions are referenced by digest; envelope semantics are never redefined here.

## 1. Terms and actors

- **Executor** — the agent/seat attempting the action. In Idio this is normally an `agent_*` subject.
- **Policy engine** — the Idio decision point that wrote `envelope.check` audit events.
- **Approval service** — the Idio service that records durable holds and human approval decisions.
- **Revocation surface** — the Idio seat authority that records seat lifecycle transitions.
- **Attestation service** — the Idio instance attestation key that signs audit-chain checkpoints.
- **Evidence bridge** — a read-only exporter that translates Idio's chained audit evidence into `agentenvelope.evidenceStatement` objects. The bridge is a format producer, not the originator of the underlying fact.
- **Evaluator** — offline code that applies this profile. It need not trust or contact Idio, the executor, or any hosted AgentEnvelope service.

The bridge's statements carry the bridge in `producer`, because the bridge signs the AgentEnvelope serialization. The organizationally independent originator is always explicit in the `source_producer` claim. Independence and trust decisions in this profile use both fields.

## 2. Canonicalization and hash rules

Two canonicalization lanes are used, deliberately and separately.

### 2.1 AgentEnvelope canonical JSON

Evidence statements and the bridge-key endorsement use the SDK's `canonicalJSON` rules:

- object keys sorted lexicographically;
- arrays preserve order;
- no insignificant whitespace;
- numbers must be safe integers;
- strings use JavaScript JSON string escaping;
- evidence signatures cover the evidence body with the `signature` field omitted.

The evidence signature algorithm is `secp256k1-keccak256` using the same message construction as the reference example: Keccak-256 over

```text
"\x19AgentEnvelope Signed Message:\n" || utf8(canonicalJSON(evidence body))
```

followed by a recoverable secp256k1 signature (`r || s || v`, with `v` encoded as 27/28). The signer address is the low 20 bytes of the Keccak-256 hash of the uncompressed public key without its leading `0x04` byte, rendered lowercase with an `0x` prefix.

### 2.2 Idio audit-chain canonical form

Audit-chain verification uses Idio's shipped chain rule, unchanged:

```text
entry_hash = sha256(
  prev_hash | "|" | chain_seq | "|" |
  ts | "|" | event_type | "|" | outcome | "|" | code | "|" |
  actor_user_id | "|" | agent_subject_id | "|" | org_id | "|" |
  cc_entity_id | "|" | scope_id | "|" | tool_id | "|" | tool_family | "|" |
  action | "|" | catalog_id | "|" | persona | "|" | reason | "|" | metadata
)
```

Canonical field rules:

- `prev_hash` is empty at genesis;
- `chain_seq` is decimal;
- nullable fields canonicalize to the empty string;
- timestamps canonicalize as UTC RFC3339 with nanosecond formatting truncated to Postgres `timestamptz` microsecond precision;
- metadata is the deterministic `encoding/json` representation of the parsed JSON value (sorted keys, no whitespace, Go string escaping, including its `<`, `>`, `&`, U+2028 and U+2029 escaping).

A bundle verifies from either genesis (`prev_hash = ""`, expected `chain_seq = 1`) or a signed anchor checkpoint, forward through every exported row. Rows must be contiguous. When a head checkpoint is present, the terminal row's sequence and hash must equal the signed checkpoint tip.

**Inherited delimiter limitation, handled fail-closed.** The historical preimage joins fields with `|` and does not escape field values, so the encoding is not injective for rows whose pre-metadata field values themselves contain `|`: a database attacker could in principle redistribute pipe characters across adjacent field boundaries without changing the row hash. The format is frozen for existing chains and cannot be changed retroactively. This profile therefore refuses to treat such rows as verifiable evidence at all: if any field before the final metadata field contains the delimiter character, both the bridge and the evaluator MUST reject the row (the bridge refuses export; the evaluator denies with `chain.broken`). Metadata is the final field, so pipe characters inside JSON string values there cannot shift a field boundary and remain safe. A future chain format with length-prefixing or escaping is a migration concern outside this profile; v1 evidence is strict rather than silently inheriting the ambiguity.

### 2.3 Argument hashes

`args_hash` is the lowercase hex digest of the exact governed argument object. New evidence uses algorithm `ae-canonical-json-sha256`: SHA-256 over AgentEnvelope canonical JSON of the argument object, with control-plane fields that are not action arguments (for example a later-supplied `approval_id`) excluded before hashing. Existing Idio rows may instead carry one of two producer-native exact-binding digests: `idio-approval-request-sha256` (SHA-256 over `action|tool|requestKey`, the durable approval request binding; for envelope holds the request key is `entity_id|Go-encoding/json(params)`, with the control-plane `approval_id` omitted from those params) or `idio-use-receipt-params-sha256` (SHA-256 over the Go `encoding/json` governed-parameter bytes recorded in a signed use receipt; current envelope receipts omit the control-plane `approval_id` before hashing). Neither legacy lane is interchangeable with the canonical algorithm. A legacy receipt minted for the resumed approval flow before that correction is not an argument-object binding when its parameter bytes include the control-plane `approval_id`; the bridge must use the durable approval binding instead, and it must also distrust legacy resumed-approval receipts whose approval column was not populated correctly. Statements carrying `args_hash` SHOULD also carry `args_hash_alg`. Evidence carries only these digests, never argument values. An evaluator compares hashes within one algorithm lane; a missing or unknown algorithm fails closed.

## 3. Evidence kinds and required claims

All evidence statements have:

```json
{
  "type": "agentenvelope.evidenceStatement",
  "version": 1,
  "producer": {
    "actorId": "idio.legitimacy-bridge",
    "signerAddress": "0x…"
  },
  "evidenceKind": "…",
  "subject": "…",
  "claims": [
    { "name": "…", "value": … }
  ],
  "observedAt": "RFC3339 timestamp",
  "signature": {
    "alg": "secp256k1-keccak256",
    "signerAddress": "0x…",
    "value": "0x…"
  }
}
```

Claims are a name/value array, as in draft §11. Names are unique within a statement and sorted by name for deterministic construction. Every row-derived statement MUST include:

| claim | meaning |
|---|---|
| `checkpoint_id` | signed checkpoint object covering the exported chain segment |
| `checkpoint_tip_seq` | that checkpoint's signed tip sequence |
| `entity_id` | Idio entity whose chain carried the row |
| `source_chain_seq` | source row chain sequence |
| `source_entry_hash` | source row hash at that sequence |
| `source_event_type` | Idio audit event type |
| `source_producer` | organizational source of the fact, from §4 |

### 3.1 `policy.decision`

One Idio `envelope.check` row. Required claims:

| claim | value |
|---|---|
| `action` | checked action type |
| `args_hash` | digest of the exact governed argument object; when no producer-recorded or approval/receipt-provable binding exists, the row cannot form admissible v1 evidence |
| `args_hash_alg` | `ae-canonical-json-sha256`, `idio-approval-request-sha256`, or `idio-use-receipt-params-sha256` |
| `decision_code` | Idio decision code |
| `decision_outcome` | `allow`, `deny`, or `hold` |
| `policy_version_digest` | lowercase hex SHA-256 digest identifying the producer-recorded policy identity/version; when no explicit historical digest exists, the v1 compatibility digest is over the chained metadata policy identity fields and is not a complete reconstruction of historical policy semantics |
| `seat` | executing seat |

Idio rows whose stored outcome is `deny` solely because the decision code is `envelope.approval_required` normalize to `hold`; the original code remains in `decision_code`.

### 3.2 `approval.decision`

One durable human approval decision. Required claims:

| claim | value |
|---|---|
| `action` | approved action type |
| `approval_id` | durable hold/approval identifier |
| `approval_status` | `approved`, `denied`, `consumed`, `expired`, or `cancelled` as observed by the bridge |
| `approver_pairwise_id` | pairwise opaque approver identifier |
| `approver_role` | the decider's organizational role **as stamped into the chained decision row at decision time** (for example `owner`, `org_owner`, `admin`, `lead`, `member`), or `unknown` when the row predates that stamp — never a human identity and never reconstructed from export-time membership state |
| `approver_authority` | optional; the routing basis under which the decider was authorized: `org_role` (ordinary entity-role path), `cohort_staff` (instructor/TA on an active cohort), or `unit_poc` (named point-of-contact on a live unit), as stamped at decision time |
| `args_hash` | exact argument binding of the hold |
| `args_hash_alg` | binding digest algorithm |
| `decision` | `approved` or `denied` |
| `expires_at` | approval expiry/deadline, RFC3339 |
| `seat` | executing seat |
| `single_use` | boolean; Idio approval grants are single-use |

Dual-control intermediate rows (`decision=quorum_partial`) are chained source facts but are not final grants or denials. Profile v1 does not translate them into `approval.decision` evidence; only the final decision row is admissible. A deployment needing partial-quorum evidence must publish a newer profile version rather than reclassifying a partial approval as final.

Two further row classes stay in `source_rows` for chain completeness but never become evidence. `envelope.check` rows with outcome `error` are operational PDP failures, not decisions — the outcome enum has no honest representation for them. And rows carrying `dry_run: true` metadata are what-if evaluations: nothing was authorized and no grant was consumed (the Idio dry-run path judges the durable approval read-only for exactly this reason), so presenting one as a policy decision would misattribute legitimacy to an action that never happened.

Approver provenance is decision-time, not export-time. The Idio decision path stamps `approver_authority` and `approver_org_role` into the chained decision metadata when the human decides. The bridge uses only that chained stamp: rows written before the stamp existed degrade to `approver_role = "unknown"`, because a membership lookup at export time cannot reconstruct the historical role and would put a possibly-wrong fact into signed evidence. For cohort/unit-routed holds the org role is not the decision authority at all; `approver_authority` carries the routing basis.

The pairwise approver id is SHA-256 over:

```text
idio.workflow-governance/v1/approver|<entity_id>|<actor_user_id>
```

rendered lowercase hex. It is pairwise to the entity and profile, not a stable cross-context identifier.

### 3.3 `seat.revocation`

One seat lifecycle revocation transition. Required claims:

| claim | value |
|---|---|
| `revocation_state` | `revoked` |
| `revoked` | boolean `true` |
| `seat` | revoked seat |

A revocation that is chain-anchored and temporally before evaluation is terminal within the session scope.

### 3.4 `chain.checkpoint`

One signed audit-chain checkpoint. Required claims:

| claim | value |
|---|---|
| `chain_rows` | checkpoint row count |
| `checkpoint_id` | checkpoint object id |
| `key_id` | instance attestation key id |
| `purpose` | checkpoint purpose |
| `tip_hash` | signed tip hash |
| `tip_seq` | signed tip sequence |

The checkpoint object itself is Ed25519-signed by the instance attestation key using Idio's checkpoint canonical body. The bridge evidence statement is only a copy of that fact; it does not move the trust root to the bridge.

### 3.5 Provenance boundary

The chain anchors the exported audit rows and checkpoint. It does not retroactively anchor every ancillary operational table. In v1, durable approval context and use-receipt rows are read at export time to recover exact historical argument bindings; `args_hash_source` discloses which lane was used. Those ancillary rows are operational attestations, not independently chain-anchored cryptographic proof. In particular, the receipt table stores hashes and token digests rather than the full receipt JWT, so the bridge cannot re-verify the receipt signature at export time; `idio-use-receipt-params-sha256` is therefore operational provenance, not a standalone cryptographic receipt proof. Implementations and demonstrations MUST use that wording precisely rather than claiming that every input to the evidence translation is chain-anchored.

## 4. Independence and trusted producers

The executor MUST never produce the evidence that admissibility uses. Executor observations may be useful operational signals, but they are not a final basis for legitimacy under this profile.

Admissible source producers are:

| evidence kind | trusted `source_producer` |
|---|---|
| `policy.decision` | `idio.policy-engine` |
| `approval.decision` | `idio.approval-service` |
| `seat.revocation` | `idio.revocation-surface` |
| `chain.checkpoint` | `idio.attestation-service` |

Minimum independence is structural: at least one trusted, independent source for every evidence kind required by the action. This is not a numeric count of interchangeable witnesses. The separation required here is organizational/functional separation from the executor. The AgentEnvelope-format signer must additionally be the endorsed bridge actor; an executor-signed statement is rejected as `evidence.not_independent` even when its signature is well-formed.

The bridge signer address is environment-specific. It is not a new trust root: the instance attestation key cross-signs a bridge-key endorsement. The endorsement body contains:

- `type` = `idio.agentenvelope.bridgeEndorsement`
- `version` = `1`
- `profile_id` = `idio.workflow-governance`
- `profile_version` = `1`
- `bridge_actor_id` = `idio.legitimacy-bridge`
- `bridge_signer_address`
- `key_scope` = `instance`
- `endorsed_at`
- `attestation_key_id`

The endorsement signature is Ed25519 over AgentEnvelope canonical JSON of that body, base64-encoded, and carries `alg` = `Ed25519` plus the attestation `key_id`. Verifiers pin the instance attestation public key out-of-band or from the instance's published key document; the endorsement only binds the bridge format key to that existing root.

## 5. Freshness and expiry

Evaluation time is an explicit input. Wall-clock lookup inside the pure evaluator is forbidden.

Default freshness windows:

| evidence kind | TTL |
|---|---:|
| `policy.decision` | 1 hour |
| `approval.decision` | 1 hour |
| `seat.revocation` status evidence | 5 minutes |
| `chain.checkpoint` | not freshness-expired for chain verification |

Action classes may narrow these windows in their policy reference; they may not widen them without publishing a new profile version.

Expired evidence denies as `evidence.stale`. An approval whose own `expires_at` has passed denies as `approval.expired` before generic staleness is considered. A chain-anchored positive revocation transition is terminal within the session scope and does not become un-revoked because the revocation evidence ages; the five-minute bound applies when revocation/status evidence is being used as a present-status snapshot.

## 6. Conflict resolution and fail-closed rules

1. Cryptographic chain failure denies as `chain.broken` before policy evaluation.
2. Executor-produced evidence rejects as `evidence.not_independent`.
3. Evidence signed by an unendorsed or otherwise untrusted producer rejects as `evidence.untrusted_producer`. A row-derived statement must also cross-check against the exact exported source row it names (sequence, hash, event type, timestamp, entity, checkpoint coverage, and every decision field present in that row); inconsistency is untrusted evidence, not a policy conflict.
4. Higher `source_chain_seq` wins when the same fact conflicts.
5. Denial dominates approval: a trusted denial evidence object for the same seat/action/argument binding denies even if an approval exists.
6. Revocation dominates allow and approval evidence.
7. Missing required evidence denies.
8. Expired evidence denies.
9. Unknown or undigested policy versions deny as `policy.unknown_version`.
10. Every incomplete, contradictory or malformed state fails closed.

## 7. Reason-code vocabulary

The v1 reason-code registry is:

- `decision.allowed`
- `decision.denied`
- `decision.held`
- `approval.absent`
- `approval.granted`
- `approval.args_mismatch`
- `approval.expired`
- `seat.revoked`
- `evidence.stale`
- `evidence.not_independent`
- `evidence.untrusted_producer`
- `chain.broken`
- `policy.unknown_version`
- `state.suspended`
- `state.current`

A versioned profile document must not reuse one of these codes with a different meaning.

## 8. State transitions

Legitimacy state starts at `legitimate` only when all required evidence is current, independent, chain-linked as required by this profile and non-contradictory.

- `legitimate` → `suspended` on seat revocation, a trusted denial, or contradicting later evidence.
- `legitimate` → `expired` when required evidence passes its TTL or an approval passes `expires_at`.
- `suspended` is terminal within a session scope. Renewal requires fresh evidence and is a new legitimacy event/version; it is never a silent mutation of the old state.
- `expired` may be renewed only by fresh evidence; renewal creates a new state version.

The exported harness reports these states as `state.current`, `state.suspended`, or expiry through the detailed reason code (`evidence.stale` / `approval.expired`) rather than persisting mutable state. The transition rule is still part of the profile for deployments that maintain state objects.

## 9. Evaluation audit requirement

Every evaluation emits its own signed evaluation record containing at least:

- evaluator identity and signer address;
- action id and argument hash;
- evidence ids used in the decision;
- decision and detailed reason code;
- evaluation time;
- profile id and version.

The signature MUST NOT alter the deterministic decision. A verifier must reach the same decision from the same bundle, action, profile and evaluation time before any evaluation-record signature is checked.

## 10. Privacy and bundle handling

Evidence claims carry argument hashes, never argument values. Approver identity in claims is pairwise-opaque plus role only. The chained source rows are nevertheless the cryptographic preimage needed for third-party chain verification and can contain operational metadata or pseudonymous database identifiers. A bundle is therefore still an audit export: distribute it only under the same confidentiality terms as the underlying entity audit log. Public demonstration bundles must use seeded or synthetic demo data only.
