# Idio × AgentEnvelope workflow-legitimacy interop

This repository is an **independent interoperability experiment** by Colossal Capital Company. It implements a workflow-legitimacy profile concept from Matthew McPhillips's Internet-Draft [`draft-mcphillips-agentenvelope-derived-authority-01`](https://datatracker.ietf.org/doc/html/draft-mcphillips-agentenvelope-derived-authority-01) and tests whether admissibility decisions recorded as signed evidence can be reproduced by a third-party evaluator.

It is not the upstream AgentEnvelope SDK, not an official profile registry entry, and not a hosted service. The evaluation path does not call Idio, AgentEnvelope, a database, a blockchain, or any other network service.

## What is in the package

- `legitimacy-profile.md` — the experimental `idio.workflow-governance` v1 legitimacy profile;
- `src/` — a pure offline evaluator, audit-chain verifier, evidence chain-of-custody checks, and CLI;
- `test/vectors.test.js` — canonicalization checks plus the eight legitimacy vectors;
- `fixtures/` — a frozen synthetic-but-production-shaped signed evidence bundle, action inputs, and provenance notes;
- `canonicalization-vectors.json` — cross-language canonicalization vectors;
- `DEMO.md` — the narrative writeup and vector matrix.

The evidence-export bridge that originally produced the frozen fixture is deliberately outside this repository. The reproducibility property starts at the exported bundle: this package verifies and evaluates that bundle without requiring the source system or its server-side code.

## Fixture data

The fixture is **synthetic but production-shaped**. It uses the production evidence schema, hash-chain machinery, signature formats, approval-binding lanes, and revocation shape, but every entity, seat, user, approval, action, and argument is fixture data. It is not a capture of a live customer action and contains no real user, customer, account, email, or production-secret data.

The fixture contains public verification material: an ephemeral instance attestation public key, a bridge signer address, signatures, chain hashes, and pairwise/pseudonymous synthetic identifiers. The corresponding fixture-generation private keys were generated in memory and were never written to the fixture or repository. Fixed keys appearing in `test/vectors.test.js` are test-only seeds used to construct negative vectors; they are not instance secrets.

Real evidence bundles of this shape should still be treated as confidential audit exports because chained source rows can contain operational metadata. This particular bundle was constructed for publication.

## Run it

Requirements: Node.js 20 or newer and npm. There are no other local service requirements.

```bash
git clone https://github.com/Colossal-Capital-Co/idio-agentenvelope-interop.git
cd idio-agentenvelope-interop
npm ci
npm test
```

After the repository is cloned, `npm ci` is the only step that uses the network; it installs the exact lockfile dependencies from npm. After dependencies are installed, the single evaluation command is:

```bash
npm test
```

A successful run prints:

```text
PASS canonicalization vectors (4 AgentEnvelope + 2 audit-metadata)
PASS fixture audit-chain anchor verification
PASS case 1: allowed action, complete evidence -> allowed/decision.allowed
PASS case 2: held action, approval evidence withheld -> denied/approval.absent
PASS case 3: held action with exact argument-bound approval -> allowed/approval.granted
PASS reproducibility: bit-identical decision for repeated evaluation
PASS attestation-key pinning: correct pin verifies, wrong or inconsistent key denies
PASS case 3a: synthetic control: chained hold id matches the approval evidence id -> allowed/approval.granted
PASS case 3b: valid approval for a different durable hold must not substitute -> denied/approval.absent
PASS case 4: same approval, action argument hash mutated -> denied/approval.args_mismatch
PASS case 5: seat revoked after issuance -> denied/seat.revoked
PASS case 6: required evidence beyond TTL -> denied/evidence.stale
PASS case 6a: approval expiry precedes generic staleness -> denied/approval.expired
PASS case 7: executor-produced evidence substituted -> denied/evidence.not_independent
PASS case 8: one exported row byte-flipped -> denied/chain.broken
PASS case 8a: legacy delimiter ambiguity in a pre-metadata field -> denied/chain.broken
PASS redaction: evidence carries hashes and pairwise approver ids only
PASS evaluation audit record signature verification
ALL 8 LEGITIMACY VECTORS PASSED
```

The test exits non-zero if any vector fails. It also repeats the positive held-action evaluation and compares canonical decision JSON byte-for-byte, demonstrating reproducibility for the same bundle, action, profile, and explicit evaluation time.

### Evaluate one action with the CLI

The bundled actions file carries two named actions. This evaluates the approved held transfer before the later revocation:

```bash
node src/cli.js \
  fixtures/demo-evidence-bundle.json \
  fixtures/demo-actions.json \
  2026-12-01T15:07:00Z \
  held_transfer
```

The output is one canonical JSON object whose load-bearing fields include:

```json
{"decision":"allowed","reasonCode":"approval.granted","stateCode":"state.current"}
```

The object contains additional deterministic fields. The CLI exits `0` for `allowed` and `1` for `denied`. For a single-action input file rather than the keyed demo file, omit the final action-key argument.

The demo bundles the ephemeral attestation public key so it is self-contained. That proves internal cryptographic consistency, not authentication of a real instance. For a production-shaped verification posture, pin the expected instance key explicitly with `--attestation-key-id` or `--attestation-key-x`; a wrong pin fails closed as `chain.broken`.

## What verification includes

Evaluation is not just signature verification. In order it checks:

1. the Ed25519-signed checkpoint(s) against the bundle's attestation key material;
2. the exported audit hash chain from genesis or a signed anchor to the signed head checkpoint;
3. the bridge-key endorsement under the instance attestation key;
4. every evidence statement's canonical content id and secp256k1 signature using the unmodified upstream SDK;
5. executor non-independence;
6. row linkage: each row-derived statement must match the exact chained row it claims to translate;
7. source producer, freshness, approval binding, denial, and revocation rules in `legitimacy-profile.md`.

This ordering is why a compromised format key cannot mint useful false chain-anchored evidence: the row/checkpoint linkage still fails. It is also why a production verifier must treat the instance attestation public key as the actual trust root rather than trusting a key merely because it is present in a bundle.

## Offline behavior

`evaluateLegitimacy` is pure and stateless: same action, same bundle, same profile, same explicit evaluation time means the same decision object. It performs no wall-clock lookup, network request, database query, or mutable-state access. Evaluation time is an input, not an ambient dependency.

## Upstream SDK attribution and dependency pins

The AgentEnvelope cryptographic primitives come from the upstream [`agent-envelope-sdk`](https://www.npmjs.com/package/agent-envelope-sdk) npm package by Matthew McPhillips / BlackBox Engineering. This repository does **not** vendor or modify that SDK. It is an exact npm dependency, pinned in both `package.json` and `package-lock.json`.

| package | version | license | role |
|---|---:|---|---|
| `agent-envelope-sdk` | 1.4.9 | Apache-2.0 | canonical JSON, content hashing, Keccak-256, secp256k1 verification/address recovery, test-only signing |
| `@noble/curves` | 1.9.7 | MIT | Ed25519 checkpoint verification; SDK cryptographic dependency surface |
| `@noble/hashes` | 1.8.0 | MIT | hashes underneath the SDK/noble primitives |

Profile evaluation logic intentionally lives in this repository rather than in the SDK: legitimacy profiles are deployment-specific in the AgentEnvelope model. Node's built-in `crypto` supplies SHA-256 for the independent audit-chain replay.

## Current fidelity limits

These limits are deliberate and part of the experiment rather than caveats hidden from the evaluator:

- Some historical operational rows do not contain an argument hash or approval id. Evidence export can use only durable approval context, signed-use-receipt parameter hashes, or explicitly recorded metadata. If no exact binding exists, evaluation fails closed.
- Chained audit rows and checkpoints are cryptographically anchored. Durable approval context and use-receipt rows used to recover historical argument bindings are operational database evidence read at export time; they are not retroactively chain-anchored. The `args_hash_source` claim discloses which lane was used.
- A stored receipt hash is not necessarily a full cryptographic receipt proof when the complete receipt token was not retained. The profile documents that boundary explicitly.
- `policy_version_digest` identifies producer-recorded policy identity/version material; it does not prove the policy was wise, complete, or correctly authored.
- Direct allows without receipts or recorded argument hashes cannot satisfy the strict profile. That is a real evidence gap, not something the harness repairs after the fact.
- Approval-context correlation can be ambiguous when rows do not name their approval. The export path must not guess; this fixture is constructed so the correlation is unambiguous.
- Offline evaluation is deterministic and stateless. It cannot serialize single-use consumption across independent evaluations.
- Chain verification requires contiguous source rows. A v1 bundle may carry a contiguous verification superset even when evidence selection is narrower.
- The legacy audit-chain preimage joins fields with `|` without escaping. Because that is not injective when pre-metadata fields contain the delimiter, the evaluator refuses such rows as `chain.broken` rather than presenting them as proof.

## Files

```text
legitimacy-profile.md           profile contract
canonicalization-vectors.json   cross-language canonicalization vectors
src/audit-chain.js              audit chain + checkpoint verifier
src/evidence.js                 endorsement/evidence/row-linkage verification
src/evaluate.js                 pure evaluateLegitimacy + signed evaluation record
src/profile.js                  machine-readable v1 profile constants
src/cli.js                      one-action canonical JSON evaluator
test/vectors.test.js            canonicalization + all 8 legitimacy vectors
fixtures/                       frozen synthetic demo bundle + provenance
DEMO.md                         narrative demonstration and vector matrix
```

## License

Copyright 2026 Colossal Capital Company. Licensed under [Apache-2.0](LICENSE). The upstream `agent-envelope-sdk` dependency is also Apache-2.0 and remains governed by its own license and notices.
