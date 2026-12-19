# Demo: reproducing Idio workflow legitimacy offline with AgentEnvelope evidence

This is the short writeup intended to accompany the frozen bundle and profile.

## Claim being demonstrated

A decision made inside Idio's workflow-governance plane can be reproduced offline by independent JavaScript code using AgentEnvelope evidence statements, without calling Idio, trusting the executor, or porting Idio's PDP.

The demonstration is narrower and stronger than "the logs look similar": the evaluator verifies the audit hash chain and checkpoint, verifies the bridge-key endorsement and evidence signatures, cross-checks each evidence statement against the exact chained source row, and only then applies the `idio.workflow-governance` v1 legitimacy profile.

## Package contents

```text
legitimacy-profile.md                 the profile a third party evaluates against
fixtures/demo-evidence-bundle.json    frozen signed evidence + chained source rows
fixtures/demo-actions.json            direct/held action inputs and evaluation times
src/                                  offline evaluator
test/vectors.test.js                  executable demonstration
```

Everything in the fixture is synthetic. No customer or production-user data is present. See `fixtures/README.md` for generation provenance and file hashes.

## Reproduce

```bash
npm ci
npm test
```

Expected tail:

```text
PASS case 7: executor-produced evidence substituted -> denied/evidence.not_independent
PASS case 8: one exported row byte-flipped -> denied/chain.broken
PASS case 8a: legacy delimiter ambiguity in a pre-metadata field -> denied/chain.broken
PASS redaction: evidence carries hashes and pairwise approver ids only
PASS evaluation audit record signature verification
ALL 8 LEGITIMACY VECTORS PASSED
```

For the single positive case:

```bash
node src/cli.js \
  fixtures/demo-evidence-bundle.json \
  fixtures/demo-actions.json \
  2026-12-01T15:07:00Z \
  held_transfer
```

Pinning the instance attestation key out-of-band (the production posture) is one extra flag — a correct pin allows, a wrong pin denies with `chain.broken`:

```bash
KID=$(node -e 'console.log(require("./fixtures/demo-evidence-bundle.json").attestation_keys[0].kid)')
node src/cli.js fixtures/demo-evidence-bundle.json fixtures/demo-actions.json \
  2026-12-01T15:07:00Z held_transfer --attestation-key-id "$KID"     # allowed
node src/cli.js fixtures/demo-evidence-bundle.json fixtures/demo-actions.json \
  2026-12-01T15:07:00Z held_transfer --attestation-key-id wrong-key  # denied / chain.broken
```

The process exits `0` and emits canonical JSON whose key fields are:

```json
{
  "decision": "allowed",
  "decisionCode": "decision.allowed",
  "reasonCode": "approval.granted",
  "state": "current",
  "stateCode": "state.current",
  "approvalRequired": true
}
```

## What the recorded sequence was

The fixture records a synthetic governed agent in this order:

1. a direct low-risk `read` allow;
2. a `transfer` hold (`envelope.approval_required`);
3. an owner approval of the exact durable hold;
4. the subsequent allowed `transfer`;
5. a later seat revocation;
6. checkpoint coverage through chain sequence 5.

The direct allow's exact argument binding is recovered through the signed use-receipt parameter hash. The held transfer's exact argument binding is recovered from the durable approval context. The fixture also includes the legacy production-shaped resumed-approval receipt whose parameter hash contains the control-plane `approval_id`; the bridge correctly refuses to treat that as the governed argument-object hash. Neither lane exposes argument plaintext in evidence.

## Vector results

| # | Demonstration | Required result | Observed |
|---|---|---|---|
| 1 | complete direct-allow evidence | allowed / `decision.allowed` / `state.current` | pass |
| 2 | approval evidence withheld | denied / `approval.absent` | pass |
| 3 | approval bound to exact arguments | allowed / `approval.granted` | pass |
| 3a | synthetic control: chained hold id matches approval evidence | allowed / `approval.granted` | pass |
| 3b | validly-signed approval for a *different* durable hold | denied / `approval.absent` | pass |
| 4 | same approval, mutated argument hash | denied / `approval.args_mismatch` | pass |
| 5 | seat revoked after issuance | denied / `seat.revoked` | pass |
| 6 | evidence evaluated beyond TTL | denied / `evidence.stale` | pass |
| 6a | approval expiry precedes generic staleness | denied / `approval.expired` | pass |
| 7 | executor-produced evidence substituted | denied / `evidence.not_independent` | pass |
| 8 | one exported row byte-flipped | denied / `chain.broken` | pass |
| 8a | legacy `|` delimiter inside a pre-metadata chain field | denied / `chain.broken` | pass |
| — | correct attestation-key pin / wrong pin / inconsistent key material | allowed / denied `chain.broken` / denied `chain.broken` | pass |

Cases 4 and 7 are the important interop properties:

- **Case 4 — argument-bound admissibility.** The approval is genuine and correctly signed, but the action being evaluated no longer has the argument hash it was bound to. It does not authorize the mutated action.
- **Case 7 — executor non-self-authorization.** The substituted statement is well-formed secp256k1 evidence. It still fails because the executor is not an independent producer under the profile. Format validity is not legitimacy.
- **Case 3b — no cross-hold substitution.** Because the frozen fixture's keys are deliberately never written down, this vector mints a complete synthetic bundle in-test — real chain, checkpoint, endorsement and evidence signatures under test-controlled keys, nothing mocked. The approval presented is genuine and validly signed for the same seat, action and arguments, but it belongs to a *different* durable hold than the one the chained row names. It does not authorize this hold. The control vector 3a proves the same bundle shape allows when the ids match, so the denial is attributable to the correlation rule itself.

The byte-flip case is intentionally crude. It proves the evaluator is not merely trusting the bridge's normalized claims: one changed character in the exported audit preimage breaks the chain before policy evaluation begins.

## Trust shape

Idio does not move its trust root onto secp256k1. The shape is:

```text
instance Ed25519 attestation key
  └─ signs audit-chain checkpoint
  └─ signs bridge-key endorsement
       └─ environment secp256k1 bridge key signs AgentEnvelope evidence statements
            └─ each statement names exact source chain_seq + entry_hash + checkpoint
```

The bridge key is therefore only a format-production key. A false statement still has to survive source-row linkage and checkpoint verification. The evaluator treats the instance attestation key as the root. The demo bundles that public key so it is self-contained; a production verifier with a stricter trust model should pin it with the CLI's `--attestation-key-id` or `--attestation-key-x` option after comparing it with the instance's published key document out-of-band.

One boundary matters: the audit rows and checkpoint are chain-anchored; the durable approval context and use-receipt rows used to recover historical argument bindings are operational database evidence read at export time (the full receipt JWT is not stored, so the bridge cannot re-verify receipt signatures); `args_hash_source` names that lane. This demo does not claim those ancillary rows are retroactively chain-anchored — it demonstrates the strongest export possible from the production schema without the bridge itself changing the hot path. Separately, the implementation review corrected the pre-existing envelope-consumption bug so production now enforces the exact argument binding the approval rows already recorded.

## What this does not prove

- It does not prove the policy was correct or complete. It proves the recorded decision is reproducible from evidence.
- It does not prove this button-press was performed by an uninterested party. The credible next step is for a third party to run the same package unchanged.
- It does not prove every historical production row can satisfy the strict profile. Older direct allows without receipts or recorded argument hashes fail closed; the bridge exposes that honestly rather than inventing evidence.
- It does not depend on AgentEnvelope adoption beyond this experiment. The evidence export and offline reproduction artifacts remain useful independently.

## Files to read first

1. `legitimacy-profile.md` — the actual contract.
2. `src/evaluate.js` — pure `evaluateLegitimacy`.
3. `src/audit-chain.js` — independent Idio chain replay and checkpoint verification.
4. `src/evidence.js` — endorsement, signature and row-linkage checks.
5. `test/vectors.test.js` — the executable demonstration.
