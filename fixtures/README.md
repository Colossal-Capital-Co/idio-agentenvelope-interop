# Frozen demo fixture provenance

`demo-evidence-bundle.json` and `demo-actions.json` are the frozen demonstration package for the `idio.workflow-governance` v1 profile. They contain synthetic fixture identities and argument hashes only — no customer, production-user, or real account data.

## What the fixture contains

The chained source rows record this synthetic sequence for `cc_agentenvelope_demo_fixture`:

1. a direct allow for a low-risk `read` action;
2. a `transfer` decision held as `envelope.approval_required`;
3. a human `approval.decision` approving that exact durable hold;
4. the subsequent allowed `transfer` decision;
5. a later `seat.revoke` transition;
6. a signed checkpoint at chain tip 5 (the checkpoint itself is represented as `chain.checkpoint` evidence, not as a `pdp_audit_events` row).

The approval row stored the original argument object in the durable approval context. The bridge hashed it and emitted only its digest. The chained rows mirror the corrected production path: hold and final-allow `envelope.check` rows chain the minted/consumed durable approval id in metadata, and the decision row chains the decision-time `approver_authority`/`approver_org_role` stamp the evidence claims are derived from. The direct allow exercises the production-shaped use-receipt join: its audit row has no future metadata field, so the exact binding comes from the signed use receipt's parameter hash. The held rows exercise the durable approval binding path (`args_hash_source=approval.binding`). A second legacy production-shaped receipt for the resumed transfer hashes parameters that include the control-plane `approval_id`; the fixture therefore also proves that the bridge does not mistake that receipt hash for the governed argument-object hash and instead uses the durable approval binding. Argument plaintext is not present in the evidence statements.

The later revocation is intentional: positive vectors evaluate before it, and the revocation vector evaluates after it.

## How it was generated

Generation used the Idio evidence-export integration harness against a real migrated, disposable PostgreSQL database. The harness inserted the synthetic approval row, chained audit rows and use receipt; recomputed and stored the real audit-chain links; signed a checkpoint with an ephemeral Ed25519 attestation key; then called the same read-only export bridge shape exposed by the source service.

Approximate generation environment on 2026-12-16:

- PostgreSQL 18.3 (local throwaway database)
- Go 1.27.4 darwin/amd64
- Node 20.19.5 / npm 10.8.2 for evaluation

The Ed25519 attestation private key and secp256k1 bridge private key were generated in memory for the fixture run and were not written to the fixture or repository. Their public/address material is inside the bundle because that is required for offline verification. The executor/evaluator seeds used only inside the test harness are fixed test seeds and are not instance secrets.

The checked-in files are frozen. Regeneration requires the source-system integration harness, which is intentionally outside this reproducibility repository; regeneration is for provenance review or future fixture versions, not part of normal tests.

## Fixture digests

SHA-256 of the checked-in files at the time this provenance note was written:

```text
e0b54a1b5d38517eca4629efa32ecff2546c0be227667db54755c9cadfb2f119  demo-evidence-bundle.json
356ee13d2e1d2b1f1189e9d8a2d4ac7bedeeba258397493af7d57d209c656390  demo-actions.json
```

If either file is regenerated or edited, update these digests in the same commit.

## What is sensitive

Evidence claims contain hashes and a pairwise approver id rather than argument values or the approver's database id. The chained source rows are still audit-export preimages and include pseudonymous seat/entity identifiers and operational metadata. Treat real exports as confidential audit material. This fixture's identifiers are synthetic and safe to publish.
