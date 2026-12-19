import { seedAddress, signAction } from 'agent-envelope-sdk';
import { verifyChainAnchor } from './audit-chain.js';
import { claimsObject, selectTrustedAttestationKeys, validateEvidenceChainLinkage, validateEvidenceTrust } from './evidence.js';

function parseTime(value) {
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  return ms;
}

function evidenceSeq(evidence) {
  const claims = claimsObject(evidence);
  const seq = Number(claims.source_chain_seq);
  return Number.isSafeInteger(seq) ? seq : -1;
}

function sortEvidenceIds(evidence) {
  return [...evidence]
    .sort((a, b) => (evidenceSeq(a) - evidenceSeq(b)) || String(a.evidenceId).localeCompare(String(b.evidenceId)))
    .map((item) => item.evidenceId);
}

function result({ decision, decisionCode, state, stateCode, reasonCode, checkedAt, evidenceIds = [], policyVersionDigest = '', approvalRequired = false }) {
  return {
    decision,
    decisionCode,
    state,
    stateCode,
    reasonCode,
    checkedAt,
    evidenceIds,
    policyVersionDigest,
    approvalRequired,
  };
}

function deny(reasonCode, checkedAt, evidenceIds = [], extra = {}) {
  return result({
    decision: 'denied',
    decisionCode: extra.decisionCode ?? 'decision.denied',
    // Profile §8: the stateless harness reports only current/suspended
    // states; expiry is conveyed through the detailed reason code
    // (evidence.stale / approval.expired), never as a third state value
    // the closed vocabulary cannot name in stateCode.
    state: 'suspended',
    stateCode: 'state.suspended',
    reasonCode,
    checkedAt,
    evidenceIds,
    policyVersionDigest: extra.policyVersionDigest ?? '',
    approvalRequired: extra.approvalRequired ?? false,
  });
}

function claimString(evidence, name) {
  const value = claimsObject(evidence)[name];
  return typeof value === 'string' ? value : '';
}

function sameActionSurface(evidence, action) {
  const claims = claimsObject(evidence);
  return claims.seat === action.seat && claims.action === action.action;
}

function actionArgsHashAlg(action) {
  return action.args_hash_alg ?? action.argsHashAlg;
}

function sameArgumentBinding(evidence, action) {
  if (!sameActionSurface(evidence, action)) return false;
  const claims = claimsObject(evidence);
  return claims.args_hash === action.args_hash
    && claims.args_hash_alg === actionArgsHashAlg(action);
}

function observedBeforeOrAt(evidence, nowMs) {
  const observed = parseTime(evidence.observedAt);
  return observed !== null && observed <= nowMs;
}

function ageSeconds(evidence, nowMs) {
  const observed = parseTime(evidence.observedAt);
  if (observed === null) return Number.POSITIVE_INFINITY;
  return Math.floor((nowMs - observed) / 1000);
}

function latestByChainSeq(items) {
  return [...items].sort((a, b) => evidenceSeq(a) - evidenceSeq(b)).at(-1) ?? null;
}

function anyExpiredByTtl(items, ttlSeconds, nowMs) {
  return items.some((item) => ageSeconds(item, nowMs) > ttlSeconds);
}

function parseExpiry(evidence) {
  const expiresAt = claimString(evidence, 'expires_at');
  return expiresAt ? parseTime(expiresAt) : null;
}

// evaluateLegitimacy is deliberately pure and offline: same action, same
// bundle, same profile, same explicit evaluation time => byte-identical
// decision object. It performs no wall-clock, network or mutable-state lookup.
export function evaluateLegitimacy(action, evidenceBundle, profile, now, trust = {}) {
  const nowMs = typeof now === 'number' ? now : parseTime(now);
  if (!Number.isFinite(nowMs)) throw new Error('evaluation time is invalid');
  const checkedAt = new Date(nowMs).toISOString();

  const attestationKeys = selectTrustedAttestationKeys(evidenceBundle, trust);
  const chain = verifyChainAnchor(evidenceBundle, attestationKeys);
  if (!chain.ok) {
    return deny('chain.broken', checkedAt, [], { decisionCode: 'decision.denied' });
  }

  const evidenceTrust = validateEvidenceTrust(evidenceBundle, action, attestationKeys);
  if (!evidenceTrust.ok) {
    return deny(evidenceTrust.reasonCode, checkedAt, evidenceTrust.evidenceId ? [evidenceTrust.evidenceId] : []);
  }
  const linkage = validateEvidenceChainLinkage(evidenceBundle);
  if (!linkage.ok) {
    return deny(linkage.reasonCode, checkedAt, linkage.evidenceId ? [linkage.evidenceId] : []);
  }

  const expectedProducers = profile.trustedSourceProducers ?? {};
  const relevant = (evidenceBundle.evidence ?? []).filter((statement) => observedBeforeOrAt(statement, nowMs));
  const policyAll = relevant.filter((statement) => statement.evidenceKind === 'policy.decision');
  const approvalsAll = relevant.filter((statement) => statement.evidenceKind === 'approval.decision');
  const revocations = relevant.filter((statement) => statement.evidenceKind === 'seat.revocation'
    && claimsObject(statement).seat === action.seat
    && claimsObject(statement).revoked === true);

  for (const group of [policyAll, approvalsAll, revocations]) {
    for (const statement of group) {
      const producer = claimString(statement, 'source_producer');
      if (expectedProducers[statement.evidenceKind] && producer !== expectedProducers[statement.evidenceKind]) {
        return deny('evidence.untrusted_producer', checkedAt, [statement.evidenceId]);
      }
    }
  }

  if (revocations.length > 0) {
    return deny('seat.revoked', checkedAt, sortEvidenceIds(revocations));
  }

  const policyRelated = policyAll.filter((statement) => sameActionSurface(statement, action));
  const policyExact = policyRelated.filter((statement) => sameArgumentBinding(statement, action));
  const approvalsRelated = approvalsAll.filter((statement) => sameActionSurface(statement, action));
  const approvalsExact = approvalsRelated.filter((statement) => sameArgumentBinding(statement, action));

  if (policyExact.length === 0) {
    if ((policyRelated.length > 0 || approvalsRelated.length > 0)
      && (claimString(policyRelated[0] ?? approvalsRelated[0], 'args_hash') !== action.args_hash
        || claimString(policyRelated[0] ?? approvalsRelated[0], 'args_hash_alg') !== actionArgsHashAlg(action))) {
      return deny('approval.args_mismatch', checkedAt, sortEvidenceIds([...policyRelated, ...approvalsRelated]));
    }
    return deny('policy.unknown_version', checkedAt, []);
  }

  const digest = claimString(latestByChainSeq(policyExact), 'policy_version_digest');
  if (!/^[0-9a-f]{64}$/.test(digest)) {
    return deny('policy.unknown_version', checkedAt, sortEvidenceIds(policyExact));
  }
  if (policyExact.some((statement) => claimString(statement, 'policy_version_digest') !== digest)) {
    return deny('policy.unknown_version', checkedAt, sortEvidenceIds(policyExact), { policyVersionDigest: digest });
  }
  const approvalRequired = policyExact.some((statement) => claimString(statement, 'decision_outcome') === 'hold');
  const heldApprovalIds = new Set(policyExact
    .filter((statement) => claimString(statement, 'decision_outcome') === 'hold')
    .map((statement) => claimString(statement, 'approval_id'))
    .filter(Boolean));
  // When the chained hold names its durable approval id, the offline
  // evaluator must not substitute a different approval that merely happens
  // to carry the same seat/action/argument binding. Legacy rows without an
  // id fall back to exact-binding correlation only.
  const correlatedApprovalsExact = heldApprovalIds.size > 0
    ? approvalsExact.filter((statement) => heldApprovalIds.has(claimString(statement, 'approval_id')))
    : approvalsExact;
  let approvalGranted = false;
  let approvalEvidenceIds = [];
  if (approvalRequired) {
    if (correlatedApprovalsExact.length === 0) {
      // approval.args_mismatch means the approval system did bind a grant
      // for this seat/action but not to these arguments. An exact-args
      // approval whose id is not the one the chained hold names is not
      // evidence for this hold at all — the reason is absence, not an
      // argument mismatch.
      if (approvalsExact.length === 0 && approvalsRelated.length > 0) {
        return deny('approval.args_mismatch', checkedAt, sortEvidenceIds(approvalsRelated), {
          policyVersionDigest: digest,
          approvalRequired,
        });
      }
      return deny('approval.absent', checkedAt, sortEvidenceIds([...policyExact, ...approvalsExact]), {
        policyVersionDigest: digest,
        approvalRequired,
      });
    }
    const denial = correlatedApprovalsExact.find((statement) => claimString(statement, 'decision') === 'denied'
      || claimString(statement, 'approval_status') === 'denied');
    if (denial) {
      return deny('decision.denied', checkedAt, sortEvidenceIds([...policyExact, denial]), {
        policyVersionDigest: digest,
        approvalRequired,
      });
    }
    const approved = correlatedApprovalsExact.filter((statement) => {
      const decision = claimString(statement, 'decision');
      const status = claimString(statement, 'approval_status');
      return decision === 'approved' || status === 'approved' || status === 'consumed';
    });
    if (approved.length === 0) {
      return deny('approval.absent', checkedAt, sortEvidenceIds([...policyExact, ...correlatedApprovalsExact]), {
        policyVersionDigest: digest,
        approvalRequired,
      });
    }
    const expired = approved.find((statement) => {
      const expiry = parseExpiry(statement);
      return expiry !== null && expiry <= nowMs;
    });
    if (expired) {
      return deny('approval.expired', checkedAt, sortEvidenceIds([...policyExact, expired]), {
        policyVersionDigest: digest,
        approvalRequired,
      });
    }
    if (anyExpiredByTtl(approved, profile.ttlSeconds.approvalDecision, nowMs)) {
      return deny('evidence.stale', checkedAt, sortEvidenceIds([...policyExact, ...approved]), {
        policyVersionDigest: digest,
        approvalRequired,
      });
    }
    approvalGranted = true;
    approvalEvidenceIds = approved;
  }

  // Approval expiry is deliberately considered before the generic
  // evidence TTL (profile §5). The check above has already run for held
  // actions; direct allows reach the same generic freshness rule here.
  if (anyExpiredByTtl(policyExact, profile.ttlSeconds.policyDecision, nowMs)) {
    return deny('evidence.stale', checkedAt, sortEvidenceIds(policyExact), { policyVersionDigest: digest });
  }

  const latestPolicy = latestByChainSeq(policyExact);
  const outcome = claimString(latestPolicy, 'decision_outcome');
  if (outcome === 'deny') {
    return deny('decision.denied', checkedAt, sortEvidenceIds([...policyExact, ...approvalEvidenceIds]), {
      policyVersionDigest: digest,
      approvalRequired,
    });
  }
  if (outcome !== 'allow') {
    return deny('decision.held', checkedAt, sortEvidenceIds([...policyExact, ...approvalEvidenceIds]), {
      decisionCode: 'decision.held',
      policyVersionDigest: digest,
      approvalRequired,
    });
  }

  const checkpointEvidence = relevant.filter((statement) => statement.evidenceKind === 'chain.checkpoint');
  const evidenceIds = sortEvidenceIds([...checkpointEvidence, ...policyExact, ...approvalEvidenceIds]);
  return result({
    decision: 'allowed',
    decisionCode: 'decision.allowed',
    state: 'current',
    stateCode: 'state.current',
    reasonCode: approvalGranted ? 'approval.granted' : 'decision.allowed',
    checkedAt,
    evidenceIds,
    policyVersionDigest: digest,
    approvalRequired,
  });
}

// signEvaluationRecord satisfies the profile's audit requirement without
// making the decision depend on the evaluator key. The unsigned decision is
// already reproducible; this record is evidence that an evaluator emitted it.
export function signEvaluationRecord(decision, action, profile, evaluatorSeed) {
  const evaluatorAddress = seedAddress(evaluatorSeed);
  const body = {
    type: 'idio.workflowGovernance.evaluation',
    version: 1,
    profile_id: profile.id,
    profile_version: profile.version,
    evaluator: {
      actorId: 'idio.offline-evaluator',
      signerAddress: evaluatorAddress,
    },
    action_id: action.action_id ?? action.actionId ?? '',
    action: action.action,
    seat: action.seat,
    args_hash: action.args_hash,
    args_hash_alg: action.args_hash_alg,
    decision,
    evidence_ids: decision.evidenceIds,
    evaluated_at: decision.checkedAt,
  };
  return {
    ...body,
    signature: {
      alg: 'secp256k1-keccak256',
      signerAddress: evaluatorAddress,
      value: signAction(evaluatorSeed, body),
    },
  };
}
