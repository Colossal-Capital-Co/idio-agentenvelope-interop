import { readFile } from 'node:fs/promises';
import { canonicalJSON } from 'agent-envelope-sdk';
import { evaluateLegitimacy } from './evaluate.js';
import { workflowGovernanceProfile } from './profile.js';

function usage() {
  console.error('usage: node src/cli.js <evidence-bundle.json> <action.json> <evaluation-time-rfc3339> [action-key] [--attestation-key-id KID] [--attestation-key-x BASE64URL-X]');
  process.exit(2);
}

const [bundlePath, actionPath, now, ...rest] = process.argv.slice(2);
if (!bundlePath || !actionPath || !now) usage();

let actionKey;
const trustedAttestationKeyIds = [];
const trustedAttestationPublicKeys = [];
for (let i = 0; i < rest.length; i += 1) {
  const arg = rest[i];
  if (arg === '--attestation-key-id') {
    if (!rest[i + 1]) usage();
    trustedAttestationKeyIds.push(rest[i + 1]);
    i += 1;
  } else if (arg === '--attestation-key-x' || arg === '--attestation-key') {
    if (!rest[i + 1]) usage();
    trustedAttestationPublicKeys.push(rest[i + 1]);
    i += 1;
  } else if (actionKey === undefined) {
    actionKey = arg;
  } else {
    usage();
  }
}

const [bundleRaw, actionRaw] = await Promise.all([readFile(bundlePath, 'utf8'), readFile(actionPath, 'utf8')]);
const bundle = JSON.parse(bundleRaw);
const actionPayload = JSON.parse(actionRaw);
const action = actionKey ? actionPayload[actionKey] : actionPayload;
if (!action || typeof action !== 'object') {
  console.error(`action key ${actionKey} not present in ${actionPath}`);
  process.exit(2);
}
const trust = {};
if (trustedAttestationKeyIds.length > 0) trust.trustedAttestationKeyIds = trustedAttestationKeyIds;
if (trustedAttestationPublicKeys.length > 0) trust.trustedAttestationPublicKeys = trustedAttestationPublicKeys;
const decision = evaluateLegitimacy(action, bundle, workflowGovernanceProfile, now, trust);
process.stdout.write(`${canonicalJSON(decision)}\n`);
process.exit(decision.decision === 'allowed' ? 0 : 1);
