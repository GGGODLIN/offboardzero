import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type {
  AauthProbeObservation,
  ExternalKeySpec,
  InvoiceSnapshot,
  RedactedJwtSummary,
  RunReceipt,
  SettlementDecisionCode,
  SettlementDecisionReceipt,
  TxChainStatus,
  TxReceipt,
  TxStepName,
  VerifyConcordiumResult,
} from '@/core';

const VALID_TX_STEPS = new Set<TxStepName>([
  'CIS8_REGISTER',
  'CIS8004_REGISTER',
  'CIS8_REVOKE',
  'CIS8004_REVOKE',
  'CIS8004_TRANSFER',
  'CIS8004_SET_WALLET',
  'X402_SPONSORED_SETTLEMENT',
]);
const VALID_TX_CHAIN_STATUS = new Set<TxChainStatus>(['submitted', 'finalized', 'rejected', 'timeout_unknown']);
const VALID_EXECUTION_OUTCOMES = new Set<TxReceipt['executionOutcome']>(['success', 'failed', 'unknown']);
const VALID_PROBES = new Set<AauthProbeObservation['probe']>([
  'same_jwt_whoami',
  'direct_chain_verify',
  'fresh_reenroll_post_cache',
]);
const VALID_PHASES = new Set<AauthProbeObservation['phase']>(['pre_revoke', 'post_revoke', 'post_cache_window']);
const VALID_VERDICTS = new Set<AauthProbeObservation['verdict']>(['accepted', 'refused', 'not_confirmed', 'rate_limited']);
const VALID_DECISIONS = new Set<SettlementDecisionCode>([
  'SETTLED_FINALIZED',
  'BLOCKED_KILL_LIST',
  'HALTED_OWNER_CHANGED',
  'HALTED_EPOCH_CHANGED',
  'HALTED_WALLET_CLEARED',
  'HALTED_WALLET_MISMATCH',
  'HALTED_BADGE_INACTIVE',
  'BLOCKED_MEMO_FORBIDDEN',
  'BLOCKED_PAYLOAD_MISMATCH',
  'BLOCKED_CHAIN_UNCONFIRMED',
  'PENDING_RECONCILE',
]);
const VALID_TX_SOURCES = new Set<TxReceipt['source']>(['concordium_grpc', 'x402_facilitator']);
const VALID_ENFORCEMENT_POINTS = new Set<SettlementDecisionReceipt['enforcementPoint']>(['sponsored_settlement_gate']);
const VALID_REFUSED_REASONS = new Set([
  'malformed_token',
  'malformed_claim',
  'network_mismatch',
  'contract_mismatch',
  'missing_cnf',
  'badge_not_found',
  'badge_not_active',
  'owner_mismatch',
  'key_not_bound',
  'key_binding_revoked',
  'key_owner_mismatch',
  'badge_key_mismatch',
  'namespace_not_allowed',
  'unsupported_key_type',
]);
const VALID_NOT_CONFIRMED_REASONS = new Set(['chain_unavailable', 'chain_error', 'node_network_mismatch']);
const VALID_INVOICE_STATUSES = new Set<NonNullable<InvoiceSnapshot['status']>>([
  'open',
  'halted',
  'reassigned',
  'settled',
  'pending_reconcile',
]);

function isObj(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function reqStr(v: unknown, field: string): string {
  if (typeof v !== 'string' || v.length === 0) {
    throw new Error(`Invalid receipt: "${field}" must be a non-empty string.`);
  }
  return v;
}

function reqEnum<T extends string>(v: unknown, allowed: Set<T>, field: string): T {
  const s = reqStr(v, field);
  if (!allowed.has(s as T)) {
    throw new Error(`Invalid receipt: "${field}" has unrecognized value "${s}".`);
  }
  return s as T;
}

function optStr(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function nullableStr(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

function nullableNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function reqBool(v: unknown, field: string): boolean {
  if (typeof v !== 'boolean') {
    throw new Error(`Invalid receipt: "${field}" must be boolean.`);
  }
  return v;
}

function projectTxReceipt(raw: unknown, label: string): TxReceipt {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  return {
    runId: reqStr(raw.runId, `${label}.runId`),
    step: reqEnum(raw.step, VALID_TX_STEPS, `${label}.step`),
    source: reqEnum(raw.source, VALID_TX_SOURCES, `${label}.source`),
    networkGenesis: reqStr(raw.networkGenesis, `${label}.networkGenesis`),
    rpcEndpoint: reqStr(raw.rpcEndpoint, `${label}.rpcEndpoint`),
    sender: reqStr(raw.sender, `${label}.sender`),
    ...(optStr(raw.sponsor) ? { sponsor: optStr(raw.sponsor) } : {}),
    ...(optStr(raw.sequenceNumber) ? { sequenceNumber: optStr(raw.sequenceNumber) } : {}),
    ...(optStr(raw.expiryIso) ? { expiryIso: optStr(raw.expiryIso) } : {}),
    txHash: reqStr(raw.txHash, `${label}.txHash`),
    submittedAt: reqStr(raw.submittedAt, `${label}.submittedAt`),
    chainStatus: reqEnum(raw.chainStatus, VALID_TX_CHAIN_STATUS, `${label}.chainStatus`),
    executionOutcome: reqEnum(raw.executionOutcome, VALID_EXECUTION_OUTCOMES, `${label}.executionOutcome`),
    rejectReason: nullableStr(raw.rejectReason),
    blockHash: nullableStr(raw.blockHash),
    blockHeight: nullableNum(raw.blockHeight),
    observedAt: reqStr(raw.observedAt, `${label}.observedAt`),
    explorerUrl: reqStr(raw.explorerUrl, `${label}.explorerUrl`),
    ccdscanUrl: reqStr(raw.ccdscanUrl, `${label}.ccdscanUrl`),
    readbackConfirmed: reqBool(raw.readbackConfirmed, `${label}.readbackConfirmed`),
    readbackDetail: reqStr(raw.readbackDetail, `${label}.readbackDetail`),
  };
}

function projectJwtSummary(raw: unknown, label: string): RedactedJwtSummary {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  let claim: RedactedJwtSummary['concordiumClaim'] = null;
  if (isObj(raw.concordiumClaim)) {
    claim = {
      network: reqStr(raw.concordiumClaim.network, `${label}.concordiumClaim.network`),
      owner: reqStr(raw.concordiumClaim.owner, `${label}.concordiumClaim.owner`),
      badge: reqStr(raw.concordiumClaim.badge, `${label}.concordiumClaim.badge`),
      cis8Namespace: reqStr(raw.concordiumClaim.cis8Namespace, `${label}.concordiumClaim.cis8Namespace`),
      cis8KeyType: reqStr(raw.concordiumClaim.cis8KeyType, `${label}.concordiumClaim.cis8KeyType`),
    };
  }
  return {
    iss: reqStr(raw.iss, `${label}.iss`),
    sub: reqStr(raw.sub, `${label}.sub`),
    iat: typeof raw.iat === 'number' ? raw.iat : 0,
    exp: typeof raw.exp === 'number' ? raw.exp : 0,
    iatIso: typeof raw.iatIso === 'string' ? raw.iatIso : '',
    expIso: typeof raw.expIso === 'string' ? raw.expIso : '',
    tokenFingerprintSha256Prefix: reqStr(raw.tokenFingerprintSha256Prefix, `${label}.tokenFingerprintSha256Prefix`),
    concordiumClaim: claim,
    cnfPublicKeyHex: nullableStr(raw.cnfPublicKeyHex),
  };
}

function projectChainVerifyResult(raw: unknown, label: string): VerifyConcordiumResult | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  const st = reqStr(raw.status, `${label}.status`);
  if (st === 'confirmed') {
    return {
      status: 'confirmed',
      network: reqStr(raw.network, `${label}.network`),
      badge: reqStr(raw.badge, `${label}.badge`),
      tokenId: reqStr(raw.tokenId, `${label}.tokenId`),
      owner: reqStr(raw.owner, `${label}.owner`),
      observedBlockHeight: nullableNum(raw.observedBlockHeight),
    };
  }
  if (st === 'no_claim') {
    return { status: 'no_claim' };
  }
  if (st === 'refused') {
    return {
      status: 'refused',
      reason: reqEnum(raw.reason, VALID_REFUSED_REASONS, `${label}.reason`) as Extract<
        VerifyConcordiumResult,
        { status: 'refused' }
      >['reason'],
      detail: typeof raw.detail === 'string' ? raw.detail : '',
      observedBlockHeight: nullableNum(raw.observedBlockHeight),
    };
  }
  if (st === 'not_confirmed') {
    return {
      status: 'not_confirmed',
      reason: reqEnum(raw.reason, VALID_NOT_CONFIRMED_REASONS, `${label}.reason`) as Extract<
        VerifyConcordiumResult,
        { status: 'not_confirmed' }
      >['reason'],
      detail: typeof raw.detail === 'string' ? raw.detail : '',
      expectedNetwork: reqStr(raw.expectedNetwork, `${label}.expectedNetwork`),
      observedGenesis: nullableStr(raw.observedGenesis),
    };
  }
  throw new Error(`Invalid receipt: unrecognized ${label}.status "${st}".`);
}

function projectProbe(raw: unknown, label: string): AauthProbeObservation {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  const chainVerifyResult = projectChainVerifyResult(raw.chainVerifyResult, `${label}.chainVerifyResult`);
  return {
    probe: reqEnum(raw.probe, VALID_PROBES, `${label}.probe`),
    phase: reqEnum(raw.phase, VALID_PHASES, `${label}.phase`),
    target: reqStr(raw.target, `${label}.target`),
    requestAt: reqStr(raw.requestAt, `${label}.requestAt`),
    httpStatus: nullableNum(raw.httpStatus),
    upstreamReason: nullableStr(raw.upstreamReason),
    verdict: reqEnum(raw.verdict, VALID_VERDICTS, `${label}.verdict`),
    jwtSummary: projectJwtSummary(raw.jwtSummary, `${label}.jwtSummary`),
    ...(chainVerifyResult ? { chainVerifyResult } : {}),
    observedBlockHash: nullableStr(raw.observedBlockHash),
    observedBlockHeight: nullableNum(raw.observedBlockHeight),
    cacheTtlKnownSeconds: nullableNum(raw.cacheTtlKnownSeconds),
    note: typeof raw.note === 'string' ? raw.note : '',
  };
}

function projectDecision(raw: unknown, label: string): SettlementDecisionReceipt {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  return {
    runId: reqStr(raw.runId, `${label}.runId`),
    invoiceId: reqStr(raw.invoiceId, `${label}.invoiceId`),
    invoiceVersion: typeof raw.invoiceVersion === 'number' ? raw.invoiceVersion : 1,
    canonicalBadgeId: reqStr(raw.canonicalBadgeId, `${label}.canonicalBadgeId`),
    enforcementPoint: reqEnum(raw.enforcementPoint, VALID_ENFORCEMENT_POINTS, `${label}.enforcementPoint`),
    killListCheckedAt: reqStr(raw.killListCheckedAt, `${label}.killListCheckedAt`),
    decision: reqEnum(raw.decision, VALID_DECISIONS, `${label}.decision`),
    explanation: typeof raw.explanation === 'string' ? raw.explanation : '',
    ownerAtAcceptance: reqStr(raw.ownerAtAcceptance, `${label}.ownerAtAcceptance`),
    ownerBeforeSettlement: nullableStr(raw.ownerBeforeSettlement),
    walletAtAcceptance: reqStr(raw.walletAtAcceptance, `${label}.walletAtAcceptance`),
    walletBeforeSettlement: nullableStr(raw.walletBeforeSettlement),
    custodyEpochAtAcceptance: nullableNum(raw.custodyEpochAtAcceptance),
    custodyEpochBeforeSettlement: nullableNum(raw.custodyEpochBeforeSettlement),
    acceptedAtBlockHeight: nullableNum(raw.acceptedAtBlockHeight),
    checkedAtBlockHeight: nullableNum(raw.checkedAtBlockHeight),
    sponsorSignAttempted: reqBool(raw.sponsorSignAttempted, `${label}.sponsorSignAttempted`),
    submitAttempted: reqBool(raw.submitAttempted, `${label}.submitAttempted`),
    txHash: nullableStr(raw.txHash),
    explorerUrl: nullableStr(raw.explorerUrl),
    ccdscanUrl: nullableStr(raw.ccdscanUrl),
  };
}

function projectInvoice(raw: unknown, label: string): InvoiceSnapshot {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  const statusRaw = raw.status;
  const status =
    statusRaw !== undefined
      ? reqEnum(statusRaw, VALID_INVOICE_STATUSES, `${label}.status`)
      : undefined;
  const settlementAttempt =
    typeof raw.settlementAttempt === 'number' && Number.isInteger(raw.settlementAttempt) && raw.settlementAttempt >= 0
      ? raw.settlementAttempt
      : undefined;
  const reassignedFromInvoiceId = optStr(raw.reassignedFromInvoiceId);
  const custodyEpochEventId =
    raw.custodyEpochEventId === undefined ? undefined : nullableStr(raw.custodyEpochEventId);

  return {
    invoiceId: reqStr(raw.invoiceId, `${label}.invoiceId`),
    version: typeof raw.version === 'number' ? raw.version : 1,
    label: reqStr(raw.label, `${label}.label`),
    canonicalBadgeId: reqStr(raw.canonicalBadgeId, `${label}.canonicalBadgeId`),
    tokenId: reqStr(raw.tokenId, `${label}.tokenId`),
    amountMicroCcd: reqStr(raw.amountMicroCcd, `${label}.amountMicroCcd`),
    payTo: reqStr(raw.payTo, `${label}.payTo`),
    ownerAtAcceptance: reqStr(raw.ownerAtAcceptance, `${label}.ownerAtAcceptance`),
    agentWalletAtAcceptance: reqStr(raw.agentWalletAtAcceptance, `${label}.agentWalletAtAcceptance`),
    custodyEpochTransferBlock: nullableNum(raw.custodyEpochTransferBlock),
    ...(custodyEpochEventId !== undefined ? { custodyEpochEventId } : {}),
    acceptedAtBlockHeight: nullableNum(raw.acceptedAtBlockHeight),
    acceptedAt: reqStr(raw.acceptedAt, `${label}.acceptedAt`),
    ...(status ? { status } : {}),
    ...(settlementAttempt !== undefined ? { settlementAttempt } : {}),
    ...(reassignedFromInvoiceId ? { reassignedFromInvoiceId } : {}),
  };
}

function projectExternalKey(raw: unknown, label: string): ExternalKeySpec {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  return {
    namespace: reqStr(raw.namespace, `${label}.namespace`),
    keyType: reqStr(raw.keyType, `${label}.keyType`),
    publicKeyHex: reqStr(raw.publicKeyHex, `${label}.publicKeyHex`),
  };
}

/**
 * Fully validates and recursively projects ONLY whitelisted public fields from a
 * schema v1.0.0 receipt so no unexpected nested properties can leak into Next.js client props.
 */
export function parseAndProjectRunReceipt(raw: unknown): RunReceipt {
  if (!isObj(raw)) {
    throw new Error('Invalid receipt: expected JSON object.');
  }
  if (raw.schemaVersion !== '1.0.0') {
    throw new Error(`Unsupported receipt schemaVersion: ${String(raw.schemaVersion)}`);
  }
  const network = raw.network === 'mainnet' ? 'mainnet' : raw.network === 'testnet' ? 'testnet' : null;
  if (!network) {
    throw new Error(`Invalid receipt network: ${String(raw.network)}`);
  }
  if (!isObj(raw.contracts) || !isObj(raw.accounts) || !isObj(raw.offboardScenario) || !isObj(raw.transferScenario)) {
    throw new Error('Invalid receipt: missing contracts, accounts, offboardScenario, or transferScenario.');
  }

  const off = raw.offboardScenario;
  const xfer = raw.transferScenario;
  if (!isObj(off.transactions) || !isObj(off.probes)) {
    throw new Error('Invalid receipt: malformed offboardScenario.');
  }
  if (!isObj(xfer.transactions) || !isObj(xfer.invoices) || !isObj(xfer.invoices.preTransferInvoiceA) || !isObj(xfer.invoices.postTransferInvoiceB)) {
    throw new Error('Invalid receipt: malformed transferScenario.');
  }

  return {
    schemaVersion: '1.0.0',
    runId: reqStr(raw.runId, 'runId'),
    generatedAt: reqStr(raw.generatedAt, 'generatedAt'),
    network,
    networkCaip2: reqStr(raw.networkCaip2, 'networkCaip2'),
    genesisHash: reqStr(raw.genesisHash, 'genesisHash'),
    contracts: {
      cis8: reqStr(raw.contracts.cis8, 'contracts.cis8'),
      cis8004: reqStr(raw.contracts.cis8004, 'contracts.cis8004'),
    },
    aauthIssuer: reqStr(raw.aauthIssuer, 'aauthIssuer'),
    whoamiUrl: reqStr(raw.whoamiUrl, 'whoamiUrl'),
    accounts: {
      ownerA: reqStr(raw.accounts.ownerA, 'accounts.ownerA'),
      ownerB: reqStr(raw.accounts.ownerB, 'accounts.ownerB'),
      sponsor: reqStr(raw.accounts.sponsor, 'accounts.sponsor'),
    },
    offboardScenario: {
      canonicalBadgeId: reqStr(off.canonicalBadgeId, 'offboardScenario.canonicalBadgeId'),
      tokenId: reqStr(off.tokenId, 'offboardScenario.tokenId'),
      tokenAddress: typeof off.tokenAddress === 'string' ? off.tokenAddress : '',
      ownerAccount: reqStr(off.ownerAccount, 'offboardScenario.ownerAccount'),
      externalKey: projectExternalKey(off.externalKey, 'offboardScenario.externalKey'),
      revokedFinalizedAt: reqStr(off.revokedFinalizedAt, 'offboardScenario.revokedFinalizedAt'),
      firstIssuerRefusalAt: nullableStr(off.firstIssuerRefusalAt),
      jwtExpIso: reqStr(off.jwtExpIso, 'offboardScenario.jwtExpIso'),
      transactions: {
        cis8Register: projectTxReceipt(off.transactions.cis8Register, 'offboardScenario.transactions.cis8Register'),
        cis8004Register: projectTxReceipt(off.transactions.cis8004Register, 'offboardScenario.transactions.cis8004Register'),
        cis8Revoke: projectTxReceipt(off.transactions.cis8Revoke, 'offboardScenario.transactions.cis8Revoke'),
        cis8004Revoke: projectTxReceipt(off.transactions.cis8004Revoke, 'offboardScenario.transactions.cis8004Revoke'),
      },
      probes: {
        preRevokeWhoami: projectProbe(off.probes.preRevokeWhoami, 'offboardScenario.probes.preRevokeWhoami'),
        preRevokeChainVerify: projectProbe(off.probes.preRevokeChainVerify, 'offboardScenario.probes.preRevokeChainVerify'),
        postRevokeSameJwtWhoami: projectProbe(off.probes.postRevokeSameJwtWhoami, 'offboardScenario.probes.postRevokeSameJwtWhoami'),
        postRevokeDirectChainVerify: projectProbe(off.probes.postRevokeDirectChainVerify, 'offboardScenario.probes.postRevokeDirectChainVerify'),
        postCacheReenroll: projectProbe(off.probes.postCacheReenroll, 'offboardScenario.probes.postCacheReenroll'),
      },
      sponsorBlockReceipt: projectDecision(off.sponsorBlockReceipt, 'offboardScenario.sponsorBlockReceipt'),
    },
    transferScenario: {
      canonicalBadgeId: reqStr(xfer.canonicalBadgeId, 'transferScenario.canonicalBadgeId'),
      tokenId: reqStr(xfer.tokenId, 'transferScenario.tokenId'),
      tokenAddress: typeof xfer.tokenAddress === 'string' ? xfer.tokenAddress : '',
      ownerA: reqStr(xfer.ownerA, 'transferScenario.ownerA'),
      ownerB: reqStr(xfer.ownerB, 'transferScenario.ownerB'),
      sponsorAccount: reqStr(xfer.sponsorAccount, 'transferScenario.sponsorAccount'),
      walletBeforeTransfer: nullableStr(xfer.walletBeforeTransfer),
      walletImmediatelyAfterTransfer: nullableStr(xfer.walletImmediatelyAfterTransfer),
      walletAfterOwnerBSet: nullableStr(xfer.walletAfterOwnerBSet),
      custodyEpochTransferBlock: nullableNum(xfer.custodyEpochTransferBlock),
      transactions: {
        cis8004Register: projectTxReceipt(xfer.transactions.cis8004Register, 'transferScenario.transactions.cis8004Register'),
        transferAToB: projectTxReceipt(xfer.transactions.transferAToB, 'transferScenario.transactions.transferAToB'),
        setWalletB: projectTxReceipt(xfer.transactions.setWalletB, 'transferScenario.transactions.setWalletB'),
        x402SponsoredPaymentB: projectTxReceipt(xfer.transactions.x402SponsoredPaymentB, 'transferScenario.transactions.x402SponsoredPaymentB'),
      },
      invoices: {
        preTransferInvoiceA: {
          snapshot: projectInvoice(xfer.invoices.preTransferInvoiceA.snapshot, 'transferScenario.invoices.preTransferInvoiceA.snapshot'),
          decision: projectDecision(xfer.invoices.preTransferInvoiceA.decision, 'transferScenario.invoices.preTransferInvoiceA.decision'),
        },
        postTransferInvoiceB: {
          snapshot: projectInvoice(xfer.invoices.postTransferInvoiceB.snapshot, 'transferScenario.invoices.postTransferInvoiceB.snapshot'),
          decision: projectDecision(xfer.invoices.postTransferInvoiceB.decision, 'transferScenario.invoices.postTransferInvoiceB.decision'),
        },
      },
    },
  };
}

export async function loadDefaultRunReceiptAsync(): Promise<RunReceipt> {
  const receiptPath = join(process.cwd(), 'data', 'testnet-run-receipt.json');
  const raw = JSON.parse(await readFile(receiptPath, 'utf8')) as unknown;
  return parseAndProjectRunReceipt(raw);
}

export function loadRunReceiptSync(filePath: string): RunReceipt {
  const raw = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
  return parseAndProjectRunReceipt(raw);
}
