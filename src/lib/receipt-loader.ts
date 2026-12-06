import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type {
  AauthProbeObservation,
  ExternalKeySpec,
  InvoiceSnapshot,
  RedactedJwtSummary,
  RunReceipt,
  SettlementDecisionReceipt,
  TxReceipt,
} from '@/core';

function isObj(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function reqStr(v: unknown, field: string): string {
  if (typeof v !== 'string' || v.length === 0) {
    throw new Error(`Invalid receipt: "${field}" must be a non-empty string.`);
  }
  return v;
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
    step: reqStr(raw.step, `${label}.step`) as TxReceipt['step'],
    source: raw.source === 'x402_facilitator' ? 'x402_facilitator' : 'concordium_grpc',
    networkGenesis: reqStr(raw.networkGenesis, `${label}.networkGenesis`),
    rpcEndpoint: reqStr(raw.rpcEndpoint, `${label}.rpcEndpoint`),
    sender: reqStr(raw.sender, `${label}.sender`),
    ...(optStr(raw.sponsor) ? { sponsor: optStr(raw.sponsor) } : {}),
    ...(optStr(raw.sequenceNumber) ? { sequenceNumber: optStr(raw.sequenceNumber) } : {}),
    ...(optStr(raw.expiryIso) ? { expiryIso: optStr(raw.expiryIso) } : {}),
    txHash: reqStr(raw.txHash, `${label}.txHash`),
    submittedAt: reqStr(raw.submittedAt, `${label}.submittedAt`),
    chainStatus: reqStr(raw.chainStatus, `${label}.chainStatus`) as TxReceipt['chainStatus'],
    executionOutcome: reqStr(raw.executionOutcome, `${label}.executionOutcome`) as TxReceipt['executionOutcome'],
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

function projectProbe(raw: unknown, label: string): AauthProbeObservation {
  if (!isObj(raw)) throw new Error(`Invalid receipt: ${label} must be an object.`);
  return {
    probe: reqStr(raw.probe, `${label}.probe`) as AauthProbeObservation['probe'],
    phase: reqStr(raw.phase, `${label}.phase`) as AauthProbeObservation['phase'],
    target: reqStr(raw.target, `${label}.target`),
    requestAt: reqStr(raw.requestAt, `${label}.requestAt`),
    httpStatus: nullableNum(raw.httpStatus),
    upstreamReason: nullableStr(raw.upstreamReason),
    verdict: reqStr(raw.verdict, `${label}.verdict`) as AauthProbeObservation['verdict'],
    jwtSummary: projectJwtSummary(raw.jwtSummary, `${label}.jwtSummary`),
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
    enforcementPoint: 'sponsored_settlement_gate',
    killListCheckedAt: reqStr(raw.killListCheckedAt, `${label}.killListCheckedAt`),
    decision: reqStr(raw.decision, `${label}.decision`) as SettlementDecisionReceipt['decision'],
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
    acceptedAtBlockHeight: nullableNum(raw.acceptedAtBlockHeight),
    acceptedAt: reqStr(raw.acceptedAt, `${label}.acceptedAt`),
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
