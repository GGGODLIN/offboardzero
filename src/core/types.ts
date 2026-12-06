export type ConcordiumNetworkId = 'testnet' | 'mainnet';

export interface ContractRef {
  index: number;
  subindex: number;
}

export interface NetworkProfile {
  id: ConcordiumNetworkId;
  caip2: string;
  genesisHash: string;
  grpcHost: string;
  grpcPort: number;
  cis8: ContractRef;
  cis8004: ContractRef;
  mcpUrl: string;
  aauthIssuer: string;
  whoamiUrl: string;
  explorerTxBase: string;
  ccdscanTxBase: string;
}

export interface ExternalKeySpec {
  namespace: string;
  keyType: string;
  publicKeyHex: string;
}

/**
 * Explicit tri-state custody history so a failed `agent_history` lookup (`unknown`)
 * is never conflated with a verified zero-transfer history (`no_transfers`).
 */
export type CustodyEpochState =
  | { state: 'no_transfers' }
  | { state: 'transferred'; lastTransferBlockHeight: number; lastTransferEventId?: string }
  | { state: 'unknown'; reason: string };

export interface OnChainAgentRecord {
  tokenId: string;
  tokenAddress: string;
  ownerAccount: string;
  agentUri: string | null;
  agentWallet: string | null;
  status: 'Active' | 'Revoked';
  registeredAt: string | null;
  revokedAt: string | null;
  revocationReason: string | null;
  custodyEpoch: CustodyEpochState;
}

export interface OnChainCis8Binding {
  owner: string;
  externalKey: ExternalKeySpec;
  status: 'Active' | 'Revoked';
  lastUpdated: string | null;
}

export type TxStepName =
  | 'CIS8_REGISTER'
  | 'CIS8004_REGISTER'
  | 'CIS8_REVOKE'
  | 'CIS8004_REVOKE'
  | 'CIS8004_TRANSFER'
  | 'CIS8004_SET_WALLET'
  | 'X402_SPONSORED_SETTLEMENT';

export type TxChainStatus = 'submitted' | 'finalized' | 'rejected' | 'timeout_unknown';

export interface TxReceipt {
  runId: string;
  step: TxStepName;
  source: 'concordium_grpc' | 'x402_facilitator';
  networkGenesis: string;
  rpcEndpoint: string;
  sender: string;
  sponsor?: string;
  sequenceNumber?: string;
  expiryIso?: string;
  txHash: string;
  submittedAt: string;
  chainStatus: TxChainStatus;
  executionOutcome: 'success' | 'failed' | 'unknown';
  rejectReason: string | null;
  blockHash: string | null;
  blockHeight: number | null;
  observedAt: string;
  explorerUrl: string;
  ccdscanUrl: string;
  readbackConfirmed: boolean;
  readbackDetail: string;
}

export interface RedactedJwtSummary {
  iss: string;
  sub: string;
  iat: number;
  exp: number;
  iatIso: string;
  expIso: string;
  tokenFingerprintSha256Prefix: string;
  /** Distinguish completely absent `concordium` claim from present-but-malformed claim. */
  concordiumClaimPresent?: boolean;
  concordiumClaimMalformedReason?: string | null;
  concordiumClaim: {
    network: string;
    owner: string;
    badge: string;
    cis8Namespace: string;
    cis8KeyType: string;
  } | null;
  cnfPublicKeyHex: string | null;
}

export type AauthProbeKind = 'same_jwt_whoami' | 'direct_chain_verify' | 'fresh_reenroll_post_cache';

export type ConcordiumVerifyStatus = 'confirmed' | 'no_claim' | 'refused' | 'not_confirmed';

export type ConcordiumRefusedReason =
  | 'malformed_token'
  | 'malformed_claim'
  | 'network_mismatch'
  | 'contract_mismatch'
  | 'missing_cnf'
  | 'badge_not_found'
  | 'badge_not_active'
  | 'owner_mismatch'
  | 'key_not_bound'
  | 'key_binding_revoked'
  | 'key_owner_mismatch'
  | 'badge_key_mismatch'
  | 'namespace_not_allowed'
  | 'unsupported_key_type';

export type ConcordiumNotConfirmedReason = 'chain_unavailable' | 'chain_error' | 'node_network_mismatch';

export type VerifyConcordiumResult =
  | {
      status: 'confirmed';
      network: string;
      badge: string;
      tokenId: string;
      owner: string;
      observedBlockHeight: number | null;
    }
  | { status: 'no_claim' }
  | {
      status: 'refused';
      reason: ConcordiumRefusedReason;
      detail: string;
      observedBlockHeight: number | null;
    }
  | {
      status: 'not_confirmed';
      reason: ConcordiumNotConfirmedReason;
      detail: string;
      expectedNetwork: string;
      observedGenesis: string | null;
    };

export interface AauthProbeObservation {
  probe: AauthProbeKind;
  phase: 'pre_revoke' | 'post_revoke' | 'post_cache_window';
  target: string;
  requestAt: string;
  httpStatus: number | null;
  upstreamReason: string | null;
  verdict: 'accepted' | 'refused' | 'not_confirmed' | 'rate_limited';
  jwtSummary: RedactedJwtSummary;
  chainVerifyResult?: VerifyConcordiumResult;
  observedBlockHash: string | null;
  observedBlockHeight: number | null;
  cacheTtlKnownSeconds: number | null;
  note: string;
}

export type FreezeMode = 'ACTIVE' | 'FROZEN_OFFBOARDING' | 'REVOKED_PERMANENT' | 'FROZEN_TRANSFERRING';

export interface BadgeLifecycleEntry {
  canonicalBadgeId: string;
  tokenId: string;
  network: ConcordiumNetworkId;
  freezeMode: FreezeMode;
  reason: string;
  updatedAt: string;
}

export interface ReservedInvoiceEntry {
  invoiceId: string;
  canonicalBadgeId: string;
  status: 'in_flight' | 'settled' | 'pending_reconcile';
  txHash: string | null;
  expiryIso: string | null;
  updatedAt: string;
}

export interface InvoiceSnapshot {
  invoiceId: string;
  version: number;
  label: string;
  canonicalBadgeId: string;
  tokenId: string;
  amountMicroCcd: string;
  payTo: string;
  ownerAtAcceptance: string;
  agentWalletAtAcceptance: string;
  custodyEpochTransferBlock: number | null;
  custodyEpochEventId?: string | null;
  acceptedAtBlockHeight: number | null;
  acceptedAt: string;
  status?: 'open' | 'halted' | 'reassigned' | 'settled' | 'pending_reconcile';
  settlementAttempt?: number;
  reassignedFromInvoiceId?: string;
}

export type SettlementDecisionCode =
  | 'SETTLED_FINALIZED'
  | 'BLOCKED_KILL_LIST'
  | 'HALTED_OWNER_CHANGED'
  | 'HALTED_EPOCH_CHANGED'
  | 'HALTED_WALLET_CLEARED'
  | 'HALTED_WALLET_MISMATCH'
  | 'HALTED_BADGE_INACTIVE'
  | 'BLOCKED_MEMO_FORBIDDEN'
  | 'BLOCKED_PAYLOAD_MISMATCH'
  | 'BLOCKED_CHAIN_UNCONFIRMED'
  | 'PENDING_RECONCILE';

export interface SettlementDecisionReceipt {
  runId: string;
  invoiceId: string;
  invoiceVersion: number;
  canonicalBadgeId: string;
  enforcementPoint: 'sponsored_settlement_gate';
  killListCheckedAt: string;
  decision: SettlementDecisionCode;
  explanation: string;
  ownerAtAcceptance: string;
  ownerBeforeSettlement: string | null;
  walletAtAcceptance: string;
  walletBeforeSettlement: string | null;
  custodyEpochAtAcceptance: number | null;
  custodyEpochBeforeSettlement: number | null;
  acceptedAtBlockHeight: number | null;
  checkedAtBlockHeight: number | null;
  sponsorSignAttempted: boolean;
  submitAttempted: boolean;
  txHash: string | null;
  explorerUrl: string | null;
  ccdscanUrl: string | null;
}

export interface OffboardScenarioResult {
  canonicalBadgeId: string;
  tokenId: string;
  tokenAddress: string;
  ownerAccount: string;
  externalKey: ExternalKeySpec;
  revokedFinalizedAt: string;
  firstIssuerRefusalAt: string | null;
  jwtExpIso: string;
  transactions: {
    cis8Register: TxReceipt;
    cis8004Register: TxReceipt;
    cis8Revoke: TxReceipt;
    cis8004Revoke: TxReceipt;
  };
  probes: {
    preRevokeWhoami: AauthProbeObservation;
    preRevokeChainVerify: AauthProbeObservation;
    postRevokeSameJwtWhoami: AauthProbeObservation;
    postRevokeDirectChainVerify: AauthProbeObservation;
    postCacheReenroll: AauthProbeObservation;
  };
  sponsorBlockReceipt: SettlementDecisionReceipt;
}

export interface TransferScenarioResult {
  canonicalBadgeId: string;
  tokenId: string;
  tokenAddress: string;
  ownerA: string;
  ownerB: string;
  sponsorAccount: string;
  walletBeforeTransfer: string | null;
  walletImmediatelyAfterTransfer: string | null;
  walletAfterOwnerBSet: string | null;
  custodyEpochTransferBlock: number | null;
  transactions: {
    cis8004Register: TxReceipt;
    transferAToB: TxReceipt;
    setWalletB: TxReceipt;
    x402SponsoredPaymentB: TxReceipt;
  };
  invoices: {
    preTransferInvoiceA: {
      snapshot: InvoiceSnapshot;
      decision: SettlementDecisionReceipt;
    };
    postTransferInvoiceB: {
      snapshot: InvoiceSnapshot;
      decision: SettlementDecisionReceipt;
    };
  };
}

export interface RunReceipt {
  schemaVersion: '1.0.0';
  runId: string;
  generatedAt: string;
  network: ConcordiumNetworkId;
  networkCaip2: string;
  genesisHash: string;
  contracts: {
    cis8: string;
    cis8004: string;
  };
  aauthIssuer: string;
  whoamiUrl: string;
  accounts: {
    ownerA: string;
    ownerB: string;
    sponsor: string;
  };
  offboardScenario: OffboardScenarioResult;
  transferScenario: TransferScenarioResult;
}

export type OffboardNextAction =
  | { action: 'WAIT_INFLIGHT'; reason: string }
  | { action: 'FREEZE_LOCAL'; reason: string }
  | { action: 'SUBMIT_CIS8_REVOKE'; reason: string }
  | { action: 'WAIT_CIS8_FINALITY'; txHash: string; reason: string }
  | { action: 'SUBMIT_CIS8004_REVOKE'; reason: string }
  | { action: 'WAIT_CIS8004_FINALITY'; txHash: string; reason: string }
  | { action: 'COMPLETE_REVOKED_PERMANENT'; reason: string };

export type TransferNextAction =
  | { action: 'WAIT_INFLIGHT'; reason: string }
  | { action: 'FREEZE_TRANSFER_HOLD'; reason: string }
  | { action: 'SUBMIT_CIS8004_TRANSFER'; reason: string }
  | { action: 'WAIT_TRANSFER_FINALITY'; txHash: string; reason: string }
  | { action: 'SUBMIT_SET_WALLET_B'; reason: string }
  | { action: 'WAIT_SET_WALLET_FINALITY'; txHash: string; reason: string }
  | { action: 'COMPLETE_TRANSFER_READY'; custodyEpochTransferBlock: number | null; reason: string };

export interface DiagnosticCheckItem {
  id: string;
  label: string;
  status: 'pass' | 'warn' | 'fail';
  detail: string;
  txHash?: string;
  blockHeight?: number | null;
}

export interface DiagnosticReport {
  runId: string;
  diagnosedAt: string;
  network: ConcordiumNetworkId;
  genesisMatched: boolean;
  overallStatus: 'HEALTHY_VERIFIED' | 'ATTENTION_REQUIRED' | 'STUCK_OR_MISMATCH';
  firstStuckStep: string | null;
  lastTrustedBlockHeight: number | null;
  nextAction: string;
  checks: DiagnosticCheckItem[];
}
