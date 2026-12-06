import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type {
  BadgeLifecycleEntry,
  FreezeMode,
  InvoiceSnapshot,
  NetworkProfile,
  OnChainAgentRecord,
  ReservedInvoiceEntry,
  SettlementDecisionCode,
  SettlementDecisionReceipt,
} from './types';
import { buildCanonicalBadgeId, buildExplorerUrls } from './canonical';

export interface GatePersistedState {
  schemaVersion: '1.0.0';
  lifecycle: Record<string, BadgeLifecycleEntry>;
  reservedInvoices: Record<string, ReservedInvoiceEntry>;
}

export interface GateStateStore {
  load(): GatePersistedState;
  save(state: GatePersistedState): void;
}

export class InMemoryGateStateStore implements GateStateStore {
  private snapshot: GatePersistedState = {
    schemaVersion: '1.0.0',
    lifecycle: {},
    reservedInvoices: {},
  };

  public load(): GatePersistedState {
    return {
      schemaVersion: '1.0.0',
      lifecycle: { ...this.snapshot.lifecycle },
      reservedInvoices: { ...this.snapshot.reservedInvoices },
    };
  }

  public save(state: GatePersistedState): void {
    this.snapshot = {
      schemaVersion: '1.0.0',
      lifecycle: { ...state.lifecycle },
      reservedInvoices: { ...state.reservedInvoices },
    };
  }
}

/**
 * Atomic file-backed state store (temp file + rename).
 * Only initializes an empty state when the file does not exist; any corrupt or
 * incompatible existing file throws immediately so terminal freezes are never wiped.
 */
export class FileGateStateStore implements GateStateStore {
  private readonly filePath: string;

  constructor(filePath: string) {
    this.filePath = filePath;
  }

  public load(): GatePersistedState {
    if (!existsSync(this.filePath)) {
      return { schemaVersion: '1.0.0', lifecycle: {}, reservedInvoices: {} };
    }
    const raw: unknown = JSON.parse(readFileSync(this.filePath, 'utf8'));
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error(`Corrupt gate state file (${this.filePath}): expected JSON object.`);
    }
    const rec = raw as Record<string, unknown>;
    if (rec.schemaVersion !== '1.0.0') {
      throw new Error(`Unsupported gate state schemaVersion "${String(rec.schemaVersion)}" in ${this.filePath}.`);
    }
    if (!rec.lifecycle || typeof rec.lifecycle !== 'object' || Array.isArray(rec.lifecycle)) {
      throw new Error(`Corrupt gate state file (${this.filePath}): missing lifecycle map.`);
    }
    if (!rec.reservedInvoices || typeof rec.reservedInvoices !== 'object' || Array.isArray(rec.reservedInvoices)) {
      throw new Error(`Corrupt gate state file (${this.filePath}): missing reservedInvoices map.`);
    }
    return {
      schemaVersion: '1.0.0',
      lifecycle: rec.lifecycle as Record<string, BadgeLifecycleEntry>,
      reservedInvoices: rec.reservedInvoices as Record<string, ReservedInvoiceEntry>,
    };
  }

  public save(state: GatePersistedState): void {
    mkdirSync(dirname(this.filePath), { recursive: true });
    const tmpPath = `${this.filePath}.tmp-${process.pid}-${Date.now()}`;
    writeFileSync(tmpPath, `${JSON.stringify(state, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    renameSync(tmpPath, this.filePath);
  }
}

export interface DecodedSponsoredPayloadCheck {
  asset: string;
  amountMicroCcd: string;
  payTo: string;
  hasMemo: boolean;
  expiryIso?: string;
}

export interface SettlementExecutionResult {
  success: boolean;
  txHash: string | null;
  blockHeight: number | null;
  /** True ONLY when failure is proven to have happened BEFORE any broadcast (e.g. local verify failure). */
  preSubmitRejected?: boolean;
  timedOutAfterBroadcast?: boolean;
  errorReason?: string;
}

export interface SettlementPaymentRequest {
  invoice: InvoiceSnapshot;
  /** Verified payload fields extracted from the exact transaction being sponsored (bound to invoice inside the gate). */
  payloadCheck: DecodedSponsoredPayloadCheck;
  executeSponsoredSettlement: () => Promise<SettlementExecutionResult>;
}

export interface ChainStateLookup {
  readBadgeState(tokenId: string): Promise<
    | {
        ok: true;
        agent: OnChainAgentRecord | null;
        observedBlockHeight: number | null;
      }
    | { ok: false; error: string }
  >;
}

/**
 * Creates a new versioned invoice ONLY from a confirmed halted invoice (never from a settled or open invoice).
 */
export function reassignInvoiceCreditor(
  haltedInvoice: InvoiceSnapshot,
  opts: {
    newInvoiceId: string;
    newOwnerAccount: string;
    newAgentWallet: string;
    newCustodyEpochTransferBlock: number | null;
    acceptedAtBlockHeight: number | null;
    reassignedAt?: string;
    gate?: SponsoredSettlementGate;
  },
): { supersededOriginal: InvoiceSnapshot; reassignedInvoice: InvoiceSnapshot } {
  if (haltedInvoice.status !== 'halted') {
    throw new Error(
      `Cannot reassign invoice ${haltedInvoice.invoiceId}: status must be "halted" (observed "${String(haltedInvoice.status)}").`,
    );
  }
  if (opts.gate) {
    const reserved = opts.gate.getReservedInvoice(haltedInvoice.invoiceId);
    if (reserved) {
      throw new Error(
        `Cannot reassign invoice ${haltedInvoice.invoiceId}: reservation already exists in state "${reserved.status}".`,
      );
    }
  }
  const supersededOriginal: InvoiceSnapshot = {
    ...haltedInvoice,
    status: 'reassigned',
  };
  const reassignedInvoice: InvoiceSnapshot = {
    ...haltedInvoice,
    invoiceId: opts.newInvoiceId,
    version: haltedInvoice.version + 1,
    payTo: opts.newAgentWallet,
    ownerAtAcceptance: opts.newOwnerAccount,
    agentWalletAtAcceptance: opts.newAgentWallet,
    custodyEpochTransferBlock: opts.newCustodyEpochTransferBlock,
    acceptedAtBlockHeight: opts.acceptedAtBlockHeight,
    acceptedAt: opts.reassignedAt ?? new Date().toISOString(),
    status: 'open',
    settlementAttempt: 0,
    reassignedFromInvoiceId: haltedInvoice.invoiceId,
  };
  return { supersededOriginal, reassignedInvoice };
}

/**
 * Single persistent enforcement boundary wrapping `@x402/concordium` sponsor signing & submission.
 * - Persists freeze modes & invoice reservations atomically before signing (survives restarts).
 * - Treats both `REVOKED_PERMANENT` and `settled` invoice reservations as irreversible terminal states.
 * - Serializes freeze/offboard/transfer mutations and settlements per derived canonicalBadgeId.
 * - Guards cross-badge invoice replay with synchronous atomic reservation before any `await`.
 * - Enforces owner, wallet, decoded payload match, memo prohibition, and tri-state custody-epoch equality.
 */
export class SponsoredSettlementGate {
  private readonly profile: NetworkProfile;
  private readonly runId: string;
  private readonly store: GateStateStore;
  private readonly lifecycle = new Map<string, BadgeLifecycleEntry>();
  private readonly badgeLocks = new Map<string, Promise<void>>();
  private readonly reservedInvoices = new Map<string, ReservedInvoiceEntry>();
  private readonly activeInvoiceIds = new Set<string>();

  constructor(profile: NetworkProfile, runId: string, store: GateStateStore = new InMemoryGateStateStore()) {
    this.profile = profile;
    this.runId = runId;
    this.store = store;
    const loaded = store.load();
    for (const [k, v] of Object.entries(loaded.lifecycle)) {
      this.lifecycle.set(k, v);
    }
    for (const [k, v] of Object.entries(loaded.reservedInvoices)) {
      this.reservedInvoices.set(k, v);
    }
  }

  private persist(): void {
    this.store.save({
      schemaVersion: '1.0.0',
      lifecycle: Object.fromEntries(this.lifecycle.entries()),
      reservedInvoices: Object.fromEntries(this.reservedInvoices.entries()),
    });
  }

  private async withBadgeLock<T>(canonicalBadgeId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.badgeLocks.get(canonicalBadgeId) ?? Promise.resolve();
    let release!: () => void;
    const next = new Promise<void>((resolve) => {
      release = resolve;
    });
    const chained = prev.then(() => next);
    this.badgeLocks.set(canonicalBadgeId, chained);
    await prev;
    try {
      return await fn();
    } finally {
      release();
      if (this.badgeLocks.get(canonicalBadgeId) === chained) {
        this.badgeLocks.delete(canonicalBadgeId);
      }
    }
  }

  public async setFreezeMode(
    tokenId: string,
    freezeMode: FreezeMode,
    reason: string,
  ): Promise<BadgeLifecycleEntry> {
    const canonicalBadgeId = buildCanonicalBadgeId(this.profile.genesisHash, this.profile.cis8004, tokenId);
    return this.withBadgeLock(canonicalBadgeId, async () => {
      const current = this.lifecycle.get(canonicalBadgeId);
      if (current?.freezeMode === 'REVOKED_PERMANENT' && freezeMode !== 'REVOKED_PERMANENT') {
        throw new Error(`Cannot transition ${canonicalBadgeId} out of terminal REVOKED_PERMANENT state.`);
      }
      const entry: BadgeLifecycleEntry = {
        canonicalBadgeId,
        tokenId,
        network: this.profile.id,
        freezeMode,
        reason,
        updatedAt: new Date().toISOString(),
      };
      this.lifecycle.set(canonicalBadgeId, entry);
      this.persist();
      return entry;
    });
  }

  public getLifecycleEntry(canonicalBadgeId: string): BadgeLifecycleEntry | undefined {
    return this.lifecycle.get(canonicalBadgeId);
  }

  public getReservedInvoice(invoiceId: string): ReservedInvoiceEntry | undefined {
    return this.reservedInvoices.get(invoiceId);
  }

  public listPendingInvoices(): ReservedInvoiceEntry[] {
    return [...this.reservedInvoices.values()].filter(
      (r) => r.status === 'pending_reconcile' || r.status === 'in_flight',
    );
  }

  public countInFlightForBadge(canonicalBadgeId: string): number {
    let count = 0;
    for (const rec of this.reservedInvoices.values()) {
      if (rec.canonicalBadgeId !== canonicalBadgeId) continue;
      if (rec.status === 'in_flight' || rec.status === 'pending_reconcile') {
        count += 1;
      }
    }
    return count;
  }

  /**
   * Reconciles a persisted `pending_reconcile` or `in_flight` invoice using verified on-chain
   * finality or confirmed transaction expiry.
   * - `settled` is an irreversible terminal state (cannot be deleted or overwritten).
   * - If a txHash was already recorded, `finalized_success` must match it (no silent hash overwrite).
   */
  public async reconcilePendingInvoice(
    invoiceId: string,
    outcome:
      | { resolution: 'finalized_success'; txHash: string }
      | { resolution: 'confirmed_failed_or_expired' },
  ): Promise<ReservedInvoiceEntry | null> {
    const existing = this.reservedInvoices.get(invoiceId);
    if (!existing) return null;

    return this.withBadgeLock(existing.canonicalBadgeId, async () => {
      const rec = this.reservedInvoices.get(invoiceId);
      if (!rec) return null;
      if (rec.status === 'settled') {
        throw new Error(`Cannot reconcile invoice ${invoiceId}: already in terminal "settled" state (${rec.txHash ?? 'unknown'}).`);
      }
      if (outcome.resolution === 'finalized_success') {
        if (rec.txHash && rec.txHash !== outcome.txHash) {
          throw new Error(
            `Cannot reconcile invoice ${invoiceId} with mismatched txHash (${outcome.txHash} != recorded ${rec.txHash}).`,
          );
        }
        const updated: ReservedInvoiceEntry = {
          ...rec,
          status: 'settled',
          txHash: outcome.txHash,
          updatedAt: new Date().toISOString(),
        };
        this.reservedInvoices.set(invoiceId, updated);
        this.persist();
        return updated;
      }
      this.reservedInvoices.delete(invoiceId);
      this.persist();
      return null;
    });
  }

  public async settleInvoice(
    req: SettlementPaymentRequest,
    chainLookup: ChainStateLookup,
  ): Promise<SettlementDecisionReceipt> {
    const { invoice, payloadCheck, executeSponsoredSettlement } = req;
    const checkedAt = new Date().toISOString();

    const derivedCanonical = buildCanonicalBadgeId(this.profile.genesisHash, this.profile.cis8004, invoice.tokenId);

    const makeReceipt = (
      decision: SettlementDecisionCode,
      explanation: string,
      opts: {
        ownerBeforeSettlement?: string | null;
        walletBeforeSettlement?: string | null;
        custodyEpochBeforeSettlement?: number | null;
        checkedAtBlockHeight?: number | null;
        sponsorSignAttempted?: boolean;
        submitAttempted?: boolean;
        txHash?: string | null;
      } = {},
    ): SettlementDecisionReceipt => {
      const urls = opts.txHash ? buildExplorerUrls(this.profile, opts.txHash) : null;
      return {
        runId: this.runId,
        invoiceId: invoice.invoiceId,
        invoiceVersion: invoice.version,
        canonicalBadgeId: derivedCanonical,
        enforcementPoint: 'sponsored_settlement_gate',
        killListCheckedAt: checkedAt,
        decision,
        explanation,
        ownerAtAcceptance: invoice.ownerAtAcceptance,
        ownerBeforeSettlement: opts.ownerBeforeSettlement ?? null,
        walletAtAcceptance: invoice.agentWalletAtAcceptance,
        walletBeforeSettlement: opts.walletBeforeSettlement ?? null,
        custodyEpochAtAcceptance: invoice.custodyEpochTransferBlock,
        custodyEpochBeforeSettlement: opts.custodyEpochBeforeSettlement ?? null,
        acceptedAtBlockHeight: invoice.acceptedAtBlockHeight,
        checkedAtBlockHeight: opts.checkedAtBlockHeight ?? null,
        sponsorSignAttempted: opts.sponsorSignAttempted ?? false,
        submitAttempted: opts.submitAttempted ?? false,
        txHash: opts.txHash ?? null,
        explorerUrl: urls?.explorerUrl ?? null,
        ccdscanUrl: urls?.ccdscanUrl ?? null,
      };
    };

    if (invoice.canonicalBadgeId !== derivedCanonical) {
      return makeReceipt(
        'BLOCKED_PAYLOAD_MISMATCH',
        `Invoice canonicalBadgeId (${invoice.canonicalBadgeId}) does not match trusted network badge (${derivedCanonical}).`,
      );
    }

    if (this.activeInvoiceIds.has(invoice.invoiceId)) {
      return makeReceipt(
        'PENDING_RECONCILE',
        `Invoice ${invoice.invoiceId} already has an active settlement attempt in progress.`,
      );
    }
    this.activeInvoiceIds.add(invoice.invoiceId);

    try {
      return await this.withBadgeLock(derivedCanonical, async () => {
        if (payloadCheck.hasMemo) {
          return makeReceipt(
            'BLOCKED_MEMO_FORBIDDEN',
            'Sponsored demo payments forbid on-chain memos to prevent accidental PII exposure on CCDExplorer.',
          );
        }

        if (
          payloadCheck.asset !== 'CCD' ||
          payloadCheck.amountMicroCcd !== invoice.amountMicroCcd ||
          payloadCheck.payTo !== invoice.payTo
        ) {
          return makeReceipt(
            'BLOCKED_PAYLOAD_MISMATCH',
            `Sponsored payload (${payloadCheck.asset} ${payloadCheck.amountMicroCcd} -> ${payloadCheck.payTo.slice(0, 10)}...) does not match accepted invoice (${invoice.amountMicroCcd} -> ${invoice.payTo.slice(0, 10)}...).`,
          );
        }

        const existing = this.reservedInvoices.get(invoice.invoiceId);
        if (existing) {
          if (existing.status === 'settled') {
            return makeReceipt(
              'SETTLED_FINALIZED',
              `Invoice ${invoice.invoiceId} was already settled; returning existing finalized receipt without re-signing.`,
              {
                ownerBeforeSettlement: invoice.ownerAtAcceptance,
                walletBeforeSettlement: invoice.agentWalletAtAcceptance,
                custodyEpochBeforeSettlement: invoice.custodyEpochTransferBlock,
                txHash: existing.txHash,
              },
            );
          }
          return makeReceipt(
            'PENDING_RECONCILE',
            `Invoice ${invoice.invoiceId} has an unresolved settlement attempt; reconcile tx before any retry.`,
            { txHash: existing.txHash },
          );
        }

        const entry = this.lifecycle.get(derivedCanonical);
        if (entry && entry.freezeMode !== 'ACTIVE') {
          return makeReceipt(
            'BLOCKED_KILL_LIST',
            `Sponsor gate blocked payment immediately: badge is in local ${entry.freezeMode} state (${entry.reason}).`,
          );
        }

        const chainRes = await chainLookup.readBadgeState(invoice.tokenId);
        if (!chainRes.ok) {
          return makeReceipt(
            'BLOCKED_CHAIN_UNCONFIRMED',
            `Fail-closed: could not confirm live CIS-8004 state before sponsorship (${chainRes.error}).`,
          );
        }

        const agent = chainRes.agent;
        const h = chainRes.observedBlockHeight;

        if (!agent || agent.status !== 'Active') {
          return makeReceipt(
            'HALTED_BADGE_INACTIVE',
            `Badge #${invoice.tokenId} is ${agent?.status ?? 'missing'} on-chain; sponsorship denied.`,
            {
              ownerBeforeSettlement: agent?.ownerAccount ?? null,
              walletBeforeSettlement: agent?.agentWallet ?? null,
              custodyEpochBeforeSettlement:
                agent?.custodyEpoch.state === 'transferred' ? agent.custodyEpoch.lastTransferBlockHeight : null,
              checkedAtBlockHeight: h,
            },
          );
        }

        if (agent.custodyEpoch.state === 'unknown') {
          return makeReceipt(
            'BLOCKED_CHAIN_UNCONFIRMED',
            `Fail-closed: custody transfer history unavailable (${agent.custodyEpoch.reason}); sponsorship denied.`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: null,
              checkedAtBlockHeight: h,
            },
          );
        }

        const currentEpochBlock =
          agent.custodyEpoch.state === 'transferred' ? agent.custodyEpoch.lastTransferBlockHeight : null;

        if (agent.ownerAccount !== invoice.ownerAtAcceptance) {
          return makeReceipt(
            'HALTED_OWNER_CHANGED',
            `Ownership changed since invoice acceptance (${invoice.ownerAtAcceptance.slice(0, 10)}... -> ${agent.ownerAccount.slice(0, 10)}...). Pre-transfer invoice halted pending manual creditor reassignment.`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
            },
          );
        }

        if (currentEpochBlock !== invoice.custodyEpochTransferBlock) {
          return makeReceipt(
            'HALTED_EPOCH_CHANGED',
            `Badge custody epoch changed (accepted epoch ${String(invoice.custodyEpochTransferBlock)} != current epoch ${String(currentEpochBlock)}). Halted to prevent post-round-trip mispayment.`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
            },
          );
        }

        if (!agent.agentWallet) {
          return makeReceipt(
            'HALTED_WALLET_CLEARED',
            `Badge #${invoice.tokenId} has no agentWallet set on-chain (cleared after transfer).`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: null,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
            },
          );
        }

        if (agent.agentWallet !== invoice.agentWalletAtAcceptance || agent.agentWallet !== invoice.payTo) {
          return makeReceipt(
            'HALTED_WALLET_MISMATCH',
            `Payee wallet mismatch: on-chain agentWallet (${agent.agentWallet.slice(0, 10)}...) does not match accepted invoice payTo (${invoice.payTo.slice(0, 10)}...).`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
            },
          );
        }

        this.reservedInvoices.set(invoice.invoiceId, {
          invoiceId: invoice.invoiceId,
          canonicalBadgeId: derivedCanonical,
          status: 'in_flight',
          txHash: null,
          expiryIso: payloadCheck.expiryIso ?? null,
          updatedAt: new Date().toISOString(),
        });
        this.persist();

        try {
          const exec = await executeSponsoredSettlement();
          if (exec.success && exec.txHash) {
            this.reservedInvoices.set(invoice.invoiceId, {
              invoiceId: invoice.invoiceId,
              canonicalBadgeId: derivedCanonical,
              status: 'settled',
              txHash: exec.txHash,
              expiryIso: payloadCheck.expiryIso ?? null,
              updatedAt: new Date().toISOString(),
            });
            this.persist();
            return makeReceipt(
              'SETTLED_FINALIZED',
              `Sponsored V1 x402 settlement finalized on Concordium (${invoice.amountMicroCcd} microCCD to ${invoice.payTo.slice(0, 10)}...).`,
              {
                ownerBeforeSettlement: agent.ownerAccount,
                walletBeforeSettlement: agent.agentWallet,
                custodyEpochBeforeSettlement: currentEpochBlock,
                checkedAtBlockHeight: exec.blockHeight ?? h,
                sponsorSignAttempted: true,
                submitAttempted: true,
                txHash: exec.txHash,
              },
            );
          }

          if (exec.preSubmitRejected && !exec.txHash && !exec.timedOutAfterBroadcast) {
            this.reservedInvoices.delete(invoice.invoiceId);
            this.persist();
            return makeReceipt(
              'BLOCKED_CHAIN_UNCONFIRMED',
              `Sponsored settlement rejected before broadcast: ${exec.errorReason ?? 'pre-submit validation failed'}.`,
              {
                ownerBeforeSettlement: agent.ownerAccount,
                walletBeforeSettlement: agent.agentWallet,
                custodyEpochBeforeSettlement: currentEpochBlock,
                checkedAtBlockHeight: h,
                sponsorSignAttempted: false,
                submitAttempted: false,
              },
            );
          }

          this.reservedInvoices.set(invoice.invoiceId, {
            invoiceId: invoice.invoiceId,
            canonicalBadgeId: derivedCanonical,
            status: 'pending_reconcile',
            txHash: exec.txHash,
            expiryIso: payloadCheck.expiryIso ?? null,
            updatedAt: new Date().toISOString(),
          });
          this.persist();
          return makeReceipt(
            'PENDING_RECONCILE',
            `Settlement broadcast outcome unconfirmed (${exec.errorReason ?? 'uncertain submit'}); invoice locked until tx reconciliation completes.`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
              sponsorSignAttempted: true,
              submitAttempted: true,
              txHash: exec.txHash,
            },
          );
        } catch (err) {
          this.reservedInvoices.set(invoice.invoiceId, {
            invoiceId: invoice.invoiceId,
            canonicalBadgeId: derivedCanonical,
            status: 'pending_reconcile',
            txHash: null,
            expiryIso: payloadCheck.expiryIso ?? null,
            updatedAt: new Date().toISOString(),
          });
          this.persist();
          return makeReceipt(
            'PENDING_RECONCILE',
            `Sponsor execution threw unexpectedly; locked for manual reconciliation (${err instanceof Error ? err.message : String(err)}).`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
              sponsorSignAttempted: true,
              submitAttempted: true,
            },
          );
        }
      });
    } finally {
      this.activeInvoiceIds.delete(invoice.invoiceId);
    }
  }
}
