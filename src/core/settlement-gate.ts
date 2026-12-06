import type {
  BadgeLifecycleEntry,
  FreezeMode,
  InvoiceSnapshot,
  NetworkProfile,
  OnChainAgentRecord,
  SettlementDecisionCode,
  SettlementDecisionReceipt,
} from './types';
import { buildExplorerUrls } from './canonical';

export interface SettlementExecutionResult {
  success: boolean;
  txHash: string | null;
  blockHeight: number | null;
  timedOutAfterBroadcast?: boolean;
  errorReason?: string;
}

export interface SettlementPaymentRequest {
  invoice: InvoiceSnapshot;
  hasMemo: boolean;
  executeSponsoredSettlement: () => Promise<SettlementExecutionResult>;
}

export interface ChainStateLookup {
  readBadgeState(tokenId: string): Promise<{
    ok: true;
    agent: OnChainAgentRecord | null;
    observedBlockHeight: number | null;
  } | { ok: false; error: string }>;
}

/**
 * Single enforcement boundary wrapping `@x402/concordium` sponsor signing & submission.
 * - Serializes freeze/offboard/transfer mutations and sponsor settlements per `canonicalBadgeId`.
 * - Atomically reserves each `invoiceId` before sponsor signing to prevent double-pay on timeouts.
 * - Rejects `transferWithMemo` payloads in demo mode (zero PII memo leak).
 * - Enforces owner, wallet, AND custody-epoch transfer block equality (blocks `A -> B -> A` replay).
 */
export class SponsoredSettlementGate {
  private readonly profile: NetworkProfile;
  private readonly runId: string;
  private readonly lifecycle = new Map<string, BadgeLifecycleEntry>();
  private readonly badgeLocks = new Map<string, Promise<void>>();
  private readonly reservedInvoices = new Map<
    string,
    { status: 'in_flight' | 'settled' | 'pending_reconcile'; txHash: string | null }
  >();

  constructor(profile: NetworkProfile, runId: string) {
    this.profile = profile;
    this.runId = runId;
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
    canonicalBadgeId: string,
    tokenId: string,
    freezeMode: FreezeMode,
    reason: string,
  ): Promise<BadgeLifecycleEntry> {
    return this.withBadgeLock(canonicalBadgeId, async () => {
      const entry: BadgeLifecycleEntry = {
        canonicalBadgeId,
        tokenId,
        network: this.profile.id,
        freezeMode,
        reason,
        updatedAt: new Date().toISOString(),
      };
      this.lifecycle.set(canonicalBadgeId, entry);
      return entry;
    });
  }

  public getLifecycleEntry(canonicalBadgeId: string): BadgeLifecycleEntry | undefined {
    return this.lifecycle.get(canonicalBadgeId);
  }

  public countInFlightForBadge(invoices: InvoiceSnapshot[], canonicalBadgeId: string): number {
    let count = 0;
    for (const inv of invoices) {
      if (inv.canonicalBadgeId !== canonicalBadgeId) continue;
      const rec = this.reservedInvoices.get(inv.invoiceId);
      if (rec && (rec.status === 'in_flight' || rec.status === 'pending_reconcile')) {
        count += 1;
      }
    }
    return count;
  }

  public async settleInvoice(
    req: SettlementPaymentRequest,
    chainLookup: ChainStateLookup,
  ): Promise<SettlementDecisionReceipt> {
    const { invoice, hasMemo, executeSponsoredSettlement } = req;
    const checkedAt = new Date().toISOString();

    return this.withBadgeLock(invoice.canonicalBadgeId, async () => {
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
          canonicalBadgeId: invoice.canonicalBadgeId,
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

      // 1. Seat 7 privacy guardrail: reject transferWithMemo on demo sponsored payments.
      if (hasMemo) {
        return makeReceipt(
          'BLOCKED_MEMO_FORBIDDEN',
          'Sponsored demo payments forbid on-chain memos to prevent accidental PII exposure on CCDExplorer.',
        );
      }

      // 2. Idempotency guard: prevent duplicate settlement on retries or unresolved timeouts.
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

      // 3. Hot-path local freeze / kill-list check (serialized with offboard/transfer).
      const entry = this.lifecycle.get(invoice.canonicalBadgeId);
      if (entry && entry.freezeMode !== 'ACTIVE') {
        return makeReceipt(
          'BLOCKED_KILL_LIST',
          `Sponsor gate blocked payment immediately: badge is in local ${entry.freezeMode} state (${entry.reason}).`,
        );
      }

      // 4. Fresh on-chain readback before sponsor signing.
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
            custodyEpochBeforeSettlement: agent?.lastTransferBlockHeight ?? null,
            checkedAtBlockHeight: h,
          },
        );
      }

      if (agent.ownerAccount !== invoice.ownerAtAcceptance) {
        return makeReceipt(
          'HALTED_OWNER_CHANGED',
          `Ownership changed since invoice acceptance (${invoice.ownerAtAcceptance.slice(0, 10)}... -> ${agent.ownerAccount.slice(0, 10)}...). Pre-transfer invoice halted pending manual creditor reassignment.`,
          {
            ownerBeforeSettlement: agent.ownerAccount,
            walletBeforeSettlement: agent.agentWallet,
            custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
            checkedAtBlockHeight: h,
          },
        );
      }

      // Catches A -> B -> A round-trip ownership transfers where owner & wallet match again!
      if (agent.lastTransferBlockHeight !== invoice.custodyEpochTransferBlock) {
        return makeReceipt(
          'HALTED_EPOCH_CHANGED',
          `Badge custody epoch changed (accepted epoch ${String(invoice.custodyEpochTransferBlock)} != current epoch ${String(agent.lastTransferBlockHeight)}). Halted to prevent post-round-trip mispayment.`,
          {
            ownerBeforeSettlement: agent.ownerAccount,
            walletBeforeSettlement: agent.agentWallet,
            custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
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
            custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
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
            custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
            checkedAtBlockHeight: h,
          },
        );
      }

      // 5. Reserve invoice atomically, then co-sign & broadcast via x402 sponsor.
      this.reservedInvoices.set(invoice.invoiceId, { status: 'in_flight', txHash: null });

      try {
        const exec = await executeSponsoredSettlement();
        if (exec.success && exec.txHash) {
          this.reservedInvoices.set(invoice.invoiceId, { status: 'settled', txHash: exec.txHash });
          return makeReceipt(
            'SETTLED_FINALIZED',
            `Sponsored V1 x402 settlement finalized on Concordium (${invoice.amountMicroCcd} microCCD to ${invoice.payTo.slice(0, 10)}...).`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
              checkedAtBlockHeight: exec.blockHeight ?? h,
              sponsorSignAttempted: true,
              submitAttempted: true,
              txHash: exec.txHash,
            },
          );
        }

        if (exec.timedOutAfterBroadcast || exec.txHash) {
          this.reservedInvoices.set(invoice.invoiceId, { status: 'pending_reconcile', txHash: exec.txHash });
          return makeReceipt(
            'PENDING_RECONCILE',
            `Settlement broadcast outcome unconfirmed (${exec.errorReason ?? 'timeout'}); invoice locked until tx reconciliation completes.`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
              checkedAtBlockHeight: h,
              sponsorSignAttempted: true,
              submitAttempted: true,
              txHash: exec.txHash,
            },
          );
        }

        // Confirmed non-broadcast failure: release reservation cleanly.
        this.reservedInvoices.delete(invoice.invoiceId);
        return makeReceipt(
          'BLOCKED_CHAIN_UNCONFIRMED',
          `Sponsored settlement failed before finalization: ${exec.errorReason ?? 'unknown error'}.`,
          {
            ownerBeforeSettlement: agent.ownerAccount,
            walletBeforeSettlement: agent.agentWallet,
            custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
            checkedAtBlockHeight: h,
            sponsorSignAttempted: true,
            submitAttempted: false,
          },
        );
      } catch (err) {
        this.reservedInvoices.set(invoice.invoiceId, { status: 'pending_reconcile', txHash: null });
        return makeReceipt(
          'PENDING_RECONCILE',
          `Sponsor execution threw unexpectedly; locked for manual reconciliation (${err instanceof Error ? err.message : String(err)}).`,
          {
            ownerBeforeSettlement: agent.ownerAccount,
            walletBeforeSettlement: agent.agentWallet,
            custodyEpochBeforeSettlement: agent.lastTransferBlockHeight,
            checkedAtBlockHeight: h,
            sponsorSignAttempted: true,
            submitAttempted: true,
          },
        );
      }
    });
  }
}
