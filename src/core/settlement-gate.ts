import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync } from 'node:fs';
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
  save(state: GatePersistedState, deletedInvoiceIds?: string[]): void;
}

const VALID_FREEZE_MODES = new Set<FreezeMode>([
  'ACTIVE',
  'FROZEN_OFFBOARDING',
  'REVOKED_PERMANENT',
  'FROZEN_TRANSFERRING',
]);

const VALID_RESERVATION_STATUSES = new Set<ReservedInvoiceEntry['status']>([
  'in_flight',
  'settled',
  'pending_reconcile',
]);

function validateLifecycleEntry(key: string, val: unknown, src: string): BadgeLifecycleEntry {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new Error(`Corrupt gate state (${src}): lifecycle["${key}"] must be an object.`);
  }
  const r = val as Record<string, unknown>;
  if (
    typeof r.canonicalBadgeId !== 'string' ||
    typeof r.tokenId !== 'string' ||
    (r.network !== 'testnet' && r.network !== 'mainnet') ||
    typeof r.freezeMode !== 'string' ||
    !VALID_FREEZE_MODES.has(r.freezeMode as FreezeMode) ||
    typeof r.reason !== 'string' ||
    typeof r.updatedAt !== 'string'
  ) {
    throw new Error(`Corrupt gate state (${src}): invalid lifecycle entry for "${key}".`);
  }
  return {
    canonicalBadgeId: r.canonicalBadgeId,
    tokenId: r.tokenId,
    network: r.network,
    freezeMode: r.freezeMode as FreezeMode,
    reason: r.reason,
    updatedAt: r.updatedAt,
  };
}

function validateReservedEntry(key: string, val: unknown, src: string): ReservedInvoiceEntry {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new Error(`Corrupt gate state (${src}): reservedInvoices["${key}"] must be an object.`);
  }
  const r = val as Record<string, unknown>;
  if (
    typeof r.invoiceId !== 'string' ||
    typeof r.canonicalBadgeId !== 'string' ||
    typeof r.status !== 'string' ||
    !VALID_RESERVATION_STATUSES.has(r.status as ReservedInvoiceEntry['status']) ||
    (r.txHash !== null && typeof r.txHash !== 'string') ||
    (r.expiryIso !== null && typeof r.expiryIso !== 'string') ||
    typeof r.updatedAt !== 'string'
  ) {
    throw new Error(`Corrupt gate state (${src}): invalid reservedInvoice entry for "${key}".`);
  }
  return {
    invoiceId: r.invoiceId,
    canonicalBadgeId: r.canonicalBadgeId,
    status: r.status as ReservedInvoiceEntry['status'],
    txHash: r.txHash,
    expiryIso: r.expiryIso,
    updatedAt: r.updatedAt,
  };
}

function parsePersistedState(raw: unknown, src: string): GatePersistedState {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error(`Corrupt gate state (${src}): expected JSON object.`);
  }
  const rec = raw as Record<string, unknown>;
  if (rec.schemaVersion !== '1.0.0') {
    throw new Error(`Unsupported gate state schemaVersion "${String(rec.schemaVersion)}" in ${src}.`);
  }
  if (!rec.lifecycle || typeof rec.lifecycle !== 'object' || Array.isArray(rec.lifecycle)) {
    throw new Error(`Corrupt gate state (${src}): missing lifecycle map.`);
  }
  if (!rec.reservedInvoices || typeof rec.reservedInvoices !== 'object' || Array.isArray(rec.reservedInvoices)) {
    throw new Error(`Corrupt gate state (${src}): missing reservedInvoices map.`);
  }

  const lifecycle: Record<string, BadgeLifecycleEntry> = {};
  for (const [k, v] of Object.entries(rec.lifecycle as Record<string, unknown>)) {
    lifecycle[k] = validateLifecycleEntry(k, v, src);
  }
  const reservedInvoices: Record<string, ReservedInvoiceEntry> = {};
  for (const [k, v] of Object.entries(rec.reservedInvoices as Record<string, unknown>)) {
    reservedInvoices[k] = validateReservedEntry(k, v, src);
  }
  return { schemaVersion: '1.0.0', lifecycle, reservedInvoices };
}

/**
 * Monotonic merge between disk state and incoming snapshot so concurrent processes
 * (e.g. reconcile vs emergency offboard) can NEVER clobber `REVOKED_PERMANENT` or `settled`.
 */
function mergeMonotonicState(
  disk: GatePersistedState,
  incoming: GatePersistedState,
  deletedInvoiceIds: string[],
): GatePersistedState {
  const deletedSet = new Set(deletedInvoiceIds);
  const mergedLifecycle: Record<string, BadgeLifecycleEntry> = { ...disk.lifecycle };
  for (const [k, v] of Object.entries(incoming.lifecycle)) {
    const prev = mergedLifecycle[k];
    if (prev?.freezeMode === 'REVOKED_PERMANENT') {
      continue;
    }
    if (!prev || v.freezeMode === 'REVOKED_PERMANENT' || v.updatedAt >= prev.updatedAt) {
      mergedLifecycle[k] = v;
    }
  }

  const mergedInvoices: Record<string, ReservedInvoiceEntry> = { ...disk.reservedInvoices };
  for (const delId of deletedSet) {
    if (mergedInvoices[delId]?.status !== 'settled') {
      delete mergedInvoices[delId];
    }
  }
  for (const [k, v] of Object.entries(incoming.reservedInvoices)) {
    const prev = mergedInvoices[k];
    if (prev?.status === 'settled') {
      continue;
    }
    if (!prev || v.status === 'settled' || v.updatedAt >= prev.updatedAt) {
      mergedInvoices[k] = v;
    }
  }

  return {
    schemaVersion: '1.0.0',
    lifecycle: mergedLifecycle,
    reservedInvoices: mergedInvoices,
  };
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

  public save(state: GatePersistedState, deletedInvoiceIds: string[] = []): void {
    this.snapshot = mergeMonotonicState(this.snapshot, state, deletedInvoiceIds);
  }
}

/**
 * Lockfile-protected atomic file-backed state store (exclusive `.lock` + monotonic disk merge
 * + temp-file rename). Validates every entry on load; concurrent writers never lose
 * `REVOKED_PERMANENT` or `settled` terminal entries.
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
    return parsePersistedState(raw, this.filePath);
  }

  private withFileLock<T>(fn: () => T): T {
    mkdirSync(dirname(this.filePath), { recursive: true });
    const lockPath = `${this.filePath}.lock`;
    const deadline = Date.now() + 5_000;
    let fd: number | null = null;
    while (fd === null) {
      try {
        fd = openSync(lockPath, 'wx', 0o600);
      } catch {
        if (Date.now() > deadline) {
          throw new Error(`Timed out acquiring gate state file lock (${lockPath}).`);
        }
        // Brief synchronous spin-yield via Atomics.wait
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
      }
    }
    try {
      return fn();
    } finally {
      closeSync(fd);
      try {
        unlinkSync(lockPath);
      } catch {
        // ignore if already removed
      }
    }
  }

  public save(state: GatePersistedState, deletedInvoiceIds: string[] = []): void {
    this.withFileLock(() => {
      const disk = this.load();
      const merged = mergeMonotonicState(disk, state, deletedInvoiceIds);
      const tmpPath = `${this.filePath}.tmp-${process.pid}-${Date.now()}`;
      writeFileSync(tmpPath, `${JSON.stringify(merged, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
      renameSync(tmpPath, this.filePath);
    });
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
  preSubmitRejected?: boolean;
  timedOutAfterBroadcast?: boolean;
  errorReason?: string;
}

export interface SettlementPaymentRequest {
  invoice: InvoiceSnapshot;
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
 * Creates a new versioned invoice ONLY from a confirmed halted invoice with a required
 * `SponsoredSettlementGate` check confirming no settled or pending reservation exists.
 */
export function reassignInvoiceCreditor(
  haltedInvoice: InvoiceSnapshot,
  opts: {
    gate: SponsoredSettlementGate;
    newInvoiceId: string;
    newOwnerAccount: string;
    newAgentWallet: string;
    newCustodyEpochTransferBlock: number | null;
    newCustodyEpochEventId?: string | null;
    acceptedAtBlockHeight: number | null;
    reassignedAt?: string;
  },
): { supersededOriginal: InvoiceSnapshot; reassignedInvoice: InvoiceSnapshot } {
  if (haltedInvoice.status !== 'halted') {
    throw new Error(
      `Cannot reassign invoice ${haltedInvoice.invoiceId}: status must be "halted" (observed "${String(haltedInvoice.status)}").`,
    );
  }
  const reserved = opts.gate.getReservedInvoice(haltedInvoice.invoiceId);
  if (reserved) {
    throw new Error(
      `Cannot reassign invoice ${haltedInvoice.invoiceId}: reservation already exists in state "${reserved.status}".`,
    );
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
    ...(opts.newCustodyEpochEventId !== undefined ? { custodyEpochEventId: opts.newCustodyEpochEventId } : {}),
    acceptedAtBlockHeight: opts.acceptedAtBlockHeight,
    acceptedAt: opts.reassignedAt ?? new Date().toISOString(),
    status: 'open',
    settlementAttempt: 0,
    reassignedFromInvoiceId: haltedInvoice.invoiceId,
  };
  return { supersededOriginal, reassignedInvoice };
}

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
    this.reloadFromStore();
  }

  private reloadFromStore(): void {
    const loaded = this.store.load();
    this.lifecycle.clear();
    for (const [k, v] of Object.entries(loaded.lifecycle)) {
      this.lifecycle.set(k, v);
    }
    this.reservedInvoices.clear();
    for (const [k, v] of Object.entries(loaded.reservedInvoices)) {
      this.reservedInvoices.set(k, v);
    }
  }

  private persist(deletedInvoiceIds: string[] = []): void {
    this.store.save(
      {
        schemaVersion: '1.0.0',
        lifecycle: Object.fromEntries(this.lifecycle.entries()),
        reservedInvoices: Object.fromEntries(this.reservedInvoices.entries()),
      },
      deletedInvoiceIds,
    );
    this.reloadFromStore();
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
      this.reloadFromStore();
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
      return this.lifecycle.get(canonicalBadgeId) ?? entry;
    });
  }

  public getLifecycleEntry(canonicalBadgeId: string): BadgeLifecycleEntry | undefined {
    this.reloadFromStore();
    return this.lifecycle.get(canonicalBadgeId);
  }

  public getReservedInvoice(invoiceId: string): ReservedInvoiceEntry | undefined {
    this.reloadFromStore();
    return this.reservedInvoices.get(invoiceId);
  }

  public listPendingInvoices(): ReservedInvoiceEntry[] {
    this.reloadFromStore();
    return [...this.reservedInvoices.values()].filter(
      (r) => r.status === 'pending_reconcile' || r.status === 'in_flight',
    );
  }

  public countInFlightForBadge(canonicalBadgeId: string): number {
    this.reloadFromStore();
    let count = 0;
    for (const rec of this.reservedInvoices.values()) {
      if (rec.canonicalBadgeId !== canonicalBadgeId) continue;
      if (rec.status === 'in_flight' || rec.status === 'pending_reconcile') {
        count += 1;
      }
    }
    return count;
  }

  public async reconcilePendingInvoice(
    invoiceId: string,
    outcome:
      | { resolution: 'finalized_success'; txHash: string }
      | { resolution: 'confirmed_failed_or_expired' },
  ): Promise<ReservedInvoiceEntry | null> {
    this.reloadFromStore();
    const existing = this.reservedInvoices.get(invoiceId);
    if (!existing) return null;

    return this.withBadgeLock(existing.canonicalBadgeId, async () => {
      this.reloadFromStore();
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
        return this.reservedInvoices.get(invoiceId) ?? updated;
      }
      this.reservedInvoices.delete(invoiceId);
      this.persist([invoiceId]);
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
        this.reloadFromStore();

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
        const currentEpochEventId =
          agent.custodyEpoch.state === 'transferred' ? (agent.custodyEpoch.lastTransferEventId ?? null) : null;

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

        const eventIdMismatch =
          invoice.custodyEpochEventId !== undefined &&
          currentEpochEventId !== invoice.custodyEpochEventId;

        if (currentEpochBlock !== invoice.custodyEpochTransferBlock || eventIdMismatch) {
          return makeReceipt(
            'HALTED_EPOCH_CHANGED',
            `Badge custody epoch changed (accepted epoch ${String(invoice.custodyEpochTransferBlock)}/${String(invoice.custodyEpochEventId ?? 'none')} != current epoch ${String(currentEpochBlock)}/${String(currentEpochEventId ?? 'none')}). Halted to prevent post-round-trip mispayment.`,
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
            this.persist([invoice.invoiceId]);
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
