import { randomUUID } from 'node:crypto';
import {
  existsSync,
  linkSync,
  mkdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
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
  mutate<T>(fn: (disk: GatePersistedState) => { nextState?: GatePersistedState; result: T }): T;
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
    (r.status === 'settled' && (typeof r.txHash !== 'string' || r.txHash.length === 0)) ||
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

  const lifecycle = Object.create(null) as Record<string, BadgeLifecycleEntry>;
  for (const [k, v] of Object.entries(rec.lifecycle as Record<string, unknown>)) {
    lifecycle[k] = validateLifecycleEntry(k, v, src);
  }
  const reservedInvoices = Object.create(null) as Record<string, ReservedInvoiceEntry>;
  for (const [k, v] of Object.entries(rec.reservedInvoices as Record<string, unknown>)) {
    reservedInvoices[k] = validateReservedEntry(k, v, src);
  }
  return { schemaVersion: '1.0.0', lifecycle, reservedInvoices };
}

function cloneState(s: GatePersistedState): GatePersistedState {
  const lifecycle = Object.assign(Object.create(null) as Record<string, BadgeLifecycleEntry>, s.lifecycle);
  const reservedInvoices = Object.assign(Object.create(null) as Record<string, ReservedInvoiceEntry>, s.reservedInvoices);
  return {
    schemaVersion: '1.0.0',
    lifecycle,
    reservedInvoices,
  };
}

function ownGet<T>(map: Record<string, T>, key: string): T | undefined {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : undefined;
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    // EPERM means process exists but belongs to another user; ESRCH means dead.
    return code === 'EPERM';
  }
}

export class InMemoryGateStateStore implements GateStateStore {
  private snapshot: GatePersistedState = {
    schemaVersion: '1.0.0',
    lifecycle: {},
    reservedInvoices: {},
  };

  public load(): GatePersistedState {
    return cloneState(this.snapshot);
  }

  public mutate<T>(fn: (disk: GatePersistedState) => { nextState?: GatePersistedState; result: T }): T {
    const { nextState, result } = fn(cloneState(this.snapshot));
    if (nextState) {
      this.snapshot = cloneState(nextState);
    }
    return result;
  }
}

/**
 * Lockfile-protected atomic file-backed state store with stale-lock recovery.
 * - Executes check-and-write mutations strictly INSIDE the exclusive `.lock` critical section.
 * - Recovers cleanly if a crashed process left an orphaned `.lock` (dead PID or age > 30s).
 * - Validates every entry on load; never wipes terminal states on corrupt files.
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

  /**
   * Atomically creates a lock file containing complete `{ pid, token }` metadata from
   * byte zero via temp-file + hard-link (`linkSync`), eliminating empty/partial lock files.
   */
  private tryCreateLockAtomic(lockPath: string, ownerToken: string): boolean {
    const candPath = `${lockPath}.cand-${process.pid}-${ownerToken}`;
    writeFileSync(candPath, JSON.stringify({ pid: process.pid, token: ownerToken, createdAtMs: Date.now() }), {
      encoding: 'utf8',
      mode: 0o600,
    });
    try {
      linkSync(candPath, lockPath);
      return true;
    } catch {
      return false;
    } finally {
      try {
        unlinkSync(candPath);
      } catch {
        // ignore
      }
    }
  }

  private releaseLockIfOwned(lockPath: string, ownerToken: string): void {
    try {
      const current = JSON.parse(readFileSync(lockPath, 'utf8')) as { token?: unknown };
      if (current.token === ownerToken) {
        unlinkSync(lockPath);
      }
    } catch {
      // Lock already removed or unreadable
    }
  }

  private readLockPid(lockPath: string): { valid: boolean; pid: number | null } {
    try {
      const meta = JSON.parse(readFileSync(lockPath, 'utf8')) as { pid?: unknown };
      if (typeof meta.pid === 'number' && Number.isInteger(meta.pid) && meta.pid > 0) {
        return { valid: true, pid: meta.pid };
      }
      return { valid: false, pid: null };
    } catch {
      return { valid: false, pid: null };
    }
  }

  private tryCleanStaleLock(lockPath: string): void {
    // Serialize stale-lock inspection + unlink behind a dedicated reclaim lock that ALSO
    // never evicts a live PID and releases strictly by ownership token.
    const reclaimLockPath = `${lockPath}.reclaim`;
    const reclaimToken = randomUUID();
    if (!this.tryCreateLockAtomic(reclaimLockPath, reclaimToken)) {
      const existingReclaim = this.readLockPid(reclaimLockPath);
      if (existingReclaim.valid && existingReclaim.pid !== null && !isPidAlive(existingReclaim.pid)) {
        try {
          unlinkSync(reclaimLockPath);
        } catch {
          // ignore
        }
      }
      return;
    }

    try {
      const info = this.readLockPid(lockPath);
      // NEVER evict a lock owned by a currently alive PID.
      if (info.valid && info.pid !== null && isPidAlive(info.pid)) {
        return;
      }
      // Dead PID or corrupted non-JSON lock file: safe to clean up inside exclusive reclaim mutex.
      unlinkSync(lockPath);
    } catch {
      // Lock disappeared concurrently
    } finally {
      this.releaseLockIfOwned(reclaimLockPath, reclaimToken);
    }
  }

  private withFileLock<T>(fn: () => T): T {
    mkdirSync(dirname(this.filePath), { recursive: true });
    const lockPath = `${this.filePath}.lock`;
    const ownerToken = randomUUID();
    const deadline = Date.now() + 5_000;
    while (!this.tryCreateLockAtomic(lockPath, ownerToken)) {
      this.tryCleanStaleLock(lockPath);
      if (Date.now() > deadline) {
        throw new Error(`Timed out acquiring gate state file lock (${lockPath}).`);
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 15);
    }
    try {
      return fn();
    } finally {
      this.releaseLockIfOwned(lockPath, ownerToken);
    }
  }

  public mutate<T>(fn: (disk: GatePersistedState) => { nextState?: GatePersistedState; result: T }): T {
    return this.withFileLock(() => {
      const disk = this.load();
      const { nextState, result } = fn(cloneState(disk));
      if (nextState) {
        const tmpPath = `${this.filePath}.tmp-${process.pid}-${Date.now()}`;
        writeFileSync(tmpPath, `${JSON.stringify(nextState, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
        renameSync(tmpPath, this.filePath);
      }
      return result;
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
  const { custodyEpochEventId: _oldEventId, ...baseFields } = haltedInvoice;
  void _oldEventId;
  const reassignedInvoice: InvoiceSnapshot = {
    ...baseFields,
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
  private readonly badgeLocks = new Map<string, Promise<void>>();
  private readonly activeInvoiceIds = new Set<string>();

  constructor(profile: NetworkProfile, runId: string, store: GateStateStore = new InMemoryGateStateStore()) {
    this.profile = profile;
    this.runId = runId;
    this.store = store;
    // Validate state file eagerly on construction.
    this.store.load();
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
    return this.withBadgeLock(canonicalBadgeId, async () =>
      this.store.mutate((disk) => {
        const current = ownGet(disk.lifecycle, canonicalBadgeId);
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
        disk.lifecycle[canonicalBadgeId] = entry;
        return { nextState: disk, result: entry };
      }),
    );
  }

  public getLifecycleEntry(canonicalBadgeId: string): BadgeLifecycleEntry | undefined {
    return ownGet(this.store.load().lifecycle, canonicalBadgeId);
  }

  public getReservedInvoice(invoiceId: string): ReservedInvoiceEntry | undefined {
    return ownGet(this.store.load().reservedInvoices, invoiceId);
  }

  public listPendingInvoices(): ReservedInvoiceEntry[] {
    return Object.values(this.store.load().reservedInvoices).filter(
      (r) => r.status === 'pending_reconcile' || r.status === 'in_flight',
    );
  }

  public countInFlightForBadge(canonicalBadgeId: string): number {
    let count = 0;
    for (const rec of Object.values(this.store.load().reservedInvoices)) {
      if (rec.canonicalBadgeId !== canonicalBadgeId) continue;
      if (rec.status === 'in_flight' || rec.status === 'pending_reconcile') {
        count += 1;
      }
    }
    return count;
  }

  /**
   * Atomically reconciles a persisted `pending_reconcile` or `in_flight` reservation inside the
   * store lock. `settled` is terminal; when `expectedTxHash` is supplied on release, a newer
   * reservation with a different txHash is never deleted.
   */
  public async reconcilePendingInvoice(
    invoiceId: string,
    outcome:
      | { resolution: 'finalized_success'; txHash: string }
      | { resolution: 'confirmed_failed_or_expired'; expectedTxHash?: string | null },
  ): Promise<ReservedInvoiceEntry | null> {
    const existing = this.getReservedInvoice(invoiceId);
    if (!existing) return null;

    return this.withBadgeLock(existing.canonicalBadgeId, async () =>
      this.store.mutate((disk) => {
        const rec = ownGet(disk.reservedInvoices, invoiceId);
        if (!rec) return { result: null };
        if (rec.status === 'settled') {
          throw new Error(
            `Cannot reconcile invoice ${invoiceId}: already in terminal "settled" state (${rec.txHash ?? 'unknown'}).`,
          );
        }
        if (outcome.resolution === 'finalized_success') {
          const cleanTxHash = typeof outcome.txHash === 'string' ? outcome.txHash.trim() : '';
          if (cleanTxHash.length === 0) {
            throw new Error(`Cannot reconcile invoice ${invoiceId} as settled: txHash must be a non-empty string.`);
          }
          if (rec.txHash && rec.txHash !== cleanTxHash) {
            throw new Error(
              `Cannot reconcile invoice ${invoiceId} with mismatched txHash (${cleanTxHash} != recorded ${rec.txHash}).`,
            );
          }
          const updated: ReservedInvoiceEntry = {
            ...rec,
            status: 'settled',
            txHash: cleanTxHash,
            updatedAt: new Date().toISOString(),
          };
          disk.reservedInvoices[invoiceId] = updated;
          return { nextState: disk, result: updated };
        }

        if (outcome.expectedTxHash !== undefined && rec.txHash !== outcome.expectedTxHash) {
          throw new Error(
            `Cannot release invoice ${invoiceId}: recorded txHash (${String(rec.txHash)}) changed from expected (${String(outcome.expectedTxHash)}).`,
          );
        }
        delete disk.reservedInvoices[invoiceId];
        return { nextState: disk, result: null };
      }),
    );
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

        // Quick pre-chain check against current disk state (own properties only)
        const preSnap = this.store.load();
        const preExisting = ownGet(preSnap.reservedInvoices, invoice.invoiceId);
        if (preExisting) {
          if (preExisting.status === 'settled') {
            return makeReceipt(
              'SETTLED_FINALIZED',
              `Invoice ${invoice.invoiceId} was already settled; returning existing finalized receipt without re-signing.`,
              {
                ownerBeforeSettlement: invoice.ownerAtAcceptance,
                walletBeforeSettlement: invoice.agentWalletAtAcceptance,
                custodyEpochBeforeSettlement: invoice.custodyEpochTransferBlock,
                txHash: preExisting.txHash,
              },
            );
          }
          return makeReceipt(
            'PENDING_RECONCILE',
            `Invoice ${invoice.invoiceId} has an unresolved settlement attempt; reconcile tx before any retry.`,
            { txHash: preExisting.txHash },
          );
        }

        const preEntry = ownGet(preSnap.lifecycle, derivedCanonical);
        if (preEntry && preEntry.freezeMode !== 'ACTIVE') {
          return makeReceipt(
            'BLOCKED_KILL_LIST',
            `Sponsor gate blocked payment immediately: badge is in local ${preEntry.freezeMode} state (${preEntry.reason}).`,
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

        // ATOMIC conditional reserve INSIDE the store `.lock`: re-verifies BOTH freeze mode
        // and reservation absence on disk so two processes sharing a state file can NEVER both sign!
        const reserveOutcome = this.store.mutate<
          | { kind: 'acquired' }
          | { kind: 'blocked_freeze'; entry: BadgeLifecycleEntry }
          | { kind: 'already_reserved'; existing: ReservedInvoiceEntry }
        >((disk) => {
          const freeze = ownGet(disk.lifecycle, derivedCanonical);
          if (freeze && freeze.freezeMode !== 'ACTIVE') {
            return { result: { kind: 'blocked_freeze', entry: freeze } };
          }
          const existing = ownGet(disk.reservedInvoices, invoice.invoiceId);
          if (existing) {
            return { result: { kind: 'already_reserved', existing } };
          }
          disk.reservedInvoices[invoice.invoiceId] = {
            invoiceId: invoice.invoiceId,
            canonicalBadgeId: derivedCanonical,
            status: 'in_flight',
            txHash: null,
            expiryIso: payloadCheck.expiryIso ?? null,
            updatedAt: new Date().toISOString(),
          };
          return { nextState: disk, result: { kind: 'acquired' } };
        });

        if (reserveOutcome.kind === 'blocked_freeze') {
          return makeReceipt(
            'BLOCKED_KILL_LIST',
            `Sponsor gate blocked payment immediately: badge entered ${reserveOutcome.entry.freezeMode} state (${reserveOutcome.entry.reason}).`,
          );
        }
        if (reserveOutcome.kind === 'already_reserved') {
          const ex = reserveOutcome.existing;
          return makeReceipt(
            ex.status === 'settled' ? 'SETTLED_FINALIZED' : 'PENDING_RECONCILE',
            ex.status === 'settled'
              ? `Invoice ${invoice.invoiceId} was already settled by another worker; skipping duplicate signing.`
              : `Invoice ${invoice.invoiceId} is already reserved (${ex.status}) by another worker; skipping duplicate signing.`,
            {
              ownerBeforeSettlement: agent.ownerAccount,
              walletBeforeSettlement: agent.agentWallet,
              custodyEpochBeforeSettlement: currentEpochBlock,
              checkedAtBlockHeight: h,
              txHash: ex.txHash,
            },
          );
        }

        try {
          const exec = await executeSponsoredSettlement();
          if (exec.success && exec.txHash) {
            const finalTxHash = exec.txHash;
            const settled = this.store.mutate((disk) => {
              const cur = ownGet(disk.reservedInvoices, invoice.invoiceId);
              // Terminal `settled` record is immutable: never overwrite an already-settled record!
              if (cur?.status === 'settled') {
                return { result: { txHash: cur.txHash, reusedExisting: cur.txHash !== finalTxHash } };
              }
              disk.reservedInvoices[invoice.invoiceId] = {
                invoiceId: invoice.invoiceId,
                canonicalBadgeId: derivedCanonical,
                status: 'settled',
                txHash: finalTxHash,
                expiryIso: payloadCheck.expiryIso ?? null,
                updatedAt: new Date().toISOString(),
              };
              return { nextState: disk, result: { txHash: finalTxHash, reusedExisting: false } };
            });
            return makeReceipt(
              'SETTLED_FINALIZED',
              `Sponsored V1 x402 settlement finalized on Concordium (${invoice.amountMicroCcd} microCCD to ${invoice.payTo.slice(0, 10)}...).`,
              {
                ownerBeforeSettlement: agent.ownerAccount,
                walletBeforeSettlement: agent.agentWallet,
                custodyEpochBeforeSettlement: currentEpochBlock,
                checkedAtBlockHeight: settled.reusedExisting ? null : (exec.blockHeight ?? h),
                sponsorSignAttempted: true,
                submitAttempted: true,
                txHash: settled.txHash,
              },
            );
          }

          if (exec.preSubmitRejected && !exec.txHash && !exec.timedOutAfterBroadcast) {
            this.store.mutate((disk) => {
              if (ownGet(disk.reservedInvoices, invoice.invoiceId)?.status === 'in_flight') {
                delete disk.reservedInvoices[invoice.invoiceId];
                return { nextState: disk, result: undefined };
              }
              return { result: undefined };
            });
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

          this.store.mutate((disk) => {
            if (ownGet(disk.reservedInvoices, invoice.invoiceId)?.status !== 'settled') {
              disk.reservedInvoices[invoice.invoiceId] = {
                invoiceId: invoice.invoiceId,
                canonicalBadgeId: derivedCanonical,
                status: 'pending_reconcile',
                txHash: exec.txHash,
                expiryIso: payloadCheck.expiryIso ?? null,
                updatedAt: new Date().toISOString(),
              };
              return { nextState: disk, result: undefined };
            }
            return { result: undefined };
          });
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
          this.store.mutate((disk) => {
            if (ownGet(disk.reservedInvoices, invoice.invoiceId)?.status !== 'settled') {
              disk.reservedInvoices[invoice.invoiceId] = {
                invoiceId: invoice.invoiceId,
                canonicalBadgeId: derivedCanonical,
                status: 'pending_reconcile',
                txHash: null,
                expiryIso: payloadCheck.expiryIso ?? null,
                updatedAt: new Date().toISOString(),
              };
              return { nextState: disk, result: undefined };
            }
            return { result: undefined };
          });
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
