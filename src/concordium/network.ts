import { appendFileSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import {
  AccountAddress,
  AccountTransactionType,
  CcdAmount,
  ContractAddress,
  Energy,
  Parameter,
  ReceiveName,
  TransactionExpiry,
  TransactionHash,
  buildBasicAccountSigner,
  signTransaction,
  type UpdateContractInput,
} from '@concordium/web-sdk';
import { ConcordiumGRPCNodeClient } from '@concordium/web-sdk/nodejs';
import { credentials } from '@grpc/grpc-js';
import {
  buildExplorerUrls,
  type ChainStateLookup,
  type ConcordiumChainReader,
  type ContractRef,
  type NetworkProfile,
  type TxReceipt,
  type TxStepName,
} from '../core';
import { AgentRegistryMcpClient, type BuiltContractCall } from './mcp-client';

/**
 * Shared per-network gRPC client pool so Next.js API routes never allocate an unclosed
 * channel per HTTP request.
 */
const sharedGrpcClients = new Map<string, ConcordiumGRPCNodeClient>();

export function getSharedGrpcClient(profile: NetworkProfile): ConcordiumGRPCNodeClient {
  const key = `${profile.grpcHost}:${profile.grpcPort}`;
  let existing = sharedGrpcClients.get(key);
  if (!existing) {
    existing = new ConcordiumGRPCNodeClient(profile.grpcHost, profile.grpcPort, credentials.createSsl());
    sharedGrpcClients.set(key, existing);
  }
  return existing;
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  if (timeoutMs <= 0) {
    return Promise.reject(new Error(`${label} exceeded deadline`));
  }
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`${label} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err: unknown) => {
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

export async function withGrpcRetry<T>(
  fn: () => Promise<T>,
  maxAttempts = 5,
  perAttemptTimeoutMs = 15_000,
  overallDeadlineMs?: number,
): Promise<T> {
  let lastErr: Error | null = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    const budget = overallDeadlineMs !== undefined ? Math.min(perAttemptTimeoutMs, overallDeadlineMs - Date.now()) : perAttemptTimeoutMs;
    if (budget <= 0) {
      throw lastErr ?? new Error('Concordium gRPC call exceeded overall deadline');
    }
    try {
      return await withTimeout(fn(), budget, 'Concordium gRPC call');
    } catch (err) {
      lastErr = err instanceof Error ? err : new Error(String(err));
      const transient = /UNAVAILABLE|502|503|504|DEADLINE_EXCEEDED|ECONNRESET|ETIMEDOUT|Bad Gateway|timed out/i.test(
        lastErr.message,
      );
      if (!transient || attempt === maxAttempts) {
        throw lastErr;
      }
      const backoffMs = 1000 * attempt;
      if (overallDeadlineMs !== undefined) {
        const remaining = overallDeadlineMs - Date.now();
        if (remaining <= 0) throw lastErr;
        await new Promise((r) => setTimeout(r, Math.min(backoffMs, remaining)));
      } else {
        await new Promise((r) => setTimeout(r, backoffMs));
      }
    }
  }
  throw lastErr ?? new Error('gRPC call failed');
}

export async function getObservedNetworkStatus(
  client: ConcordiumGRPCNodeClient,
): Promise<{ caip2: string; genesisHash: string; finalizedBlockHeight: number | null }> {
  const info = await withGrpcRetry(() => client.getConsensusStatus());
  const genesisHash = info.genesisBlock.toString().toLowerCase();
  const caip2 = `ccd:${genesisHash.slice(0, 32)}`;
  const finalizedBlockHeight =
    typeof info.lastFinalizedBlockHeight === 'bigint'
      ? Number(info.lastFinalizedBlockHeight)
      : Number(info.lastFinalizedBlockHeight ?? 0);
  return { caip2, genesisHash, finalizedBlockHeight };
}

/**
 * Startup genesis assertion: refuses to proceed if the gRPC endpoint serves a different
 * network than configured (prevents Testnet/Mainnet mixups).
 */
export async function assertNodeGenesis(
  client: ConcordiumGRPCNodeClient,
  profile: NetworkProfile,
): Promise<{ genesisHash: string; finalizedBlockHeight: number | null }> {
  const observed = await getObservedNetworkStatus(client);
  if (observed.genesisHash !== profile.genesisHash.toLowerCase()) {
    throw new Error(
      `Concordium genesis mismatch! Expected ${profile.id} (${profile.genesisHash}), node reported ${observed.genesisHash}.`,
    );
  }
  return { genesisHash: observed.genesisHash, finalizedBlockHeight: observed.finalizedBlockHeight };
}

export interface UpdatedContractEventInfo {
  contractIndex: number;
  contractSubindex: number;
  receiveName: string;
  eventsHex: string[];
}

export interface FinalizedTxCheck {
  chainStatus: 'finalized' | 'committed' | 'received' | 'absent' | 'unknown';
  finalized: boolean;
  outcome: 'success' | 'failed' | 'unknown';
  blockHash: string | null;
  blockHeight: number | null;
  rejectReason: string | null;
  rawEventsHex: string[];
  updatedContracts: UpdatedContractEventInfo[];
}

function extractContractUpdates(summary: unknown): {
  rawEventsHex: string[];
  updatedContracts: UpdatedContractEventInfo[];
} {
  if (!summary || typeof summary !== 'object') return { rawEventsHex: [], updatedContracts: [] };
  const rec = summary as Record<string, unknown>;
  const events = Array.isArray(rec.events) ? rec.events : [];
  const rawEventsHex: string[] = [];
  const updatedContracts: UpdatedContractEventInfo[] = [];

  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    const evRec = ev as Record<string, unknown>;
    const innerEvents = Array.isArray(evRec.events) ? evRec.events : [];
    const localHexes: string[] = [];
    for (const item of innerEvents) {
      let hex = '';
      if (typeof item === 'string') {
        hex = item;
      } else if (item && typeof item === 'object' && 'buffer' in item) {
        hex = Buffer.from((item as { buffer: Uint8Array }).buffer).toString('hex');
      } else if (item instanceof Uint8Array) {
        hex = Buffer.from(item).toString('hex');
      }
      if (hex) {
        localHexes.push(hex);
        rawEventsHex.push(hex);
      }
    }
    const addr = evRec.address && typeof evRec.address === 'object' ? (evRec.address as Record<string, unknown>) : null;
    const rawReceive = evRec.receiveName;
    const receiveName =
      typeof rawReceive === 'string'
        ? rawReceive
        : rawReceive && typeof rawReceive === 'object' && 'value' in rawReceive && typeof (rawReceive as { value?: unknown }).value === 'string'
          ? (rawReceive as { value: string }).value
          : rawReceive !== null && rawReceive !== undefined && typeof (rawReceive as { toString?: () => string }).toString === 'function'
            ? String(rawReceive)
            : '';
    if (addr && addr.index !== undefined && receiveName) {
      updatedContracts.push({
        contractIndex: Number(addr.index),
        contractSubindex: Number(addr.subindex ?? 0),
        receiveName,
        eventsHex: localHexes,
      });
    }
  }
  return { rawEventsHex, updatedContracts };
}

export async function readTxFinality(
  client: ConcordiumGRPCNodeClient,
  txHashHex: string,
  timeoutMs = 15_000,
): Promise<FinalizedTxCheck> {
  const deadlineMs = Date.now() + timeoutMs;
  let status;
  try {
    status = await withGrpcRetry(
      () => client.getBlockItemStatus(TransactionHash.fromHexString(txHashHex)),
      3,
      timeoutMs,
      deadlineMs,
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const errCode =
      err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
    if (errCode === 'NOT_FOUND' || /NOT_FOUND|transaction not found/i.test(msg)) {
      return {
        chainStatus: 'absent',
        finalized: false,
        outcome: 'unknown',
        blockHash: null,
        blockHeight: null,
        rejectReason: 'tx_not_found',
        rawEventsHex: [],
        updatedContracts: [],
      };
    }
    throw err;
  }

  if (status.status !== 'finalized') {
    const mappedStatus =
      status.status === 'committed' ? 'committed' : status.status === 'received' ? 'received' : 'unknown';
    return {
      chainStatus: mappedStatus,
      finalized: false,
      outcome: 'unknown',
      blockHash: null,
      blockHeight: null,
      rejectReason: null,
      rawEventsHex: [],
      updatedContracts: [],
    };
  }

  const blockHash = status.outcome.blockHash.toString();
  let blockHeight: number | null = null;
  const remainingForBlock = deadlineMs - Date.now();
  if (remainingForBlock > 50) {
    try {
      const blockInfo = await withGrpcRetry(
        () => client.getBlockInfo(status.outcome.blockHash),
        2,
        Math.min(remainingForBlock, 10_000),
        deadlineMs,
      );
      blockHeight = Number(blockInfo.blockHeight);
    } catch {
      blockHeight = null;
    }
  }

  const summary = status.outcome.summary;
  // Never treat a missing/null finalized summary as confirmed success.
  if (summary === null || summary === undefined) {
    return {
      chainStatus: 'finalized',
      finalized: true,
      outcome: 'unknown',
      blockHash,
      blockHeight,
      rejectReason: 'missing_finalized_summary',
      rawEventsHex: [],
      updatedContracts: [],
    };
  }

  const failed = summary.type === 'accountTransaction' && summary.transactionType === 'failed';
  const rejectReason = failed
    ? JSON.stringify(
        (summary as { rejectReason?: unknown }).rejectReason ?? 'transaction_failed',
        (_, v) => (typeof v === 'bigint' ? v.toString() : v),
      )
    : null;
  const { rawEventsHex, updatedContracts } = extractContractUpdates(summary);

  return {
    chainStatus: 'finalized',
    finalized: true,
    outcome: failed ? 'failed' : 'success',
    blockHash,
    blockHeight,
    rejectReason,
    rawEventsHex,
    updatedContracts,
  };
}

/**
 * Deadline-enforced transaction finalization polling (bounds every single gRPC call by
 * the remaining overall timeout so a stalled call cannot hang past `timeoutMs`).
 */
export async function waitForTxFinalized(
  client: ConcordiumGRPCNodeClient,
  txHashHex: string,
  timeoutMs = 90_000,
): Promise<FinalizedTxCheck> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) break;
    try {
      const check = await readTxFinality(client, txHashHex, Math.min(remaining, 15_000));
      if (check.finalized) {
        return check;
      }
    } catch (err) {
      if (Date.now() >= deadline) {
        return {
          chainStatus: 'unknown',
          finalized: false,
          outcome: 'unknown',
          blockHash: null,
          blockHeight: null,
          rejectReason: err instanceof Error ? err.message : String(err),
          rawEventsHex: [],
          updatedContracts: [],
        };
      }
    }
    const sleepMs = Math.min(2000, Math.max(0, deadline - Date.now()));
    if (sleepMs > 0) {
      await new Promise((r) => setTimeout(r, sleepMs));
    }
  }
  return {
    chainStatus: 'unknown',
    finalized: false,
    outcome: 'unknown',
    blockHash: null,
    blockHeight: null,
    rejectReason: `Finalization wait timed out after ${timeoutMs}ms`,
    rawEventsHex: [],
    updatedContracts: [],
  };
}

export function parseRegisteredTokenIdFromEvents(rawEventsHex: string[]): string | null {
  for (const hex of rawEventsHex) {
    // CIS-8004 Registered event begins with tag 0xf0, tokenId len 0x08, then 8-byte u64 LE token_id
    if (hex.startsWith('f008') && hex.length >= 20) {
      return Buffer.from(hex.slice(4, 20), 'hex').readBigUInt64LE().toString();
    }
  }
  return null;
}

export function appendOperationLog(logPath: string | undefined, record: Record<string, unknown>): void {
  if (!logPath) return;
  mkdirSync(dirname(logPath), { recursive: true });
  appendFileSync(logPath, `${JSON.stringify({ at: new Date().toISOString(), ...record })}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });
}

export async function executeContractUpdate(opts: {
  client: ConcordiumGRPCNodeClient;
  profile: NetworkProfile;
  runId: string;
  step: TxStepName;
  senderAddress: string;
  senderPrivateKeyHex: string;
  expectedContract: ContractRef;
  expectedReceiveName: string;
  call: BuiltContractCall;
  operationLogPath?: string;
  verifyReadback: (finalized: FinalizedTxCheck) => Promise<string>;
}): Promise<{ receipt: TxReceipt; finalized: FinalizedTxCheck }> {
  const {
    client,
    profile,
    runId,
    step,
    senderAddress,
    senderPrivateKeyHex,
    expectedContract,
    expectedReceiveName,
    call,
    operationLogPath,
    verifyReadback,
  } = opts;

  // Enforce local contract + entrypoint allow-list BEFORE signing so Hosted MCP cannot redirect a signature.
  if (
    call.contractIndex !== expectedContract.index ||
    call.contractSubindex !== expectedContract.subindex ||
    call.receiveName !== expectedReceiveName
  ) {
    throw new Error(
      `[${step}] Refusing to sign unexpected MCP call <${call.contractIndex},${call.contractSubindex}>.${call.receiveName} (expected <${expectedContract.index},${expectedContract.subindex}>.${expectedReceiveName}).`,
    );
  }
  if (!/^[0-9a-f]*$/i.test(call.parameterHex) || call.parameterHex.length % 2 !== 0) {
    throw new Error(`[${step}] Invalid parameter hex length/format from builder.`);
  }

  const sender = AccountAddress.fromBase58(senderAddress);
  const nextNonce = await withGrpcRetry(() => client.getNextAccountNonce(sender));
  const expiryDate = new Date(Date.now() + 600_000);

  const header = {
    expiry: TransactionExpiry.fromDate(expiryDate),
    nonce: nextNonce.nonce,
    sender,
  };
  const payload: UpdateContractInput = {
    amount: CcdAmount.zero(),
    address: ContractAddress.create(BigInt(expectedContract.index), BigInt(expectedContract.subindex)),
    receiveName: ReceiveName.fromString(expectedReceiveName),
    message: Parameter.fromHexString(call.parameterHex),
    maxContractExecutionEnergy: Energy.create(35_000n),
  };

  const txObj = { type: AccountTransactionType.Update as const, header, payload };
  const signer = buildBasicAccountSigner(senderPrivateKeyHex);
  const signature = await signTransaction(txObj, signer);
  const submittedAt = new Date().toISOString();

  // Persist pre-broadcast checkpoint (sender, nonce, expiry, target contract) BEFORE network send.
  appendOperationLog(operationLogPath, {
    phase: 'pre_broadcast',
    runId,
    step,
    sender: senderAddress,
    sequenceNumber: nextNonce.nonce.toString(),
    expiryIso: expiryDate.toISOString(),
    contract: `<${expectedContract.index},${expectedContract.subindex}>`,
    receiveName: expectedReceiveName,
  });

  const txHashObj = await withGrpcRetry(() => client.sendAccountTransaction(txObj, signature));
  const txHash = txHashObj.toString();

  appendOperationLog(operationLogPath, {
    phase: 'broadcast_sent',
    runId,
    step,
    txHash,
    sequenceNumber: nextNonce.nonce.toString(),
  });

  const finalized = await waitForTxFinalized(client, txHash, 90_000);
  const urls = buildExplorerUrls(profile, txHash);

  appendOperationLog(operationLogPath, {
    phase: 'finality_observed',
    runId,
    step,
    txHash,
    finalized: finalized.finalized,
    outcome: finalized.outcome,
    blockHeight: finalized.blockHeight,
    rejectReason: finalized.rejectReason,
  });

  if (!finalized.finalized) {
    throw new Error(`[${step}] Tx ${txHash} did not finalize within timeout.`);
  }
  if (finalized.outcome !== 'success') {
    throw new Error(`[${step}] Tx ${txHash} rejected on-chain: ${finalized.rejectReason ?? 'unknown'}`);
  }

  const readbackDetail = await verifyReadback(finalized);
  const receipt: TxReceipt = {
    runId,
    step,
    source: 'concordium_grpc',
    networkGenesis: profile.genesisHash,
    rpcEndpoint: `${profile.grpcHost}:${profile.grpcPort}`,
    sender: senderAddress,
    sequenceNumber: nextNonce.nonce.toString(),
    expiryIso: expiryDate.toISOString(),
    txHash,
    submittedAt,
    chainStatus: 'finalized',
    executionOutcome: 'success',
    rejectReason: null,
    blockHash: finalized.blockHash,
    blockHeight: finalized.blockHeight,
    observedAt: new Date().toISOString(),
    explorerUrl: urls.explorerUrl,
    ccdscanUrl: urls.ccdscanUrl,
    readbackConfirmed: true,
    readbackDetail,
  };

  return { receipt, finalized };
}

export function createLiveChainReader(
  client: ConcordiumGRPCNodeClient,
  mcp: AgentRegistryMcpClient,
): ConcordiumChainReader & ChainStateLookup {
  return {
    getObservedNetwork: () => getObservedNetworkStatus(client),
    getAgent: (tokenId: string) => mcp.getAgent(tokenId),
    getCis8Binding: (key) => mcp.getCis8Binding(key),
    getAgentByExternalReference: (key) => mcp.getAgentByExternalReference(key),
    readBadgeState: async (tokenId: string) => {
      try {
        const [net, agent] = await Promise.all([getObservedNetworkStatus(client), mcp.getAgent(tokenId)]);
        return { ok: true, agent, observedBlockHeight: net.finalizedBlockHeight };
      } catch (err) {
        return { ok: false, error: err instanceof Error ? err.message : String(err) };
      }
    },
  };
}
