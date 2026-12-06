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
  type NetworkProfile,
  type TxReceipt,
  type TxStepName,
} from '../core';
import { AgentRegistryMcpClient, type BuiltContractCall } from './mcp-client';

export function createGrpcClient(profile: NetworkProfile): ConcordiumGRPCNodeClient {
  return new ConcordiumGRPCNodeClient(profile.grpcHost, profile.grpcPort, credentials.createSsl());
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
 * Startup genesis assertion mandated by Seat 4 & Seat 5: refuses to proceed if the gRPC
 * endpoint serves a different network than configured (prevents Testnet/Mainnet mixups).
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

export async function withGrpcRetry<T>(fn: () => Promise<T>, maxAttempts = 5): Promise<T> {
  let lastErr: Error | null = null;
  for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
    try {
      return await fn();
    } catch (err) {
      lastErr = err instanceof Error ? err : new Error(String(err));
      const transient = /UNAVAILABLE|502|503|504|DEADLINE_EXCEEDED|ECONNRESET|ETIMEDOUT|Bad Gateway/i.test(
        lastErr.message,
      );
      if (!transient || attempt === maxAttempts) {
        throw lastErr;
      }
      await new Promise((r) => setTimeout(r, 1200 * attempt));
    }
  }
  throw lastErr ?? new Error('gRPC call failed');
}

export interface FinalizedTxCheck {
  finalized: boolean;
  outcome: 'success' | 'failed' | 'unknown';
  blockHash: string | null;
  blockHeight: number | null;
  rejectReason: string | null;
  rawEventsHex: string[];
}

function extractContractEventsHex(summary: unknown): string[] {
  if (!summary || typeof summary !== 'object') return [];
  const rec = summary as Record<string, unknown>;
  const events = Array.isArray(rec.events) ? rec.events : [];
  const hexes: string[] = [];
  for (const ev of events) {
    if (!ev || typeof ev !== 'object') continue;
    const innerEvents = (ev as { events?: unknown[] }).events;
    if (!Array.isArray(innerEvents)) continue;
    for (const item of innerEvents) {
      if (typeof item === 'string') {
        hexes.push(item);
      } else if (item && typeof item === 'object' && 'buffer' in item) {
        const buf = (item as { buffer: Uint8Array }).buffer;
        hexes.push(Buffer.from(buf).toString('hex'));
      } else if (item instanceof Uint8Array) {
        hexes.push(Buffer.from(item).toString('hex'));
      }
    }
  }
  return hexes;
}

export async function readTxFinality(
  client: ConcordiumGRPCNodeClient,
  txHashHex: string,
): Promise<FinalizedTxCheck> {
  const status = await withGrpcRetry(() => client.getBlockItemStatus(TransactionHash.fromHexString(txHashHex)));
  if (status.status !== 'finalized') {
    return {
      finalized: false,
      outcome: 'unknown',
      blockHash: null,
      blockHeight: null,
      rejectReason: null,
      rawEventsHex: [],
    };
  }

  const blockHash = status.outcome.blockHash.toString();
  let blockHeight: number | null = null;
  try {
    const blockInfo = await withGrpcRetry(() => client.getBlockInfo(status.outcome.blockHash));
    blockHeight = Number(blockInfo.blockHeight);
  } catch {
    blockHeight = null;
  }

  const summary = status.outcome.summary;
  const failed = summary !== null && summary.type === 'accountTransaction' && summary.transactionType === 'failed';
  const rejectReason = failed
    ? JSON.stringify(
        (summary as { rejectReason?: unknown }).rejectReason ?? 'transaction_failed',
        (_, v) => (typeof v === 'bigint' ? v.toString() : v),
      )
    : null;

  return {
    finalized: true,
    outcome: failed ? 'failed' : 'success',
    blockHash,
    blockHeight,
    rejectReason,
    rawEventsHex: extractContractEventsHex(summary),
  };
}

/**
 * Retry-wrapped transaction finalization polling (guards against Testnet gRPC HTTP 502 blips
 * that previously threw inside `waitForTransactionFinalization`).
 */
export async function waitForTxFinalized(
  client: ConcordiumGRPCNodeClient,
  txHashHex: string,
  timeoutMs = 90_000,
): Promise<FinalizedTxCheck> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const check = await readTxFinality(client, txHashHex);
    if (check.finalized) {
      return check;
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  return {
    finalized: false,
    outcome: 'unknown',
    blockHash: null,
    blockHeight: null,
    rejectReason: `Finalization wait timed out after ${timeoutMs}ms`,
    rawEventsHex: [],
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

export async function executeContractUpdate(opts: {
  client: ConcordiumGRPCNodeClient;
  profile: NetworkProfile;
  runId: string;
  step: TxStepName;
  senderAddress: string;
  senderPrivateKeyHex: string;
  call: BuiltContractCall;
  verifyReadback: (finalized: FinalizedTxCheck) => Promise<string>;
}): Promise<{ receipt: TxReceipt; finalized: FinalizedTxCheck }> {
  const { client, profile, runId, step, senderAddress, senderPrivateKeyHex, call, verifyReadback } = opts;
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
    address: ContractAddress.create(BigInt(call.contractIndex), BigInt(call.contractSubindex)),
    receiveName: ReceiveName.fromString(call.receiveName),
    message: Parameter.fromHexString(call.parameterHex),
    maxContractExecutionEnergy: Energy.create(35_000n),
  };

  const txObj = { type: AccountTransactionType.Update as const, header, payload };
  const signer = buildBasicAccountSigner(senderPrivateKeyHex);
  const signature = await signTransaction(txObj, signer);
  const submittedAt = new Date().toISOString();
  const txHashObj = await withGrpcRetry(() => client.sendAccountTransaction(txObj, signature));
  const txHash = txHashObj.toString();

  const finalized = await waitForTxFinalized(client, txHash, 90_000);
  const urls = buildExplorerUrls(profile, txHash);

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
