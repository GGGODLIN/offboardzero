import {
  diagnoseRun,
  getNetworkProfile,
  type DiagnosticReport,
  type LiveDiagnosticSnapshot,
  type RunReceipt,
} from '../core';
import { AgentRegistryMcpClient } from './mcp-client';
import { getObservedNetworkStatus, getSharedGrpcClient, readTxFinality } from './network';

export interface LiveVerificationBundle {
  verifiedAt: string;
  network: string;
  genesisHash: string;
  genesisMatched: boolean;
  latestFinalizedBlockHeight: number | null;
  offboardBadge: {
    tokenId: string;
    liveCis8Status: 'Active' | 'Revoked' | 'missing' | 'unknown';
    liveCis8004Status: 'Active' | 'Revoked' | 'missing' | 'unknown';
    liveOwner: string | null;
  };
  transferBadge: {
    tokenId: string;
    liveStatus: 'Active' | 'Revoked' | 'missing' | 'unknown';
    liveOwner: string | null;
    liveAgentWallet: string | null;
  };
  transactions: Array<{
    step: string;
    txHash: string;
    finalized: boolean;
    outcome: 'success' | 'failed' | 'unknown';
    blockHeight: number | null;
    explorerUrl: string;
  }>;
  diagnostic: DiagnosticReport;
}

const inFlightVerifications = new Map<string, Promise<LiveVerificationBundle>>();

/**
 * 100% read-only live Concordium Testnet verifier used by both `npm run cli:diagnose`
 * and the Next.js Judge Console (`/api/live-verify` & `/api/diagnose`). Requires ZERO private keys.
 *
 * - Coalesces concurrent requests for the same `runId` (single-flight).
 * - Never masks CIS-8 lookup errors as `Revoked` (transport/MCP errors map to `unknown`).
 * - Reuses a shared gRPC channel per network to avoid channel leaks.
 */
export async function verifyRunLiveOnConcordium(receipt: RunReceipt): Promise<LiveVerificationBundle> {
  const inflight = inFlightVerifications.get(receipt.runId);
  if (inflight) return inflight;

  const task = runLiveVerificationInternal(receipt).finally(() => {
    inFlightVerifications.delete(receipt.runId);
  });
  inFlightVerifications.set(receipt.runId, task);
  return task;
}

async function runLiveVerificationInternal(receipt: RunReceipt): Promise<LiveVerificationBundle> {
  const profile = getNetworkProfile(receipt.network);
  const grpc = getSharedGrpcClient(profile);
  const mcp = new AgentRegistryMcpClient(profile);

  const txEntries = [
    receipt.offboardScenario.transactions.cis8Register,
    receipt.offboardScenario.transactions.cis8004Register,
    receipt.offboardScenario.transactions.cis8Revoke,
    receipt.offboardScenario.transactions.cis8004Revoke,
    receipt.transferScenario.transactions.cis8004Register,
    receipt.transferScenario.transactions.transferAToB,
    receipt.transferScenario.transactions.setWalletB,
    receipt.transferScenario.transactions.x402SponsoredPaymentB,
  ];

  const [netSettled, offboardAgentSettled, offboardCis8Settled, transferAgentSettled, txFinalities] = await Promise.all([
    getObservedNetworkStatus(grpc).then(
      (v) => ({ ok: true as const, value: v }),
      () => ({ ok: false as const }),
    ),
    mcp.getAgent(receipt.offboardScenario.tokenId).then(
      (v) => ({ ok: true as const, value: v }),
      () => ({ ok: false as const }),
    ),
    mcp.getCis8Binding(receipt.offboardScenario.externalKey).then(
      (v) => ({ ok: true as const, value: v }),
      () => ({ ok: false as const }),
    ),
    mcp.getAgent(receipt.transferScenario.tokenId).then(
      (v) => ({ ok: true as const, value: v }),
      () => ({ ok: false as const }),
    ),
    Promise.all(
      txEntries.map(async (tx) => {
        const res = await readTxFinality(grpc, tx.txHash).catch(() => ({
          chainStatus: 'unknown' as const,
          finalized: false,
          outcome: 'unknown' as const,
          blockHash: null,
          blockHeight: null,
          rejectReason: 'rpc_query_failed',
          rawEventsHex: [],
          updatedContracts: [],
        }));
        return { tx, res };
      }),
    ),
  ]);

  const txFinalityByHash: LiveDiagnosticSnapshot['txFinalityByHash'] = {};
  for (const { tx, res } of txFinalities) {
    txFinalityByHash[tx.txHash] = {
      finalized: res.finalized,
      outcome: res.outcome,
      blockHeight: res.blockHeight,
    };
  }

  const cis8RevokeEntry = txFinalities.find(
    ({ tx }) => tx.txHash === receipt.offboardScenario.transactions.cis8Revoke.txHash,
  );
  // Build canonical CIS-8 key payload suffix: [u32LE nsLen][ns][u32LE keyTypeLen][keyType][u32LE pubKeyLen][pubKeyBytes]
  const nsBuf = Buffer.from(receipt.offboardScenario.externalKey.namespace, 'utf8');
  const ktBuf = Buffer.from(receipt.offboardScenario.externalKey.keyType, 'utf8');
  const pkBuf = Buffer.from(receipt.offboardScenario.externalKey.publicKeyHex, 'hex');
  const lenU32 = (n: number) => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n);
    return b;
  };
  const expectedKeySuffixHex = Buffer.concat([
    lenU32(nsBuf.length),
    nsBuf,
    lenU32(ktBuf.length),
    ktBuf,
    lenU32(pkBuf.length),
    pkBuf,
  ])
    .toString('hex')
    .toLowerCase();

  // Distinguish CIS-8.revoke (event tag 0xe8 on <cis8>) from CIS-8.registerExternalKey (0xe7).
  const cis8RevokeMatchesKey = Boolean(
    cis8RevokeEntry &&
      cis8RevokeEntry.res.finalized &&
      cis8RevokeEntry.res.outcome === 'success' &&
      cis8RevokeEntry.res.updatedContracts.some(
        (u) =>
          u.contractIndex === profile.cis8.index &&
          u.contractSubindex === profile.cis8.subindex &&
          u.receiveName === 'CIS-8.revoke' &&
          u.eventsHex.some((hex) => {
            const lower = hex.toLowerCase();
            return lower.startsWith('e8') && lower.endsWith(expectedKeySuffixHex);
          }),
      ),
  );

  // Strictly separate transport failure (`unknown`), missing without matching revoke proof (`missing`), and confirmed `Revoked`.
  let liveCis8Status: LiveDiagnosticSnapshot['offboardCis8Status'];
  if (!offboardCis8Settled.ok) {
    liveCis8Status = 'unknown';
  } else if (offboardCis8Settled.value === null) {
    liveCis8Status = cis8RevokeMatchesKey ? 'Revoked' : 'missing';
  } else {
    liveCis8Status = offboardCis8Settled.value.status;
  }

  const liveOffboardBadgeStatus: LiveDiagnosticSnapshot['offboardBadgeStatus'] = !offboardAgentSettled.ok
    ? 'unknown'
    : offboardAgentSettled.value === null
      ? 'missing'
      : offboardAgentSettled.value.status;

  const liveTransferBadgeStatus: LiveDiagnosticSnapshot['transferBadgeStatus'] = !transferAgentSettled.ok
    ? 'unknown'
    : transferAgentSettled.value === null
      ? 'missing'
      : transferAgentSettled.value.status;

  const observedGenesis = netSettled.ok ? netSettled.value.genesisHash : null;
  const latestFinalizedBlockHeight = netSettled.ok ? netSettled.value.finalizedBlockHeight : null;

  const liveSnap: LiveDiagnosticSnapshot = {
    observedGenesis,
    latestFinalizedBlockHeight,
    offboardBadgeStatus: liveOffboardBadgeStatus,
    offboardCis8Status: liveCis8Status,
    transferBadgeStatus: liveTransferBadgeStatus,
    transferBadgeOwner: transferAgentSettled.ok ? (transferAgentSettled.value?.ownerAccount ?? null) : null,
    transferBadgeWallet: transferAgentSettled.ok ? (transferAgentSettled.value?.agentWallet ?? null) : null,
    txFinalityByHash,
  };

  const diagnostic = diagnoseRun(receipt, liveSnap);

  return {
    verifiedAt: new Date().toISOString(),
    network: receipt.network,
    genesisHash: observedGenesis ?? '',
    genesisMatched: diagnostic.genesisMatched,
    latestFinalizedBlockHeight: diagnostic.genesisMatched ? latestFinalizedBlockHeight : null,
    offboardBadge: {
      tokenId: receipt.offboardScenario.tokenId,
      liveCis8Status,
      liveCis8004Status: liveOffboardBadgeStatus,
      liveOwner: offboardAgentSettled.ok ? (offboardAgentSettled.value?.ownerAccount ?? null) : null,
    },
    transferBadge: {
      tokenId: receipt.transferScenario.tokenId,
      liveStatus: liveTransferBadgeStatus,
      liveOwner: transferAgentSettled.ok ? (transferAgentSettled.value?.ownerAccount ?? null) : null,
      liveAgentWallet: transferAgentSettled.ok ? (transferAgentSettled.value?.agentWallet ?? null) : null,
    },
    transactions: txFinalities.map(({ tx, res }) => ({
      step: tx.step,
      txHash: tx.txHash,
      finalized: res.finalized,
      outcome: res.outcome,
      blockHeight: res.blockHeight,
      explorerUrl: tx.explorerUrl,
    })),
    diagnostic,
  };
}
