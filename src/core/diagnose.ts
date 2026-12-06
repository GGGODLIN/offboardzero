import type { DiagnosticCheckItem, DiagnosticReport, RunReceipt, TxReceipt } from './types';

export interface LiveDiagnosticSnapshot {
  observedGenesis: string | null;
  latestFinalizedBlockHeight: number | null;
  offboardBadgeStatus: 'Active' | 'Revoked' | 'missing' | 'unknown';
  offboardCis8Status: 'Active' | 'Revoked' | 'missing' | 'unknown';
  transferBadgeStatus: 'Active' | 'Revoked' | 'missing' | 'unknown';
  transferBadgeOwner: string | null;
  transferBadgeWallet: string | null;
  txFinalityByHash: Record<
    string,
    { finalized: boolean; outcome: 'success' | 'failed' | 'unknown'; blockHeight: number | null }
  >;
}

const REVOCATION_DIRECT_REASONS = new Set([
  'badge_not_active',
  'key_binding_revoked',
  'key_not_bound',
  'owner_mismatch',
  'key_owner_mismatch',
  'badge_key_mismatch',
]);

/**
 * Pure 3-minute diagnostic evaluator:
 * - Never falls back to static receipt status when live tx finality is missing.
 * - Clears lastTrustedBlockHeight on genesis mismatch.
 * - Requires explicit live verification of CIS-8, CIS-8004, transfer Active status,
 *   JWT fingerprint consistency, post-revoke whoami=200 contrast, and 403 issuer refusal.
 */
export function diagnoseRun(receipt: RunReceipt, live: LiveDiagnosticSnapshot): DiagnosticReport {
  const checks: DiagnosticCheckItem[] = [];
  let firstStuckStep: string | null = null;

  const markStuck = (step: string) => {
    if (!firstStuckStep) firstStuckStep = step;
  };

  // 1. Network genesis check
  const genesisMatched =
    live.observedGenesis !== null && live.observedGenesis.toLowerCase() === receipt.genesisHash.toLowerCase();
  let lastTrustedBlockHeight: number | null = genesisMatched ? live.latestFinalizedBlockHeight : null;

  checks.push({
    id: 'network_genesis',
    label: 'Concordium Node Genesis Guard',
    status: genesisMatched ? 'pass' : 'fail',
    detail: genesisMatched
      ? `Connected node matches ${receipt.network} genesis (${receipt.genesisHash.slice(0, 12)}...).`
      : `Node genesis mismatch: expected ${receipt.genesisHash.slice(0, 12)}, observed ${live.observedGenesis?.slice(0, 12) ?? 'unavailable'}.`,
    blockHeight: genesisMatched ? live.latestFinalizedBlockHeight : null,
  });
  if (!genesisMatched) markStuck('network_genesis');

  // 2. Verify all 8 core transactions LIVE on-chain (missing live entry = fail, never static fallback).
  const allTxs: Array<{ label: string; tx: TxReceipt }> = [
    { label: 'Offboard: CIS-8 Register', tx: receipt.offboardScenario.transactions.cis8Register },
    { label: 'Offboard: CIS-8004 Register', tx: receipt.offboardScenario.transactions.cis8004Register },
    { label: 'Offboard: CIS-8 Revoke', tx: receipt.offboardScenario.transactions.cis8Revoke },
    { label: 'Offboard: CIS-8004 Revoke', tx: receipt.offboardScenario.transactions.cis8004Revoke },
    { label: 'Transfer: CIS-8004 Register', tx: receipt.transferScenario.transactions.cis8004Register },
    { label: 'Transfer: Owner A -> Owner B', tx: receipt.transferScenario.transactions.transferAToB },
    { label: 'Transfer: Owner B setAgentWallet', tx: receipt.transferScenario.transactions.setWalletB },
    { label: 'Transfer: x402 Sponsored Settlement', tx: receipt.transferScenario.transactions.x402SponsoredPaymentB },
  ];

  for (const { label, tx } of allTxs) {
    const liveTx = live.txFinalityByHash[tx.txHash];
    const ok = Boolean(genesisMatched && liveTx && liveTx.finalized && liveTx.outcome === 'success');
    const bh = liveTx?.blockHeight ?? null;
    if (ok && bh !== null && (lastTrustedBlockHeight === null || bh > lastTrustedBlockHeight)) {
      lastTrustedBlockHeight = bh;
    }
    checks.push({
      id: `tx_${tx.step}_${tx.txHash.slice(0, 8)}`,
      label,
      status: ok ? 'pass' : 'fail',
      detail: !liveTx
        ? `Live finality missing for tx ${tx.txHash.slice(0, 12)}... (cannot trust static receipt).`
        : ok
          ? `Finalized success at block #${bh ?? 'n/a'} (${tx.txHash.slice(0, 12)}...).`
          : `Tx ${tx.txHash.slice(0, 12)}... live status outcome=${liveTx.outcome}, finalized=${String(liveTx.finalized)}.`,
      txHash: tx.txHash,
      blockHeight: bh,
    });
    if (!ok) markStuck(label);
  }

  // 3. Offboard on-chain double-layer state check (unknown/missing fails closed)
  const offboardRevoked = genesisMatched && live.offboardCis8Status === 'Revoked' && live.offboardBadgeStatus === 'Revoked';
  checks.push({
    id: 'offboard_dual_layer',
    label: 'Offboard Dual-Layer On-Chain State (CIS-8 + CIS-8004)',
    status: offboardRevoked ? 'pass' : 'fail',
    detail: `Live CIS-8=${live.offboardCis8Status}, Live CIS-8004=${live.offboardBadgeStatus} (both must be confirmed Revoked).`,
  });
  if (!offboardRevoked) markStuck('offboard_dual_layer');

  // 4. AAuth 3-probe causal proof integrity (verifies same JWT fingerprint, whoami 200, direct revocation reason, and 403 re-enroll)
  const p = receipt.offboardScenario.probes;
  const fpPre = p.preRevokeWhoami.jwtSummary.tokenFingerprintSha256Prefix;
  const fpPostWhoami = p.postRevokeSameJwtWhoami.jwtSummary.tokenFingerprintSha256Prefix;
  const fpPostDirect = p.postRevokeDirectChainVerify.jwtSummary.tokenFingerprintSha256Prefix;
  const sameJwtFingerprint = fpPre.length >= 12 && fpPre === fpPostWhoami && fpPre === fpPostDirect;
  const whoamiPostAccepted = p.postRevokeSameJwtWhoami.httpStatus === 200 && p.postRevokeSameJwtWhoami.verdict === 'accepted';
  const directRefusedForRevocation =
    p.postRevokeDirectChainVerify.verdict === 'refused' &&
    p.postRevokeDirectChainVerify.upstreamReason !== null &&
    REVOCATION_DIRECT_REASONS.has(p.postRevokeDirectChainVerify.upstreamReason);
  const reenrollRefused403 =
    p.postCacheReenroll.httpStatus === 403 && p.postCacheReenroll.verdict === 'refused';

  const aauthStatus: 'pass' | 'warn' | 'fail' =
    sameJwtFingerprint && whoamiPostAccepted && directRefusedForRevocation && reenrollRefused403
      ? 'pass'
      : sameJwtFingerprint && directRefusedForRevocation
        ? 'warn'
        : 'fail';

  checks.push({
    id: 'aauth_three_probe_proof',
    label: 'AAuth 3-Probe Revocation Evidence',
    status: aauthStatus,
    detail: `JWT fp matched=${String(sameJwtFingerprint)}; Post-revoke whoami HTTP ${p.postRevokeSameJwtWhoami.httpStatus ?? 'n/a'} (exp ${p.postRevokeSameJwtWhoami.jwtSummary.expIso}); Direct on-chain=${p.postRevokeDirectChainVerify.verdict} (${p.postRevokeDirectChainVerify.upstreamReason ?? 'n/a'}); Post-cache re-enroll HTTP ${p.postCacheReenroll.httpStatus ?? 'n/a'} (${p.postCacheReenroll.upstreamReason ?? 'n/a'}).`,
  });
  if (aauthStatus === 'fail') markStuck('aauth_three_probe_proof');

  // 5. Ownership Transfer & Invoice Split integrity (must confirm badge stays Active!)
  const invA = receipt.transferScenario.invoices.preTransferInvoiceA.decision;
  const invB = receipt.transferScenario.invoices.postTransferInvoiceB.decision;
  const transferOk =
    genesisMatched &&
    live.transferBadgeStatus === 'Active' &&
    live.transferBadgeOwner === receipt.transferScenario.ownerB &&
    live.transferBadgeWallet === receipt.transferScenario.ownerB &&
    invA.decision === 'HALTED_OWNER_CHANGED' &&
    invB.decision === 'SETTLED_FINALIZED';
  checks.push({
    id: 'transfer_invoice_split',
    label: 'Ownership Transfer & Pre/Post Invoice Split',
    status: transferOk ? 'pass' : 'fail',
    detail: `Live badge=${live.transferBadgeStatus}, owner=${live.transferBadgeOwner?.slice(0, 10) ?? 'n/a'}, wallet=${live.transferBadgeWallet?.slice(0, 10) ?? 'n/a'}; Pre-transfer Invoice A=${invA.decision}; Post-transfer Invoice B=${invB.decision}.`,
  });
  if (!transferOk) markStuck('transfer_invoice_split');

  const hasFail = checks.some((c) => c.status === 'fail');
  const hasWarn = checks.some((c) => c.status === 'warn');

  return {
    runId: receipt.runId,
    diagnosedAt: new Date().toISOString(),
    network: receipt.network,
    genesisMatched,
    overallStatus: hasFail ? 'STUCK_OR_MISMATCH' : hasWarn ? 'ATTENTION_REQUIRED' : 'HEALTHY_VERIFIED',
    firstStuckStep,
    lastTrustedBlockHeight,
    nextAction: hasFail
      ? `Inspect "${firstStuckStep}" on CCDExplorer and verify connected node genesis before retrying.`
      : hasWarn
        ? 'Direct on-chain revocation is confirmed; verify post-revoke whoami contrast and post-cache 403 re-enroll after 65s.'
        : 'All on-chain revocations, transfer states, AAuth probes, and x402 sponsored settlement receipts verified.',
    checks,
  };
}
