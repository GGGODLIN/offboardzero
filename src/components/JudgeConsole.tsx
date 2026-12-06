'use client';

import { useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Clock,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Wallet,
  XCircle,
} from 'lucide-react';
import type { RunReceipt, TxReceipt } from '@/core';
import type { LiveVerificationBundle } from '@/concordium/live-verify';

interface Props {
  receipt: RunReceipt;
}

function shortHash(val: string | null | undefined, head = 10, tail = 6): string {
  if (!val) return 'null';
  if (val.length <= head + tail + 3) return val;
  return `${val.slice(0, head)}...${val.slice(-tail)}`;
}

function formatUtc(iso: string | null | undefined): string {
  if (!iso) return 'n/a';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').replace('.000Z', ' UTC').replace('Z', ' UTC');
}

function formatExposureWindow(revokedIso: string, expIso: string): string {
  const start = Date.parse(revokedIso);
  const end = Date.parse(expIso);
  if (Number.isNaN(start) || Number.isNaN(end) || end <= start) return 'n/a';
  const mins = Math.round((end - start) / 60_000);
  return `${mins} min post-revoke ghost window`;
}

function isLiveVerificationBundle(v: unknown): v is LiveVerificationBundle {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const rec = v as Record<string, unknown>;
  const diag = rec.diagnostic as Record<string, unknown> | undefined;
  const off = rec.offboardBadge as Record<string, unknown> | undefined;
  const xfer = rec.transferBadge as Record<string, unknown> | undefined;
  if (
    typeof rec.verifiedAt !== 'string' ||
    typeof rec.genesisMatched !== 'boolean' ||
    !Array.isArray(rec.transactions) ||
    !off ||
    typeof off.tokenId !== 'string' ||
    typeof off.liveCis8Status !== 'string' ||
    typeof off.liveCis8004Status !== 'string' ||
    !xfer ||
    typeof xfer.tokenId !== 'string' ||
    typeof xfer.liveStatus !== 'string' ||
    !diag ||
    typeof diag.overallStatus !== 'string'
  ) {
    return false;
  }
  return rec.transactions.every((item) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return false;
    const t = item as Record<string, unknown>;
    return (
      typeof t.step === 'string' &&
      typeof t.txHash === 'string' &&
      typeof t.finalized === 'boolean' &&
      typeof t.outcome === 'string' &&
      (t.blockHeight === null || (typeof t.blockHeight === 'number' && Number.isFinite(t.blockHeight))) &&
      typeof t.explorerUrl === 'string'
    );
  });
}

function TxLinkRow({ label, tx, badge }: { label: string; tx: TxReceipt; badge?: string }) {
  return (
    <div className="flex flex-col gap-2 rounded-xl border border-slate-800/90 bg-slate-950/70 p-3.5 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 rounded-md bg-emerald-500/10 px-2 py-0.5 text-xs font-medium text-emerald-300 ring-1 ring-emerald-500/30">
            <CheckCircle2 className="h-3.5 w-3.5" />
            {tx.chainStatus.toUpperCase()}
          </span>
          <span className="text-sm font-semibold text-slate-100">{label}</span>
          {badge ? (
            <span className="mono rounded bg-slate-800 px-1.5 py-0.5 text-[11px] text-cyan-300">{badge}</span>
          ) : null}
        </div>
        <p className="mt-1 text-xs text-slate-400">{tx.readbackDetail}</p>
        <div className="mono mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-slate-500">
          <span>tx: {shortHash(tx.txHash, 14, 10)}</span>
          <span>block: #{tx.blockHeight ?? 'n/a'}</span>
          <span>sender: {shortHash(tx.sender, 10, 6)}</span>
          {tx.sponsor ? <span className="text-cyan-400">sponsor: {shortHash(tx.sponsor, 10, 6)}</span> : null}
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <a
          href={tx.explorerUrl}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-400/50 hover:text-emerald-300"
        >
          CCDExplorer <ExternalLink className="h-3 w-3" />
        </a>
        <a
          href={tx.ccdscanUrl}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-1 rounded-lg border border-slate-800 bg-slate-900/60 px-2.5 py-1.5 text-xs font-medium text-slate-400 transition hover:border-slate-600 hover:text-slate-200"
        >
          CCDScan <ExternalLink className="h-3 w-3" />
        </a>
      </div>
    </div>
  );
}

export function JudgeConsole({ receipt }: Props) {
  const [live, setLive] = useState<LiveVerificationBundle | null>(null);
  const [liveStale, setLiveStale] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const inFlightRef = useRef(false);
  const requestSeqRef = useRef(0);

  const off = receipt.offboardScenario;
  const xfer = receipt.transferScenario;
  const ghostWindowLabel = formatExposureWindow(off.revokedFinalizedAt, off.jwtExpIso);

  async function handleLiveVerify() {
    if (inFlightRef.current) return;
    inFlightRef.current = true;
    const reqId = ++requestSeqRef.current;
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await fetch('/api/live-verify', { cache: 'no-store' });
      const data: unknown = await res.json();
      if (reqId !== requestSeqRef.current) return;
      if (!res.ok || !isLiveVerificationBundle(data)) {
        const msg =
          data && typeof data === 'object' && 'message' in data && typeof (data as { message?: unknown }).message === 'string'
            ? (data as { message: string }).message
            : `HTTP ${res.status}`;
        throw new Error(msg);
      }
      setLive(data);
      setLiveStale(false);
    } catch (err) {
      if (reqId !== requestSeqRef.current) return;
      if (live !== null) setLiveStale(true);
      setVerifyError(err instanceof Error ? err.message : 'Unable to reach Concordium Testnet');
    } finally {
      if (reqId === requestSeqRef.current) {
        inFlightRef.current = false;
        setVerifying(false);
      }
    }
  }

  const liveStatus = live?.diagnostic.overallStatus;
  const livePanelTone =
    liveStale || liveStatus === 'ATTENTION_REQUIRED'
      ? 'border-amber-500/40 bg-amber-950/20'
      : liveStatus === 'STUCK_OR_MISMATCH'
        ? 'border-rose-500/40 bg-rose-950/20'
        : 'border-emerald-500/35 bg-emerald-950/20';

  return (
    <div className="mx-auto max-w-6xl px-4 py-8 sm:px-6 lg:px-8">
      {/* Top Bar */}
      <header className="flex flex-col gap-4 border-b border-slate-800/80 pb-6 md:flex-row md:items-center md:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 rounded-full bg-emerald-500/10 px-3 py-1 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/30">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              Concordium Testnet Live Receipt
            </span>
            <span className="mono rounded-full bg-slate-900 px-2.5 py-1 text-[11px] text-slate-400 ring-1 ring-slate-800">
              {receipt.networkCaip2}
            </span>
            <span className="mono rounded-full bg-slate-900 px-2.5 py-1 text-[11px] text-slate-400 ring-1 ring-slate-800">
              CIS-8 {receipt.contracts.cis8} · CIS-8004 {receipt.contracts.cis8004}
            </span>
          </div>
          <h1 className="mt-3 text-3xl font-bold tracking-tight text-white sm:text-4xl">OffboardZero</h1>
          <p className="mt-1.5 max-w-3xl text-sm leading-relaxed text-slate-300 sm:text-base">
            Full-layer offboarding &amp; ownership-handover circuit breaker for Concordium Trusted Agents —
            eliminating the{' '}
            <strong className="text-rose-300">
              up to 61-minute theoretical ghost-session window (
              {off.probes.postRevokeSameJwtWhoami.verdict === 'accepted'
                ? `${ghostWindowLabel} observed in this run`
                : `JWT validity window: ${ghostWindowLabel}`}
              )
            </strong>{' '}
            across <span className="mono text-cyan-300">CIS-8</span>,{' '}
            <span className="mono text-cyan-300">CIS-8004</span>,{' '}
            <span className="mono text-cyan-300">AAuth</span>, and{' '}
            <span className="mono text-cyan-300">@x402/concordium</span> V1 sponsored settlements.
          </p>
        </div>

        <div className="flex shrink-0 flex-col items-start gap-2 md:items-end">
          <button
            type="button"
            onClick={() => {
              void handleLiveVerify();
            }}
            disabled={verifying}
            data-testid="live-verify-button"
            className="inline-flex items-center gap-2 rounded-xl bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 shadow-lg shadow-emerald-500/20 transition hover:bg-emerald-400 disabled:opacity-60"
          >
            <RefreshCw className={`h-4 w-4 ${verifying ? 'animate-spin' : ''}`} />
            {verifying ? 'Querying Concordium gRPC...' : 'Re-Verify Live on Testnet'}
          </button>
          <span className="mono text-[11px] text-slate-500">Zero wallet required · Read-only live gRPC + MCP check</span>
        </div>
      </header>

      {/* Live Verification Error Banner */}
      {verifyError ? (
        <div
          data-testid="live-verify-error"
          className="mt-5 rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200"
        >
          Live Testnet re-verification failed: {verifyError}
          {liveStale ? ' (The panel below is a previous historical check, not a fresh result.)' : ''}
        </div>
      ) : null}

      {/* Live Verification Panel */}
      {live ? (
        <section data-testid="live-verify-panel" className={`mt-6 rounded-2xl border p-5 shadow-xl ${livePanelTone}`}>
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-2.5">
              {liveStatus === 'HEALTHY_VERIFIED' && !liveStale ? (
                <ShieldCheck className="h-5 w-5 text-emerald-400" />
              ) : (
                <AlertTriangle className="h-5 w-5 text-amber-400" />
              )}
              <div>
                <h2 className="text-sm font-semibold text-slate-100">
                  Live Concordium Testnet Verification: {live.diagnostic.overallStatus}
                  {liveStale ? ' (STALE — latest re-check failed)' : ''}
                </h2>
                <p className="mono text-xs text-slate-300/85">
                  Verified at {formatUtc(live.verifiedAt)} · Finalized Block #{live.latestFinalizedBlockHeight ?? 'n/a'} ·
                  Genesis Matched: {String(live.genesisMatched)}
                </p>
              </div>
            </div>
            <div className="mono flex flex-wrap gap-2 text-xs">
              <span className="rounded-lg bg-slate-950/80 px-2.5 py-1 text-rose-300 ring-1 ring-rose-500/30">
                Badge #{live.offboardBadge.tokenId}: CIS-8={live.offboardBadge.liveCis8Status} / CIS-8004=
                {live.offboardBadge.liveCis8004Status}
              </span>
              <span className="rounded-lg bg-slate-950/80 px-2.5 py-1 text-emerald-300 ring-1 ring-emerald-500/30">
                Badge #{live.transferBadge.tokenId}: {live.transferBadge.liveStatus} · owner=
                {shortHash(live.transferBadge.liveOwner, 8, 4)}
              </span>
            </div>
          </div>
          <div className="mt-4 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {live.transactions.map((t) => {
              const txOk = live.genesisMatched && t.finalized && t.outcome === 'success';
              const badgeLabel = !live.genesisMatched
                ? 'UNVERIFIED'
                : txOk
                  ? 'FINALIZED'
                  : t.outcome.toUpperCase();
              return (
                <a
                  key={t.txHash}
                  href={t.explorerUrl}
                  target="_blank"
                  rel="noreferrer"
                  className="flex items-center justify-between rounded-lg border border-slate-700/60 bg-slate-950/75 px-3 py-2 text-xs transition hover:border-emerald-400/50"
                >
                  <div className="min-w-0">
                    <div className="truncate font-semibold text-slate-200">
                      {t.step === 'X402_SPONSORED_SETTLEMENT' ? 'X402_SPONSORED_TX' : t.step}
                    </div>
                    <div className="mono text-[11px] text-slate-400">
                      #{live.genesisMatched ? (t.blockHeight ?? 'n/a') : 'n/a'} · {shortHash(t.txHash, 8, 4)}
                    </div>
                  </div>
                  <span
                    className={`mono ml-2 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                      txOk ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'
                    }`}
                  >
                    {badgeLabel}
                  </span>
                </a>
              );
            })}
          </div>
        </section>
      ) : null}

      {/* ================================================================= */}
      {/* 15-SECOND HERO CAUSAL CONTRAST (Above the fold)                   */}
      {/* ================================================================= */}
      <section className="mt-8">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-xs font-semibold tracking-widest text-slate-400 uppercase">
            15-Second Causal Proof · Same Pre-Revoke AAuth JWT After On-Chain Revocation (Badge #{off.tokenId})
          </h2>
          <span className="mono text-xs text-amber-300">
            JWT Fingerprint: {off.probes.postRevokeSameJwtWhoami.jwtSummary.tokenFingerprintSha256Prefix} · {ghostWindowLabel}
          </span>
        </div>

        <div className="grid gap-5 lg:grid-cols-2">
          {/* LEFT: Without OffboardZero (The Vulnerability) */}
          <div className="relative overflow-hidden rounded-2xl border border-rose-500/35 bg-gradient-to-b from-rose-950/30 to-slate-950/90 p-6 shadow-xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <span className="inline-flex items-center gap-1.5 rounded-md bg-rose-500/15 px-2.5 py-1 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/35">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  {off.probes.postRevokeSameJwtWhoami.verdict === 'accepted'
                    ? 'WITHOUT OFFBOARDZERO · GHOST SESSION OPEN'
                    : `WITHOUT OFFBOARDZERO · PROBE ${off.probes.postRevokeSameJwtWhoami.verdict.toUpperCase()}`}
                </span>
                <h3 className="mt-3 text-xl font-bold text-white">
                  {off.probes.postRevokeSameJwtWhoami.verdict === 'accepted'
                    ? 'Unmodified AAuth Resource Still Accepts Revoked Agent'
                    : `Unmodified AAuth Resource Probe (${off.probes.postRevokeSameJwtWhoami.verdict})`}
                </h3>
              </div>
              <div className="mono shrink-0 whitespace-nowrap rounded-xl border border-rose-500/40 bg-rose-500/15 px-3.5 py-2 text-right">
                <div className="text-xl font-bold text-rose-300">
                  HTTP {off.probes.postRevokeSameJwtWhoami.httpStatus ?? 'N/A'}
                </div>
                <div className="text-[10px] tracking-wide text-rose-200/80 uppercase">
                  {off.probes.postRevokeSameJwtWhoami.verdict === 'accepted' ? 'STILL ACCEPTED' : off.probes.postRevokeSameJwtWhoami.verdict.toUpperCase()}
                </div>
              </div>
            </div>

            <p className="mt-3 text-sm leading-relaxed text-slate-300">
              {off.probes.postRevokeSameJwtWhoami.verdict === 'accepted' ? (
                <>
                  Even after both <span className="mono text-slate-100">CIS-8</span> and{' '}
                  <span className="mono text-slate-100">CIS-8004</span> are finalized{' '}
                  <span className="mono text-rose-300">Revoked</span> on Concordium Testnet, replaying the exact
                  pre-revoke <span className="mono text-slate-100">aa-agent+jwt</span> to{' '}
                  <span className="mono text-cyan-300">{receipt.whoamiUrl}</span> still succeeds because stateless
                  JWTs remain valid until <span className="mono text-amber-300">exp</span> (~1 hour) and upstream
                  issuer lookups cache for <span className="mono text-amber-300">60s</span>.
                </>
              ) : (
                <>
                  Post-revoke probe to <span className="mono text-cyan-300">{receipt.whoamiUrl}</span> returned verdict{' '}
                  <span className="mono text-amber-300">{off.probes.postRevokeSameJwtWhoami.verdict}</span> (HTTP{' '}
                  {off.probes.postRevokeSameJwtWhoami.httpStatus ?? 'N/A'}).
                </>
              )}
            </p>

            <div className="mono mt-4 space-y-2 rounded-xl border border-slate-800/90 bg-slate-950/80 p-3.5 text-xs">
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">On-Chain Revoke Finalized:</span>
                <span className="text-slate-200">{formatUtc(off.revokedFinalizedAt)}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Post-Revoke whoami.aauth.dev:</span>
                <span className="font-semibold text-rose-300">
                  HTTP {off.probes.postRevokeSameJwtWhoami.httpStatus ?? 'N/A'} ({off.probes.postRevokeSameJwtWhoami.verdict})
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400">Pre-Revoke JWT Expiry (exp):</span>
                <span className="text-amber-300">
                  {formatUtc(off.jwtExpIso)} ({ghostWindowLabel})
                </span>
              </div>
            </div>
          </div>

          {/* RIGHT: With OffboardZero (Full-Layer Circuit Breaker) */}
          <div className="relative overflow-hidden rounded-2xl border border-emerald-500/35 bg-gradient-to-b from-emerald-950/30 to-slate-950/90 p-6 shadow-xl">
            <div className="flex items-start justify-between gap-3">
              <div>
                <span className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500/15 px-2.5 py-1 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/35">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  WITH OFFBOARDZERO · FULL-LAYER BLOCK
                </span>
                <h3 className="mt-3 text-xl font-bold text-white">
                  Zero-Cache On-Chain Refusal + Sponsor Kill-List
                </h3>
              </div>
              <div className="mono shrink-0 whitespace-nowrap rounded-xl border border-emerald-500/40 bg-emerald-500/15 px-3.5 py-2 text-right">
                <div className="text-xl font-bold text-emerald-300">0 CCD</div>
                <div className="text-[10px] tracking-wide text-emerald-200/80 uppercase">SPONSOR LEAK</div>
              </div>
            </div>

            <div className="mt-4 space-y-2.5">
              <div className="flex items-center justify-between rounded-xl border border-emerald-500/25 bg-slate-950/80 px-3.5 py-2.5 text-xs">
                <div>
                  <div className="font-semibold text-slate-100">1. Direct On-Chain Verify (0s cache)</div>
                  <div className="mono text-[11px] text-slate-400">
                    verifyConcordium → {off.probes.postRevokeDirectChainVerify.upstreamReason}
                  </div>
                </div>
                <span className="mono rounded-md bg-emerald-500/15 px-2 py-1 font-semibold text-emerald-300">
                  {off.probes.postRevokeDirectChainVerify.verdict.toUpperCase()}
                </span>
              </div>

              <div className="flex items-center justify-between rounded-xl border border-emerald-500/25 bg-slate-950/80 px-3.5 py-2.5 text-xs">
                <div>
                  <div className="font-semibold text-slate-100">2. Post-60s-Cache Issuer Re-Enroll</div>
                  <div className="mono text-[11px] text-slate-400">
                    aauth-testnet.agentcards.site → {off.probes.postCacheReenroll.upstreamReason}
                  </div>
                </div>
                <span className="mono rounded-md bg-emerald-500/15 px-2 py-1 font-semibold text-emerald-300">
                  HTTP {off.probes.postCacheReenroll.httpStatus ?? 'N/A'}
                </span>
              </div>

              <div className="flex items-center justify-between rounded-xl border border-emerald-500/25 bg-slate-950/80 px-3.5 py-2.5 text-xs">
                <div>
                  <div className="font-semibold text-slate-100">3. x402 Sponsored Settlement Gate</div>
                  <div className="mono text-[11px] text-slate-400">
                    Kill-list check blocked at {formatUtc(off.sponsorBlockReceipt.killListCheckedAt)} (before CIS-8
                    revoke broadcast {formatUtc(off.transactions.cis8Revoke.submittedAt)}) · sponsorSignAttempted=
                    {String(off.sponsorBlockReceipt.sponsorSignAttempted)}
                  </div>
                </div>
                <span className="mono rounded-md bg-emerald-500/15 px-2 py-1 font-semibold text-emerald-300">
                  {off.sponsorBlockReceipt.decision}
                </span>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* ================================================================= */}
      {/* SCENARIO A: ORDERED OFFBOARDING TIMELINE                          */}
      {/* ================================================================= */}
      <section className="mt-10 rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <ShieldAlert className="h-5 w-5 text-rose-400" />
              <h2 className="text-lg font-bold text-white">
                Scenario A · Permanent Offboarding State Machine (Badge #{off.tokenId})
              </h2>
            </div>
            <p className="mt-1 text-sm text-slate-400">
              Strict crash-resumable ordering: Local Kill-List Freeze (persisted before broadcast) → Drain In-Flight →
              CIS-8 Key Binding Revoke Finalized → CIS-8004 Badge Revoke Finalized → 3-Probe AAuth Verification.
            </p>
          </div>
          <div className="mono rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-300">
            {off.canonicalBadgeId}
          </div>
        </div>

        {/* Three Distinct Timestamps */}
        <div className="mt-5 grid gap-3 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
              <Clock className="h-3.5 w-3.5 text-emerald-400" /> T1 · On-Chain Revoke Finalized
            </div>
            <div className="mono mt-1.5 text-xs font-semibold text-slate-100">{formatUtc(off.revokedFinalizedAt)}</div>
            <p className="mt-1 text-[11px] text-slate-500">
              Sponsor kill-list froze prior to broadcast; CIS-8 + CIS-8004 finalized and direct verify refuses at T1.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
              <Clock className="h-3.5 w-3.5 text-cyan-400" /> T2 · First Issuer 403 Refusal
            </div>
            <div className="mono mt-1.5 text-xs font-semibold text-slate-100">
              {formatUtc(off.firstIssuerRefusalAt)}
            </div>
            <p className="mt-1 text-[11px] text-slate-500">
              Official AAuth provider rejects fresh re-enroll after 60s cache TTL expires.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
            <div className="flex items-center gap-1.5 text-xs font-medium text-slate-400">
              <Clock className="h-3.5 w-3.5 text-amber-400" /> T3 · Pre-Revoke JWT Expiry (exp)
            </div>
            <div className="mono mt-1.5 text-xs font-semibold text-amber-300">{formatUtc(off.jwtExpIso)}</div>
            <p className="mt-1 text-[11px] text-slate-500">
              {off.probes.postRevokeSameJwtWhoami.verdict === 'accepted'
                ? `${ghostWindowLabel}: until T3, unmodified stateless AAuth resources still return HTTP 200.`
                : `${ghostWindowLabel}: pre-revoke JWT expires at T3 (post-revoke whoami probe verdict: ${off.probes.postRevokeSameJwtWhoami.verdict}).`}
            </p>
          </div>
        </div>

        <div className="mt-5 space-y-2.5">
          <TxLinkRow label="1. CIS-8 Register External Ed25519 Key" tx={off.transactions.cis8Register} badge="aauth:agent" />
          <TxLinkRow label="2. CIS-8004 Register Agent Badge" tx={off.transactions.cis8004Register} badge={`#${off.tokenId}`} />
          <TxLinkRow label="3. CIS-8 Revoke Key Binding (First)" tx={off.transactions.cis8Revoke} badge="ORDERED STEP 1" />
          <TxLinkRow label="4. CIS-8004 Revoke Agent Badge (Second)" tx={off.transactions.cis8004Revoke} badge="ORDERED STEP 2" />
        </div>
      </section>

      {/* ================================================================= */}
      {/* SCENARIO B: OWNERSHIP TRANSFER & PAYABLE INVOICE SPLIT            */}
      {/* ================================================================= */}
      <section className="mt-8 rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <div className="flex items-center gap-2">
              <Wallet className="h-5 w-5 text-cyan-400" />
              <h2 className="text-lg font-bold text-white">
                Scenario B · Ownership Handover &amp; Payable Invoice Split (Badge #{xfer.tokenId})
              </h2>
            </div>
            <p className="mt-1 text-sm text-slate-400">
              Separate state machine from permanent offboarding: badge stays <span className="mono text-emerald-300">Active</span>{' '}
              across Owner A → Owner B transfer, <span className="mono text-cyan-300">CIS-8004.transfer</span>{' '}
              clears <span className="mono text-slate-200">agentWallet</span> to <span className="mono text-amber-300">null</span> on-chain,
              and <span className="mono text-slate-200">SponsoredSettlementGate</span> splits pre-transfer vs. post-transfer invoices.
            </p>
          </div>
          <div className="mono rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5 text-xs text-slate-300">
            Custody Epoch Block: #{xfer.custodyEpochTransferBlock ?? 'n/a'}
          </div>
        </div>

        {/* On-chain agentWallet transition strip */}
        <div className="mt-5 grid gap-3 md:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3.5">
            <div className="text-xs text-slate-400">1. Before Transfer (Owner A)</div>
            <div className="mono mt-1 text-xs font-semibold text-slate-100">
              agentWallet: {shortHash(xfer.walletBeforeTransfer, 12, 6)}
            </div>
          </div>
          <div className="rounded-xl border border-amber-500/35 bg-amber-950/20 p-3.5">
            <div className="text-xs text-amber-300">2. Immediately After CIS-8004.transfer</div>
            <div className="mono mt-1 text-xs font-semibold text-amber-200">
              agentWallet: {String(xfer.walletImmediatelyAfterTransfer)} (cleared by contract)
            </div>
          </div>
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-3.5">
            <div className="text-xs text-emerald-300">3. After Owner B setAgentWallet</div>
            <div className="mono mt-1 text-xs font-semibold text-emerald-200">
              agentWallet: {shortHash(xfer.walletAfterOwnerBSet, 12, 6)}
            </div>
          </div>
        </div>

        {/* Side-by-side Invoice Split */}
        <div className="mt-5 grid gap-4 md:grid-cols-2">
          {/* Pre-Transfer Invoice A -> HALTED */}
          <div className="rounded-xl border border-rose-500/35 bg-rose-950/20 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-bold text-white">Pre-Transfer Invoice A</span>
              <span className="mono inline-flex items-center gap-1 rounded-md bg-rose-500/15 px-2 py-0.5 text-xs font-semibold text-rose-300 ring-1 ring-rose-500/35">
                <XCircle className="h-3.5 w-3.5" />
                {xfer.invoices.preTransferInvoiceA.decision.decision}
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {xfer.invoices.preTransferInvoiceA.decision.explanation}
            </p>
            <div className="mono mt-3 space-y-1 text-[11px] text-slate-400">
              <div>ownerAtAcceptance: {shortHash(xfer.invoices.preTransferInvoiceA.snapshot.ownerAtAcceptance, 12, 6)}</div>
              <div>ownerBeforeSettlement: {shortHash(xfer.invoices.preTransferInvoiceA.decision.ownerBeforeSettlement, 12, 6)}</div>
              <div>sponsorSignAttempted: {String(xfer.invoices.preTransferInvoiceA.decision.sponsorSignAttempted)}</div>
            </div>
          </div>

          {/* Post-Transfer Invoice B -> SETTLED via x402 */}
          <div className="rounded-xl border border-emerald-500/35 bg-emerald-950/20 p-4">
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-bold text-white">Post-Transfer Invoice B (x402 V1 Sponsored)</span>
              <span className="mono inline-flex items-center gap-1 rounded-md bg-emerald-500/15 px-2 py-0.5 text-xs font-semibold text-emerald-300 ring-1 ring-emerald-500/35">
                <CheckCircle2 className="h-3.5 w-3.5" />
                {xfer.invoices.postTransferInvoiceB.decision.decision}
              </span>
            </div>
            <p className="mt-2 text-xs leading-relaxed text-slate-300">
              {xfer.invoices.postTransferInvoiceB.decision.explanation}
            </p>
            <div className="mono mt-3 space-y-1 text-[11px] text-slate-400">
              <div>payTo (Owner B): {shortHash(xfer.invoices.postTransferInvoiceB.snapshot.payTo, 12, 6)}</div>
              <div>amount: {Number(xfer.invoices.postTransferInvoiceB.snapshot.amountMicroCcd) / 1_000_000} CCD (gas paid by sponsor)</div>
              <div>custodyEpochBlock: #{xfer.invoices.postTransferInvoiceB.snapshot.custodyEpochTransferBlock ?? 'n/a'}</div>
            </div>
          </div>
        </div>

        <div className="mt-5 space-y-2.5">
          <TxLinkRow label="1. CIS-8004 Register Transfer Badge (Owner A)" tx={xfer.transactions.cis8004Register} badge={`#${xfer.tokenId}`} />
          <TxLinkRow label="2. CIS-8004 Transfer Ownership (Owner A → Owner B)" tx={xfer.transactions.transferAToB} badge="CLEARS WALLET" />
          <TxLinkRow label="3. CIS-8004 Set Agent Wallet (Owner B)" tx={xfer.transactions.setWalletB} badge="NEW PAYEE" />
          <TxLinkRow label="4. @x402/concordium V1 Sponsored Settlement (Invoice B)" tx={xfer.transactions.x402SponsoredPaymentB} badge="GASLESS CCD" />
        </div>
      </section>

      {/* ================================================================= */}
      {/* 3-MINUTE DIAGNOSTIC & PATH TO PRODUCTION                          */}
      {/* ================================================================= */}
      <section className="mt-8 grid gap-5 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
          <div className="flex items-center gap-2">
            <Terminal className="h-5 w-5 text-emerald-400" />
            <h2 className="text-base font-bold text-white">3-Minute On-Call Diagnostics</h2>
          </div>
          <p className="mt-2 text-sm text-slate-400">
            Re-verify every transaction hash, node genesis, CIS-8 / CIS-8004 final state, and invoice split directly
            from your terminal or <span className="mono text-cyan-300">/api/diagnose</span> — zero private keys needed.
          </p>
          <div className="mono mt-4 rounded-xl border border-slate-800 bg-slate-950 p-3.5 text-xs text-emerald-300">
            <div>$ npm run cli:diagnose -- --run {receipt.runId}</div>
            <div className="mt-1 text-slate-500"># or JSON output for CI / alerting:</div>
            <div>$ npm run cli:diagnose -- --run {receipt.runId} --json</div>
          </div>
          <ul className="mt-4 space-y-1.5 text-xs text-slate-300">
            <li className="flex items-center gap-2">
              <Activity className="h-3.5 w-3.5 text-emerald-400" />
              Distinguishes <span className="mono text-rose-300">refused</span> (confirmed revocation) from{' '}
              <span className="mono text-amber-300">not_confirmed</span> (RPC outage / genesis mismatch).
            </li>
            <li className="flex items-center gap-2">
              <Activity className="h-3.5 w-3.5 text-emerald-400" />
              Guards against <span className="mono text-cyan-300">A → B → A</span> round-trip replay via tri-state{' '}
              <span className="mono text-slate-100">custodyEpoch</span> verification (fail-closed on lookup error).
            </li>
            <li className="flex items-center gap-2">
              <Activity className="h-3.5 w-3.5 text-emerald-400" />
              Zero raw JWTs, zero RFC 9421 signatures, zero PII memos persisted in receipts.
            </li>
          </ul>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
          <div className="flex items-center gap-2">
            <ArrowRight className="h-5 w-5 text-cyan-400" />
            <h2 className="text-base font-bold text-white">Path to Production (Concordium Mainnet)</h2>
          </div>
          <div className="mt-3 space-y-2.5 text-xs text-slate-300">
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="font-semibold text-white">1. Zero-Code Mainnet Profile Swap</div>
              <p className="mt-1 text-slate-400">
                Switch to <span className="mono text-cyan-300">MAINNET_PROFILE</span>: CIS-8{' '}
                <span className="mono">&lt;10081,0&gt;</span>, CIS-8004 <span className="mono">&lt;10082,0&gt;</span>,
                AAuth <span className="mono">aauth.agentcards.site</span>, genesis{' '}
                <span className="mono">9dd9ca4d...</span>. Canonical badge IDs isolate Testnet vs. Mainnet state.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="font-semibold text-white">2. Resource &amp; Facilitator Middleware + HSM</div>
              <p className="mt-1 text-slate-400">
                <strong>After standard AAuth RFC 9421 + JWT signature/exp verification</strong>, mount{' '}
                <span className="mono text-emerald-300">verifyConcordiumAgentToken()</span> on protected routes (closing
                the 1h JWT gap) and wrap x402 sponsor signers in{' '}
                <span className="mono text-emerald-300">SponsoredSettlementGate</span> backed by Postgres/Redis + KMS/HSM.
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="font-semibold text-white">3. Enterprise Identity, PLT Stablecoins &amp; Lawful Disclosure</div>
              <p className="mt-1 text-slate-400">
                Upgrade agent owners to verified <span className="mono text-cyan-300">LEI corporate identity</span>,
                settle post-transfer invoices in <span className="mono text-cyan-300">PLT stablecoins (USDR / EURR)</span>{' '}
                via <span className="mono">@x402/concordium</span>, and preserve Concordium&apos;s{' '}
                <span className="mono text-slate-200">lawful Anonymity Revoker disclosure boundaries</span> (zero PII in
                memos or receipts; identity revealed only under statutory threshold court order).
              </p>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-3">
              <div className="font-semibold text-white">4. Real-World Protocol Discovery</div>
              <p className="mt-1 text-slate-400">
                Live Testnet testing surfaced a double-length-prefix bug (<span className="mono">0x09 0x08</span>) in
                hosted MCP <span className="mono">build_transfer</span>; OffboardZero ships a canonical CIS-2{' '}
                <span className="mono">TokenIdU64</span> encoder (<span className="mono">encodeCis8004TransferParam</span>)
                verified directly on Testnet.
              </p>
            </div>
          </div>
        </div>
      </section>

      <footer className="mt-10 flex flex-col items-center justify-between gap-2 border-t border-slate-800/80 pt-6 text-xs text-slate-500 sm:flex-row">
        <div>
          OffboardZero · Run <span className="mono text-slate-400">{receipt.runId}</span> · Generated{' '}
          {formatUtc(receipt.generatedAt)}
        </div>
        <div className="mono">MIT License · Zero Private Keys in Repo or Browser</div>
      </footer>
    </div>
  );
}
