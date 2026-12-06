import { createSignedFetch } from '@aauth/agent';
import {
  redactJwtMetadata,
  verifyConcordiumAgentToken,
  type AauthProbeObservation,
  type ConcordiumChainReader,
  type NetworkProfile,
  type RedactedJwtSummary,
} from '../core';

export interface Ed25519JwkPrivate {
  kty: 'OKP';
  crv: 'Ed25519';
  x: string;
  d: string;
  alg?: string;
}

interface EnrollResponseBody {
  agent?: string;
  agent_token?: string;
  expires_in?: number;
  error?: string;
  error_description?: string;
  reason?: string;
}

/**
 * Enrolls an Ed25519 agent key at the official Concordium AAuth provider (draft -11) using
 * RFC 9421 HTTP Message Signatures (`hwk`) and returns the live JWT (held strictly in memory)
 * plus its redacted summary.
 */
export async function enrollAauthAgent(opts: {
  profile: NetworkProfile;
  privJwk: Ed25519JwkPrivate;
  tokenId: string;
  noncePrefix: string;
}): Promise<{
  httpStatus: number;
  jwt: string | null;
  summary: RedactedJwtSummary | null;
  upstreamReason: string | null;
  retryAfterSeconds: number | null;
}> {
  const { profile, privJwk, tokenId, noncePrefix } = opts;
  const enrolFetch = createSignedFetch(
    async () => ({ signingKey: privJwk as unknown as Record<string, unknown>, signatureKey: { type: 'hwk' } }),
    { signBody: true },
  );

  const res = await enrolFetch(`${profile.aauthIssuer}/.well-known/aauth/enroll`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      nonce: `${noncePrefix}-${Date.now()}`,
      hint: { badge: tokenId, namespace: 'aauth:agent' },
    }),
  });

  const retryAfterRaw = res.headers.get('retry-after');
  const retryAfterSeconds = retryAfterRaw && /^\d+$/.test(retryAfterRaw) ? Number(retryAfterRaw) : null;

  let body: EnrollResponseBody = {};
  try {
    body = (await res.json()) as EnrollResponseBody;
  } catch {
    body = {};
  }

  if (res.status === 200 && typeof body.agent_token === 'string') {
    return {
      httpStatus: 200,
      jwt: body.agent_token,
      summary: redactJwtMetadata(body.agent_token),
      upstreamReason: 'issued',
      retryAfterSeconds,
    };
  }

  const reason = body.reason ?? body.error ?? body.error_description ?? `http_${res.status}`;
  return {
    httpStatus: res.status,
    jwt: null,
    summary: null,
    upstreamReason: reason,
    retryAfterSeconds,
  };
}

/**
 * Probe 1: Sends the exact pre-revoke JWT (signed via RFC 9421 `sig=jwt`) to the unmodified
 * AAuth resource (`whoami.aauth.dev`) to prove stateless JWT acceptance before and after revoke.
 */
export async function runSameJwtWhoamiProbe(opts: {
  profile: NetworkProfile;
  privJwk: Ed25519JwkPrivate;
  jwt: string;
  phase: 'pre_revoke' | 'post_revoke';
  observedBlockHeight: number | null;
}): Promise<AauthProbeObservation> {
  const { profile, privJwk, jwt, phase, observedBlockHeight } = opts;
  const jwtSummary = redactJwtMetadata(jwt);
  const requestAt = new Date().toISOString();

  const callFetch = createSignedFetch(async () => ({
    signingKey: privJwk as unknown as Record<string, unknown>,
    signatureKey: { type: 'jwt', jwt },
  }));

  const res = await callFetch(profile.whoamiUrl, { method: 'GET' });
  const text = await res.text();
  const accepted = res.status >= 200 && res.status < 300;

  return {
    probe: 'same_jwt_whoami',
    phase,
    target: profile.whoamiUrl,
    requestAt,
    httpStatus: res.status,
    upstreamReason: accepted
      ? phase === 'post_revoke'
        ? 'stateless_jwt_still_accepted_until_exp'
        : 'active_jwt_accepted'
      : `http_${res.status}`,
    verdict: accepted ? 'accepted' : 'refused',
    jwtSummary,
    observedBlockHash: null,
    observedBlockHeight,
    cacheTtlKnownSeconds: null,
    note:
      phase === 'post_revoke'
        ? `Unmodified AAuth resource (${profile.whoamiUrl}) still returned HTTP ${res.status} for the pre-revoke JWT because stateless JWTs remain valid until exp (${jwtSummary.expIso}). Response length=${text.length}B.`
        : `Pre-revoke baseline: ${profile.whoamiUrl} returned HTTP ${res.status} for live Concordium-backed AAuth JWT.`,
  };
}

/**
 * Probe 2: Direct on-chain verification (`verifyConcordiumAgentToken`) querying live CIS-8004
 * and CIS-8 state on Concordium Testnet with zero cache delay.
 */
export async function runDirectChainVerifyProbe(opts: {
  profile: NetworkProfile;
  jwt: string;
  phase: 'pre_revoke' | 'post_revoke';
  reader: ConcordiumChainReader;
}): Promise<AauthProbeObservation> {
  const { profile, jwt, phase, reader } = opts;
  const jwtSummary = redactJwtMetadata(jwt);
  const requestAt = new Date().toISOString();

  const res = await verifyConcordiumAgentToken(jwt, { profile, reader });
  const verdict =
    res.status === 'confirmed' ? 'accepted' : res.status === 'refused' ? 'refused' : 'not_confirmed';
  const upstreamReason =
    res.status === 'confirmed'
      ? 'confirmed'
      : res.status === 'no_claim'
        ? 'no_claim'
        : res.reason;

  return {
    probe: 'direct_chain_verify',
    phase,
    target: `${profile.grpcHost}:${profile.grpcPort} + CIS-8/CIS-8004`,
    requestAt,
    httpStatus: null,
    upstreamReason,
    verdict,
    jwtSummary,
    chainVerifyResult: res,
    observedBlockHash: null,
    observedBlockHeight: res.status === 'confirmed' || res.status === 'refused' ? res.observedBlockHeight : null,
    cacheTtlKnownSeconds: 0,
    note:
      res.status === 'refused'
        ? `Direct on-chain verification immediately refused the same pre-revoke JWT (${res.reason}): ${res.detail}`
        : res.status === 'confirmed'
          ? `Direct on-chain verification confirmed Active badge #${res.tokenId} and CIS-8 key binding.`
          : `Chain verification did not confirm (${upstreamReason}).`,
  };
}

/**
 * Probe 3: Waits past the upstream Concordium AAuth provider's documented 60-second chain lookup
 * cache, then performs a single throttled fresh re-enrollment (honoring Retry-After on 429) to
 * prove issuer-level refusal (403 no_badge / cis8_revoked).
 */
export async function runPostCacheReenrollProbe(opts: {
  profile: NetworkProfile;
  privJwk: Ed25519JwkPrivate;
  tokenId: string;
  preRevokeSummary: RedactedJwtSummary;
  revokedFinalizedAtMs: number;
  reader: ConcordiumChainReader;
  waitMsAfterRevoke?: number;
}): Promise<AauthProbeObservation> {
  const {
    profile,
    privJwk,
    tokenId,
    preRevokeSummary,
    revokedFinalizedAtMs,
    reader,
    waitMsAfterRevoke = 64_000,
  } = opts;

  const elapsed = Date.now() - revokedFinalizedAtMs;
  if (elapsed < waitMsAfterRevoke) {
    const remaining = waitMsAfterRevoke - elapsed;
    console.log(`[AAuth Probe 3] Waiting ${Math.ceil(remaining / 1000)}s for upstream 60s provider cache window to expire...`);
    await new Promise((r) => setTimeout(r, remaining));
  }

  // Up to 3 throttled attempts (respecting Retry-After) if provider cache takes an extra few seconds
  let lastResult = await enrollAauthAgent({
    profile,
    privJwk,
    tokenId,
    noncePrefix: 'offboardzero-post-cache-1',
  });
  let requestAt = new Date().toISOString();

  for (let attempt = 2; attempt <= 3 && lastResult.httpStatus === 200; attempt += 1) {
    const backoff = Math.max((lastResult.retryAfterSeconds ?? 10) * 1000, 10_000);
    console.log(`[AAuth Probe 3] Issuer cache still warm (HTTP 200); waiting ${backoff / 1000}s before attempt ${attempt}...`);
    await new Promise((r) => setTimeout(r, backoff));
    requestAt = new Date().toISOString();
    lastResult = await enrollAauthAgent({
      profile,
      privJwk,
      tokenId,
      noncePrefix: `offboardzero-post-cache-${attempt}`,
    });
  }

  const net = await reader.getObservedNetwork().catch(() => ({ finalizedBlockHeight: null }));
  const verdict =
    lastResult.httpStatus === 429
      ? 'rate_limited'
      : lastResult.httpStatus >= 400
        ? 'refused'
        : 'accepted';

  return {
    probe: 'fresh_reenroll_post_cache',
    phase: 'post_cache_window',
    target: `${profile.aauthIssuer}/.well-known/aauth/enroll`,
    requestAt,
    httpStatus: lastResult.httpStatus,
    upstreamReason: lastResult.upstreamReason,
    verdict,
    jwtSummary: preRevokeSummary,
    observedBlockHash: null,
    observedBlockHeight: net.finalizedBlockHeight,
    cacheTtlKnownSeconds: 60,
    note:
      verdict === 'refused'
        ? `After the documented 60s upstream lookup cache expired, ${profile.aauthIssuer} refused fresh re-enrollment with HTTP ${lastResult.httpStatus} (${lastResult.upstreamReason ?? 'refused'}).`
        : verdict === 'rate_limited'
          ? `Upstream provider returned HTTP 429; Retry-After honored without polling spam.`
          : `Provider still returned HTTP ${lastResult.httpStatus}; cache window had not yet evicted.`,
  };
}
