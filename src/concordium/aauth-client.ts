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

const KNOWN_ISSUER_REFUSAL_REASONS = new Set([
  'no_badge',
  'cis8_revoked',
  'badge_revoked',
  'badge_not_active',
  'owner_mismatch',
  'hint_mismatch',
  'key_not_bound',
  'key_revoked',
  'not_eligible',
]);

/**
 * Sanitizes upstream error codes to a tight allowlist/slug so unexpected upstream text
 * can never inject secrets or untrusted prose into persisted public receipts.
 */
export function sanitizeUpstreamReason(raw: unknown, fallback: string): string {
  if (typeof raw !== 'string') return fallback;
  const trimmed = raw.trim().toLowerCase();
  if (/^[a-z0-9_:-]{1,48}$/.test(trimmed)) {
    return trimmed;
  }
  return fallback;
}

export function parseRetryAfterSeconds(headerValue: string | null): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Number(trimmed);
  }
  const dateMs = Date.parse(trimmed);
  if (!Number.isNaN(dateMs)) {
    return Math.max(1, Math.ceil((dateMs - Date.now()) / 1000));
  }
  return null;
}

/**
 * Classifies AAuth re-enrollment HTTP outcomes strictly:
 * - Only HTTP 403 with a known business refusal reason counts as `refused`.
 * - HTTP 429 counts as `rate_limited`.
 * - 5xx, network errors, or unrecognized 4xx count as `not_confirmed` (never fake revocation proof).
 */
export function classifyReenrollOutcome(
  httpStatus: number | null,
  reason: string | null,
): 'accepted' | 'refused' | 'rate_limited' | 'not_confirmed' {
  if (httpStatus === 200 && reason === 'issued') return 'accepted';
  if (httpStatus === 429) return 'rate_limited';
  if (httpStatus === 403 && reason !== null && KNOWN_ISSUER_REFUSAL_REASONS.has(reason)) {
    return 'refused';
  }
  return 'not_confirmed';
}

export async function enrollAauthAgent(opts: {
  profile: NetworkProfile;
  privJwk: Ed25519JwkPrivate;
  tokenId: string;
  noncePrefix: string;
}): Promise<{
  httpStatus: number | null;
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

  let res: Response;
  try {
    res = await enrolFetch(`${profile.aauthIssuer}/.well-known/aauth/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        nonce: `${noncePrefix}-${Date.now()}`,
        hint: { badge: tokenId, namespace: 'aauth:agent' },
      }),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    return {
      httpStatus: null,
      jwt: null,
      summary: null,
      upstreamReason: 'network_error',
      retryAfterSeconds: null,
    };
  }

  const retryAfterSeconds = parseRetryAfterSeconds(res.headers.get('retry-after'));

  let body: EnrollResponseBody = {};
  let bodyReadFailed = false;
  try {
    const parsed: unknown = await res.json();
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      body = parsed as EnrollResponseBody;
    } else {
      bodyReadFailed = true;
    }
  } catch {
    bodyReadFailed = true;
    body = {};
  }

  if (res.status === 200 && !bodyReadFailed && typeof body.agent_token === 'string') {
    return {
      httpStatus: 200,
      jwt: body.agent_token,
      summary: redactJwtMetadata(body.agent_token),
      upstreamReason: 'issued',
      retryAfterSeconds,
    };
  }

  if (res.status === 200) {
    return {
      httpStatus: 200,
      jwt: null,
      summary: null,
      upstreamReason: bodyReadFailed ? 'response_body_read_error' : 'missing_agent_token',
      retryAfterSeconds,
    };
  }

  const sanitizedReason = sanitizeUpstreamReason(body.reason ?? body.error, `http_${res.status}`);
  return {
    httpStatus: res.status,
    jwt: null,
    summary: null,
    upstreamReason: sanitizedReason,
    retryAfterSeconds,
  };
}

/**
 * Probe 1: Sends the exact pre-revoke JWT (signed via RFC 9421 `sig=jwt`) to the unmodified
 * AAuth resource (`whoami.aauth.dev`) with `redirect: 'error'` and explicit deadline.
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

  let res: Response;
  try {
    res = await callFetch(profile.whoamiUrl, {
      method: 'GET',
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    return {
      probe: 'same_jwt_whoami',
      phase,
      target: profile.whoamiUrl,
      requestAt,
      httpStatus: null,
      upstreamReason: 'network_error',
      verdict: 'not_confirmed',
      jwtSummary,
      observedBlockHash: null,
      observedBlockHeight,
      cacheTtlKnownSeconds: null,
      note: `Network error or rejected redirect when probing ${profile.whoamiUrl}.`,
    };
  }

  let text = '';
  try {
    text = await res.text();
  } catch {
    return {
      probe: 'same_jwt_whoami',
      phase,
      target: profile.whoamiUrl,
      requestAt,
      httpStatus: res.status,
      upstreamReason: 'response_body_read_error',
      verdict: 'not_confirmed',
      jwtSummary,
      observedBlockHash: null,
      observedBlockHeight,
      cacheTtlKnownSeconds: null,
      note: `HTTP ${res.status} response body read failed when probing ${profile.whoamiUrl}.`,
    };
  }
  const accepted = res.status >= 200 && res.status < 300;
  const verdict = accepted
    ? 'accepted'
    : res.status === 429
      ? 'rate_limited'
      : res.status === 401 || res.status === 403
        ? 'refused'
        : 'not_confirmed';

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
    verdict,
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
 * Probe 3: Waits past the upstream Concordium AAuth provider's documented 60-second lookup cache,
 * then performs throttled fresh re-enrollment honoring `Retry-After` on HTTP 429.
 * Only HTTP 403 with a known business refusal code counts as `verdict: 'refused'`.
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

  let lastResult = await enrollAauthAgent({
    profile,
    privJwk,
    tokenId,
    noncePrefix: 'offboardzero-post-cache-1',
  });
  let requestAt = new Date().toISOString();

  // Retry cleanly on warm cache (HTTP 200 issued) or rate-limit (HTTP 429) while strictly respecting Retry-After budget.
  const MAX_RETRY_WAIT_SEC = 60;
  for (
    let attempt = 2;
    attempt <= 3 && ((lastResult.httpStatus === 200 && lastResult.upstreamReason === 'issued') || lastResult.httpStatus === 429);
    attempt += 1
  ) {
    if (lastResult.retryAfterSeconds !== null && lastResult.retryAfterSeconds > MAX_RETRY_WAIT_SEC) {
      console.log(
        `[AAuth Probe 3] Upstream Retry-After=${lastResult.retryAfterSeconds}s exceeds ${MAX_RETRY_WAIT_SEC}s retry budget; stopping without early retry.`,
      );
      break;
    }
    const waitSec = lastResult.retryAfterSeconds !== null ? Math.max(lastResult.retryAfterSeconds, 10) : 10;
    const backoff = waitSec * 1000;
    console.log(
      `[AAuth Probe 3] Upstream returned HTTP ${lastResult.httpStatus}; honoring backoff (${waitSec}s) before attempt ${attempt}...`,
    );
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
  const verdict = classifyReenrollOutcome(lastResult.httpStatus, lastResult.upstreamReason);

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
          : verdict === 'not_confirmed'
            ? `Upstream provider returned unconfirmed error (HTTP ${String(lastResult.httpStatus)}, ${lastResult.upstreamReason ?? 'error'}) — NOT counted as confirmed revocation.`
            : `Provider still returned HTTP ${String(lastResult.httpStatus)}; cache window had not yet evicted.`,
  };
}
