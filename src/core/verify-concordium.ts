import { parseCis2ShortBadgeAddress, redactJwtMetadata } from './canonical';
import type {
  ExternalKeySpec,
  NetworkProfile,
  OnChainAgentRecord,
  OnChainCis8Binding,
  VerifyConcordiumResult,
} from './types';

export interface ConcordiumChainReader {
  getObservedNetwork(): Promise<{ caip2: string; genesisHash: string; finalizedBlockHeight: number | null }>;
  getAgent(tokenId: string): Promise<OnChainAgentRecord | null>;
  getCis8Binding(key: ExternalKeySpec): Promise<OnChainCis8Binding | null>;
  getAgentByExternalReference(key: ExternalKeySpec): Promise<OnChainAgentRecord | null>;
}

export interface VerifyConcordiumOptions {
  profile: NetworkProfile;
  reader: ConcordiumChainReader;
  allowedNamespaces?: '*' | string[];
}

/**
 * Pure, deterministic on-chain verification matching Concordium/concordium-aauth-provider
 * (`packages/verify-concordium`).
 *
 * IMPORTANT SECURITY BOUNDARY: Callers MUST verify RFC 9421 HTTP Message Signatures and
 * AAuth JWT signature/exp/iss/aud FIRST using `@aauth/agent` before invoking this function.
 * This verifier checks the live on-chain CIS-8 + CIS-8004 state for an already-authenticated token.
 * Never conflates `not_confirmed` (node mismatch / RPC outage) with `refused` (confirmed revocation).
 */
export async function verifyConcordiumAgentToken(
  tokenOrSummary: string,
  options: VerifyConcordiumOptions,
): Promise<VerifyConcordiumResult> {
  const { profile, reader, allowedNamespaces = '*' } = options;

  let summary;
  try {
    summary = redactJwtMetadata(tokenOrSummary);
  } catch (err) {
    return {
      status: 'refused',
      reason: 'malformed_token',
      detail: err instanceof Error ? err.message : String(err),
      observedBlockHeight: null,
    };
  }

  if (!summary.concordiumClaimPresent) {
    return { status: 'no_claim' };
  }

  if (summary.concordiumClaimMalformedReason || !summary.concordiumClaim) {
    return {
      status: 'refused',
      reason: 'malformed_claim',
      detail: summary.concordiumClaimMalformedReason ?? 'Malformed concordium claim.',
      observedBlockHeight: null,
    };
  }

  const claim = summary.concordiumClaim;

  if (claim.network !== profile.caip2) {
    return {
      status: 'refused',
      reason: 'network_mismatch',
      detail: `Claim network ${claim.network} != configured ${profile.caip2}`,
      observedBlockHeight: null,
    };
  }

  const prefix = `${profile.caip2}/cis-2:`;
  if (!claim.badge.startsWith(prefix)) {
    return {
      status: 'refused',
      reason: 'malformed_claim',
      detail: `Badge "${claim.badge}" is not a CAIP-19 CIS-2 address on ${profile.caip2}`,
      observedBlockHeight: null,
    };
  }

  let parsedBadge: { index: bigint; subindex: bigint; tokenId: string };
  try {
    parsedBadge = parseCis2ShortBadgeAddress(claim.badge.slice(prefix.length));
  } catch (err) {
    return {
      status: 'refused',
      reason: 'malformed_claim',
      detail: err instanceof Error ? err.message : 'Invalid CIS-2 badge address',
      observedBlockHeight: null,
    };
  }

  if (parsedBadge.index !== BigInt(profile.cis8004.index) || parsedBadge.subindex !== BigInt(profile.cis8004.subindex)) {
    return {
      status: 'refused',
      reason: 'contract_mismatch',
      detail: `Badge contract <${parsedBadge.index.toString()},${parsedBadge.subindex.toString()}> != configured <${profile.cis8004.index},${profile.cis8004.subindex}>`,
      observedBlockHeight: null,
    };
  }

  if (!summary.cnfPublicKeyHex) {
    return {
      status: 'refused',
      reason: 'missing_cnf',
      detail: 'Token is missing a 32-byte Ed25519 cnf.jwk confirmation key.',
      observedBlockHeight: null,
    };
  }

  if (claim.cis8KeyType !== 'ed25519') {
    return {
      status: 'refused',
      reason: 'unsupported_key_type',
      detail: `Unsupported key_type "${claim.cis8KeyType}"; AAuth requires ed25519.`,
      observedBlockHeight: null,
    };
  }

  if (allowedNamespaces !== '*' && !allowedNamespaces.includes(claim.cis8Namespace)) {
    return {
      status: 'refused',
      reason: 'namespace_not_allowed',
      detail: `CIS-8 namespace "${claim.cis8Namespace}" is outside configured allow-list.`,
      observedBlockHeight: null,
    };
  }

  let observedNet: { caip2: string; genesisHash: string; finalizedBlockHeight: number | null };
  try {
    observedNet = await reader.getObservedNetwork();
  } catch (err) {
    return {
      status: 'not_confirmed',
      reason: 'chain_unavailable',
      detail: err instanceof Error ? err.message : String(err),
      expectedNetwork: profile.caip2,
      observedGenesis: null,
    };
  }

  if (observedNet.caip2 !== profile.caip2 || observedNet.genesisHash.toLowerCase() !== profile.genesisHash.toLowerCase()) {
    return {
      status: 'not_confirmed',
      reason: 'node_network_mismatch',
      detail: `Connected node is ${observedNet.caip2} (${observedNet.genesisHash.slice(0, 12)}), expected ${profile.caip2}.`,
      expectedNetwork: profile.caip2,
      observedGenesis: observedNet.genesisHash,
    };
  }

  const key: ExternalKeySpec = {
    namespace: claim.cis8Namespace,
    keyType: claim.cis8KeyType,
    publicKeyHex: summary.cnfPublicKeyHex,
  };

  let agent: OnChainAgentRecord | null;
  let binding: OnChainCis8Binding | null;
  let byKey: OnChainAgentRecord | null;
  try {
    [agent, binding, byKey] = await Promise.all([
      reader.getAgent(parsedBadge.tokenId),
      reader.getCis8Binding(key),
      reader.getAgentByExternalReference(key),
    ]);
  } catch (err) {
    return {
      status: 'not_confirmed',
      reason: 'chain_error',
      detail: err instanceof Error ? err.message : String(err),
      expectedNetwork: profile.caip2,
      observedGenesis: observedNet.genesisHash,
    };
  }

  const h = observedNet.finalizedBlockHeight;

  if (!agent) {
    return { status: 'refused', reason: 'badge_not_found', detail: `Badge #${parsedBadge.tokenId} does not exist.`, observedBlockHeight: h };
  }
  if (agent.status !== 'Active') {
    return {
      status: 'refused',
      reason: 'badge_not_active',
      detail: `CIS-8004 badge #${parsedBadge.tokenId} status is ${agent.status}.`,
      observedBlockHeight: h,
    };
  }
  if (agent.ownerAccount !== claim.owner) {
    return {
      status: 'refused',
      reason: 'owner_mismatch',
      detail: `On-chain badge owner ${agent.ownerAccount} != claim owner ${claim.owner}.`,
      observedBlockHeight: h,
    };
  }
  if (!binding) {
    return {
      status: 'refused',
      reason: 'key_not_bound',
      detail: `Ed25519 key ${key.publicKeyHex.slice(0, 12)}... has no CIS-8 binding under ${key.namespace}.`,
      observedBlockHeight: h,
    };
  }
  if (binding.status !== 'Active') {
    return {
      status: 'refused',
      reason: 'key_binding_revoked',
      detail: `CIS-8 key binding for ${key.publicKeyHex.slice(0, 12)}... is ${binding.status}.`,
      observedBlockHeight: h,
    };
  }
  if (binding.owner !== claim.owner) {
    return {
      status: 'refused',
      reason: 'key_owner_mismatch',
      detail: `CIS-8 binding owner ${binding.owner} != claim owner ${claim.owner}.`,
      observedBlockHeight: h,
    };
  }
  if (!byKey || byKey.tokenId !== parsedBadge.tokenId) {
    return {
      status: 'refused',
      reason: 'badge_key_mismatch',
      detail: `CIS-8 external reference does not resolve back to badge #${parsedBadge.tokenId}.`,
      observedBlockHeight: h,
    };
  }

  return {
    status: 'confirmed',
    network: profile.caip2,
    badge: claim.badge,
    tokenId: parsedBadge.tokenId,
    owner: agent.ownerAccount,
    observedBlockHeight: h,
  };
}
