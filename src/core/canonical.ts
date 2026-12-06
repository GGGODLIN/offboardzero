import { createHash } from 'node:crypto';
import type { ConcordiumNetworkId, ContractRef, NetworkProfile, RedactedJwtSummary } from './types';

export const TESTNET_PROFILE: NetworkProfile = {
  id: 'testnet',
  caip2: 'ccd:4221332d34e1694168c2a0c0b3fd0f27',
  genesisHash: '4221332d34e1694168c2a0c0b3fd0f273809612cb13d000d5c2e00e85f50f796',
  grpcHost: 'grpc.testnet.concordium.com',
  grpcPort: 20000,
  cis8: { index: 12801, subindex: 0 },
  cis8004: { index: 12802, subindex: 0 },
  mcpUrl: 'https://agent-registry-mcp.concordium.com/mcp',
  aauthIssuer: 'https://aauth-testnet.agentcards.site',
  whoamiUrl: 'https://whoami.aauth.dev/',
  explorerTxBase: 'https://ccdexplorer.io/testnet/transaction/',
  ccdscanTxBase: 'https://testnet.ccdscan.io/?dcount=1&dentity=transaction&dhash=',
};

export const MAINNET_PROFILE: NetworkProfile = {
  id: 'mainnet',
  caip2: 'ccd:9dd9ca4d19e9393877d2c44b70f89acb',
  genesisHash: '9dd9ca4d19e9393877d2c44b70f89acbfc0883c2243e5eeaecc0d1cd0503f478',
  grpcHost: 'grpc.mainnet.concordium.software',
  grpcPort: 20000,
  cis8: { index: 10081, subindex: 0 },
  cis8004: { index: 10082, subindex: 0 },
  mcpUrl: 'https://agent-registry-mcp.concordium.com/mcp',
  aauthIssuer: 'https://aauth.agentcards.site',
  whoamiUrl: 'https://whoami.aauth.dev/',
  explorerTxBase: 'https://ccdexplorer.io/mainnet/transaction/',
  ccdscanTxBase: 'https://ccdscan.io/?dcount=1&dentity=transaction&dhash=',
};

export function getNetworkProfile(network: ConcordiumNetworkId): NetworkProfile {
  return network === 'mainnet' ? MAINNET_PROFILE : TESTNET_PROFILE;
}

/**
 * Network- and registry-isolated canonical badge key so colliding tokenIds across
 * Testnet (<12802,0>) and Mainnet (<10082,0>) never share kill-list or invoice state.
 */
export function buildCanonicalBadgeId(
  genesisHash: string,
  cis8004: ContractRef,
  tokenId: string | number | bigint,
): string {
  const cleanGenesis = genesisHash.trim().toLowerCase();
  if (!/^[0-9a-f]{32,64}$/.test(cleanGenesis)) {
    throw new Error(`Invalid genesis hash: ${genesisHash}`);
  }
  const cleanToken = String(tokenId).trim();
  if (!/^\d+$/.test(cleanToken)) {
    throw new Error(`Invalid numeric tokenId: ${String(tokenId)}`);
  }
  return `ccd:${cleanGenesis.slice(0, 16)}:${cis8004.index},${cis8004.subindex}:${cleanToken}`;
}

export function parseCanonicalBadgeId(canonical: string): {
  genesisPrefix16: string;
  cis8004: ContractRef;
  tokenId: string;
} | null {
  const m = /^ccd:([0-9a-f]{16}):(\d+),(\d+):(\d+)$/.exec(canonical);
  if (!m) return null;
  return {
    genesisPrefix16: m[1],
    cis8004: { index: Number(m[2]), subindex: Number(m[3]) },
    tokenId: m[4],
  };
}

export function buildExplorerUrls(
  profile: NetworkProfile,
  txHash: string,
): { explorerUrl: string; ccdscanUrl: string } {
  return {
    explorerUrl: `${profile.explorerTxBase}${txHash}`,
    ccdscanUrl: `${profile.ccdscanTxBase}${txHash}`,
  };
}

/**
 * Encodes a CIS-2 / CIS-8004 single NFT transfer parameter in canonical TokenIdU64 layout:
 * [u16 LE count=1][u8 tokenIdLen=8][u64 LE tokenId][u8 amount=1][u8 0x00 Account][32B from][u8 0x00 Account][32B to][u16 LE dataLen=0].
 * Avoids the double-length-prefix bug (0x09 0x08) observed in hosted MCP build_transfer.
 */
export function encodeCis8004TransferParam(
  tokenId: string | number | bigint,
  fromAccountBytes: Uint8Array,
  toAccountBytes: Uint8Array,
): string {
  if (fromAccountBytes.length !== 32 || toAccountBytes.length !== 32) {
    throw new Error('Concordium decoded account addresses must be exactly 32 bytes.');
  }
  const idBig = BigInt(tokenId);
  if (idBig < 0n || idBig > 0xffff_ffff_ffff_ffffn) {
    throw new Error(`tokenId out of u64 range: ${String(tokenId)}`);
  }
  const tokenIdBuf = Buffer.alloc(8);
  tokenIdBuf.writeBigUInt64LE(idBig);
  return Buffer.concat([
    Buffer.from([0x01, 0x00]),
    Buffer.from([0x08]),
    tokenIdBuf,
    Buffer.from([0x01]),
    Buffer.from([0x00]),
    Buffer.from(fromAccountBytes),
    Buffer.from([0x00]),
    Buffer.from(toAccountBytes),
    Buffer.from([0x00, 0x00]),
  ]).toString('hex');
}

/**
 * Extracts only non-secret claims and a truncated fingerprint from an AAuth JWT.
 * Raw JWT strings and signing headers are intentionally excluded from persisted receipts.
 * Preserves the distinction between absent `concordium` claim and present-but-malformed claim
 * (aligned with Concordium/concordium-aauth-provider `packages/verify-concordium`).
 */
export function redactJwtMetadata(jwt: string): RedactedJwtSummary {
  const parts = jwt.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed compact JWT (expected 3 dot-separated segments).');
  }
  const rawPayload = Buffer.from(parts[1], 'base64url').toString('utf8');
  const parsed: unknown = JSON.parse(rawPayload);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Malformed JWT payload: expected JSON object.');
  }
  const claims = parsed as Record<string, unknown>;
  const iss = typeof claims.iss === 'string' ? claims.iss : '';
  const sub = typeof claims.sub === 'string' ? claims.sub : '';
  const iat = typeof claims.iat === 'number' ? claims.iat : 0;
  const exp = typeof claims.exp === 'number' ? claims.exp : 0;

  const hasConcordiumKey = Object.prototype.hasOwnProperty.call(claims, 'concordium') && claims.concordium !== undefined;
  let concordiumClaim: RedactedJwtSummary['concordiumClaim'] = null;
  let concordiumClaimMalformedReason: string | null = null;

  if (hasConcordiumKey) {
    const rawCcd = claims.concordium;
    if (!rawCcd || typeof rawCcd !== 'object' || Array.isArray(rawCcd)) {
      concordiumClaimMalformedReason = 'concordium claim must be a JSON object.';
    } else {
      const rec = rawCcd as Record<string, unknown>;
      if (typeof rec.network !== 'string' || typeof rec.owner !== 'string' || typeof rec.badge !== 'string') {
        concordiumClaimMalformedReason = 'concordium claim requires string network, owner, and badge fields.';
      } else if (rec.cis8 === undefined) {
        // Only apply legacy default when `cis8` is completely omitted.
        concordiumClaim = {
          network: rec.network,
          owner: rec.owner,
          badge: rec.badge,
          cis8Namespace: 'aauth:agent',
          cis8KeyType: 'ed25519',
        };
      } else if (!rec.cis8 || typeof rec.cis8 !== 'object' || Array.isArray(rec.cis8)) {
        concordiumClaimMalformedReason = 'concordium.cis8 must be an object when present.';
      } else {
        const cis8 = rec.cis8 as Record<string, unknown>;
        if (typeof cis8.namespace !== 'string' || cis8.namespace.length === 0 || typeof cis8.key_type !== 'string' || cis8.key_type.length === 0) {
          concordiumClaimMalformedReason = 'concordium.cis8 requires non-empty string namespace and key_type when present.';
        } else {
          concordiumClaim = {
            network: rec.network,
            owner: rec.owner,
            badge: rec.badge,
            cis8Namespace: cis8.namespace,
            cis8KeyType: cis8.key_type,
          };
        }
      }
    }
  }

  let cnfPublicKeyHex: string | null = null;
  const cnf = claims.cnf;
  if (cnf && typeof cnf === 'object' && !Array.isArray(cnf)) {
    const jwk = (cnf as { jwk?: Record<string, unknown> }).jwk;
    if (jwk && jwk.kty === 'OKP' && jwk.crv === 'Ed25519' && typeof jwk.x === 'string') {
      const buf = Buffer.from(jwk.x, 'base64url');
      if (buf.length === 32) {
        cnfPublicKeyHex = buf.toString('hex');
      }
    }
  }

  const fingerprint = createHash('sha256').update(jwt, 'utf8').digest('hex').slice(0, 16);

  return {
    iss,
    sub,
    iat,
    exp,
    iatIso: iat > 0 ? new Date(iat * 1000).toISOString() : '',
    expIso: exp > 0 ? new Date(exp * 1000).toISOString() : '',
    tokenFingerprintSha256Prefix: fingerprint,
    concordiumClaimPresent: hasConcordiumKey,
    concordiumClaimMalformedReason,
    concordiumClaim,
    cnfPublicKeyHex,
  };
}

/**
 * Decodes Concordium Base58Check CIS-2 short badge addresses (used inside CAIP-19
 * `ccd:<genesis>/cis-2:<shortAddress>` claims) with strict length and canonical u64 LEB128 bounds.
 */
const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE58_MAP = new Map<string, bigint>([...BASE58_ALPHABET].map((c, i) => [c, BigInt(i)]));
const MAX_CIS2_SHORT_ADDRESS_LEN = 128;
const MAX_U64 = 0xffff_ffff_ffff_ffffn;

function base58CheckDecode(input: string): Buffer {
  if (input.length === 0 || input.length > MAX_CIS2_SHORT_ADDRESS_LEN) {
    throw new Error(`CIS-2 short address length out of bounds (${input.length}).`);
  }
  let num = 0n;
  for (const ch of input) {
    const val = BASE58_MAP.get(ch);
    if (val === undefined) throw new Error(`Invalid Base58 character: ${ch}`);
    num = num * 58n + val;
  }
  const hex = num === 0n ? '' : num.toString(16);
  const bytes = Buffer.from(hex.length % 2 === 1 ? `0${hex}` : hex, 'hex');
  let leadingZeros = 0;
  for (const ch of input) {
    if (ch === '1') leadingZeros += 1;
    else break;
  }
  const full = Buffer.concat([Buffer.alloc(leadingZeros), bytes]);
  if (full.length < 5) throw new Error('Base58Check payload too short.');
  const payload = full.subarray(0, full.length - 4);
  const checksum = full.subarray(full.length - 4);
  const hash1 = createHash('sha256').update(payload).digest();
  const hash2 = createHash('sha256').update(hash1).digest();
  if (!checksum.equals(hash2.subarray(0, 4))) {
    throw new Error('Base58Check checksum mismatch.');
  }
  return payload;
}

function readCanonicalU64Leb128(buf: Buffer, offset: number): { value: bigint; nextOffset: number } {
  let value = 0n;
  let shift = 0n;
  let pos = offset;
  let byteCount = 0;
  while (pos < buf.length) {
    const byte = buf[pos];
    pos += 1;
    byteCount += 1;
    if (byteCount > 10) {
      throw new Error('LEB128 exceeds u64 width.');
    }
    if (byteCount === 10 && byte > 0x01) {
      throw new Error('LEB128 10th byte overflows u64.');
    }
    // Reject non-minimal trailing zero continuation byte
    if (byteCount > 1 && byte === 0x00) {
      throw new Error('Non-canonical overlong LEB128 encoding.');
    }
    value |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      if (value > MAX_U64) throw new Error('LEB128 value overflows u64.');
      return { value, nextOffset: pos };
    }
    shift += 7n;
  }
  throw new Error('Truncated LEB128');
}

export function parseCis2ShortBadgeAddress(shortAddress: string): {
  index: bigint;
  subindex: bigint;
  tokenId: string;
} {
  const payload = base58CheckDecode(shortAddress);
  // Concordium CIS-2 token address format: [version=0x02][index LEB128][subindex LEB128][tokenId bytes (8 LE bytes for TokenIdU64)]
  if (payload[0] !== 0x02) {
    throw new Error(`Unexpected CIS-2 address version byte: ${payload[0]}`);
  }
  const idx = readCanonicalU64Leb128(payload, 1);
  const sub = readCanonicalU64Leb128(payload, idx.nextOffset);
  const tokenBytes = payload.subarray(sub.nextOffset);
  if (tokenBytes.length !== 8) {
    throw new Error(`Expected 8-byte u64 tokenId in CIS-2 badge address, got ${tokenBytes.length} bytes.`);
  }
  const tokenId = tokenBytes.readBigUInt64LE().toString();
  return {
    index: idx.value,
    subindex: sub.value,
    tokenId,
  };
}
