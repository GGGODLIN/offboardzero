import type { CustodyEpochState, ExternalKeySpec, NetworkProfile, OnChainAgentRecord, OnChainCis8Binding } from '../core';

interface JsonRpcResponse {
  jsonrpc: string;
  id: number;
  result?: {
    isError?: boolean;
    content?: Array<{ type: string; text?: string }>;
  };
  error?: { code: number; message: string; data?: unknown };
}

export interface BuiltContractCall {
  contractIndex: number;
  contractSubindex: number;
  receiveName: string;
  parameterHex: string;
}

function asRecord(val: unknown): Record<string, unknown> {
  if (val && typeof val === 'object' && !Array.isArray(val)) {
    return val as Record<string, unknown>;
  }
  return {};
}

function asStringOrNull(val: unknown): string | null {
  return typeof val === 'string' && val.length > 0 ? val : null;
}

function extractBuiltContractCall(raw: unknown, label: string): BuiltContractCall {
  const root = asRecord(raw);
  const tx = asRecord(root.transaction ?? root);
  const cAddr = asRecord(tx.contract_address ?? root.contract_address ?? tx.contract ?? root.contract ?? tx.address);
  const indexRaw = cAddr.index;
  const subindexRaw = cAddr.subindex ?? 0;
  const receiveName = asStringOrNull(tx.receive_name ?? tx.entrypoint ?? root.receive_name ?? root.entrypoint);
  const parameterHex = asStringOrNull(tx.parameter_hex ?? tx.params_hex ?? tx.hex ?? root.parameter_hex ?? root.params_hex ?? root.hex);

  if (indexRaw === undefined || !receiveName || !parameterHex) {
    throw new Error(`Unexpected Hosted MCP builder output for ${label}: ${JSON.stringify(raw).slice(0, 400)}`);
  }

  return {
    contractIndex: Number(indexRaw),
    contractSubindex: Number(subindexRaw),
    receiveName,
    parameterHex,
  };
}

function parseStrictStatus(raw: unknown, context: string): 'Active' | 'Revoked' {
  if (typeof raw !== 'string') {
    throw new Error(`Missing on-chain status in ${context}.`);
  }
  const lowered = raw.trim().toLowerCase();
  if (lowered === 'active') return 'Active';
  if (lowered === 'revoked') return 'Revoked';
  throw new Error(`Unrecognized on-chain status "${raw}" in ${context}.`);
}

function parseAgentRecord(raw: unknown): OnChainAgentRecord | null {
  if (raw === null || raw === undefined) return null;
  const root = asRecord(raw);
  const node = asRecord(root.agent ?? root);
  const tokenIdRaw = node.token_id ?? root.token_id;
  const owner = asStringOrNull(node.owner ?? node.owner_account ?? root.owner);
  if (tokenIdRaw === undefined || tokenIdRaw === null || !owner) {
    return null;
  }

  const status = parseStrictStatus(node.status ?? root.status, `agent_of(#${String(tokenIdRaw)})`);

  return {
    tokenId: String(tokenIdRaw),
    tokenAddress: asStringOrNull(node.token_address ?? root.token_address) ?? '',
    ownerAccount: owner,
    agentUri: asStringOrNull(node.agent_uri ?? node.uri ?? root.agent_uri),
    agentWallet: asStringOrNull(node.agent_wallet ?? root.agent_wallet),
    status,
    registeredAt: asStringOrNull(node.registered_at ?? root.registered_at),
    revokedAt: asStringOrNull(node.revoked_at ?? root.revoked_at),
    revocationReason: asStringOrNull(node.revocation_reason ?? root.revocation_reason),
    custodyEpoch: { state: 'unknown', reason: 'agent_history_not_loaded' },
  };
}

export class AgentRegistryMcpClient {
  private readonly profile: NetworkProfile;
  private rpcId = 1;

  constructor(profile: NetworkProfile) {
    this.profile = profile;
  }

  private async callTool(name: string, args: Record<string, unknown>, maxAttempts = 4): Promise<unknown> {
    let lastError: Error | null = null;
    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        const res = await fetch(this.profile.mcpUrl, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json, text/event-stream' },
          body: JSON.stringify({
            jsonrpc: '2.0',
            id: this.rpcId++,
            method: 'tools/call',
            params: { name, arguments: args },
          }),
          signal: AbortSignal.timeout(20_000),
        });

        if (res.status >= 500 || res.status === 429) {
          throw new Error(`Hosted MCP HTTP ${res.status} on ${name}`);
        }
        if (!res.ok) {
          throw new Error(`Hosted MCP HTTP ${res.status} on ${name}`);
        }

        const body = (await res.json()) as JsonRpcResponse;
        if (body.error) {
          throw new Error(`Hosted MCP RPC error on ${name}: ${body.error.message}`);
        }

        const txt = body.result?.content?.[0]?.text ?? '{}';
        if (body.result?.isError) {
          if (/not found|no agent|does not exist/i.test(txt)) {
            return null;
          }
          throw new Error(`Hosted MCP tool error on ${name}: ${txt}`);
        }

        return JSON.parse(txt) as unknown;
      } catch (err) {
        lastError = err instanceof Error ? err : new Error(String(err));
        const retryable = /HTTP (429|5\d\d)|timeout|fetch failed|ECONNRESET|ETIMEDOUT/i.test(lastError.message);
        if (!retryable || attempt === maxAttempts) {
          throw lastError;
        }
        await new Promise((r) => setTimeout(r, 800 * attempt));
      }
    }
    throw lastError ?? new Error(`Hosted MCP failed on ${name}`);
  }

  public async buildCis8CanonicalBytes(ownerAccount: string, key: ExternalKeySpec): Promise<Buffer> {
    const res = asRecord(
      await this.callTool('build_cis8_canonical_bytes', {
        network: this.profile.id,
        concordium_account: ownerAccount,
        external_namespace: key.namespace,
        external_key_namespace: key.namespace,
        external_key_type: key.keyType,
        external_public_key_hex: key.publicKeyHex,
        proof_scheme: 'solana-ed25519',
      }),
    );
    const hex = asStringOrNull(res.bytes_hex ?? res.canonical_bytes_hex ?? res.hex);
    if (!hex) {
      throw new Error(`build_cis8_canonical_bytes missing bytes_hex: ${JSON.stringify(res)}`);
    }
    return Buffer.from(hex, 'hex');
  }

  public async buildCis8Register(sender: string, key: ExternalKeySpec, signatureHex: string): Promise<BuiltContractCall> {
    const raw = await this.callTool('build_cis8_register', {
      network: this.profile.id,
      sender,
      external_key: {
        namespace: key.namespace,
        key_type: key.keyType,
        public_key_hex: key.publicKeyHex,
      },
      proof: {
        scheme: 'solana-ed25519',
        signature_hex: signatureHex,
      },
    });
    return extractBuiltContractCall(raw, 'build_cis8_register');
  }

  public async buildCis8Revoke(sender: string, key: ExternalKeySpec): Promise<BuiltContractCall> {
    const raw = await this.callTool('build_cis8_revoke', {
      network: this.profile.id,
      sender,
      identifier: {
        namespace: key.namespace,
        key_type: key.keyType,
        public_key_hex: key.publicKeyHex,
      },
    });
    return extractBuiltContractCall(raw, 'build_cis8_revoke');
  }

  public async buildRegisterAgent(
    sender: string,
    agentUri: string,
    externalKey?: ExternalKeySpec,
  ): Promise<BuiltContractCall> {
    const args: Record<string, unknown> = {
      network: this.profile.id,
      sender,
      agent_uri: agentUri,
    };
    if (externalKey) {
      args.external_reference = {
        contract_address: { index: this.profile.cis8.index, subindex: this.profile.cis8.subindex },
        kind: 'Cis8',
        key: {
          namespace: externalKey.namespace,
          key_type: externalKey.keyType,
          public_key_hex: externalKey.publicKeyHex,
        },
      };
    }
    const raw = await this.callTool('build_register', args);
    return extractBuiltContractCall(raw, 'build_register');
  }

  public async buildRevokeAgent(sender: string, tokenId: string, reason: string): Promise<BuiltContractCall> {
    const raw = await this.callTool('build_revoke', {
      network: this.profile.id,
      sender,
      token_id: tokenId,
      reason,
    });
    return extractBuiltContractCall(raw, 'build_revoke');
  }

  public async buildSetAgentWalletCanonicalBytes(
    tokenId: string,
    newWallet: string,
    deadlineUnixMs: number,
  ): Promise<Buffer> {
    const res = asRecord(
      await this.callTool('set_agent_wallet_canonical_bytes', {
        network: this.profile.id,
        token_id: tokenId,
        new_wallet: newWallet,
        deadline_unix_ms: deadlineUnixMs,
      }),
    );
    const hex = asStringOrNull(res.bytes_hex ?? res.canonical_bytes_hex ?? res.hex);
    if (!hex) {
      throw new Error(`set_agent_wallet_canonical_bytes missing bytes_hex: ${JSON.stringify(res)}`);
    }
    return Buffer.from(hex, 'hex');
  }

  public async buildSetAgentWallet(
    sender: string,
    tokenId: string,
    newWallet: string,
    deadlineUnixMs: number,
    signatureHex: string,
  ): Promise<BuiltContractCall> {
    const raw = await this.callTool('build_set_agent_wallet', {
      network: this.profile.id,
      sender,
      token_id: tokenId,
      new_wallet: newWallet,
      deadline_unix_ms: deadlineUnixMs,
      signature_hex: signatureHex,
    });
    return extractBuiltContractCall(raw, 'build_set_agent_wallet');
  }

  public async getAgent(tokenId: string): Promise<OnChainAgentRecord | null> {
    const agentRaw = await this.callTool('agent_of', { network: this.profile.id, token_id: tokenId });
    const record = parseAgentRecord(agentRaw);
    if (!record) return null;

    const [walletSettled, historySettled] = await Promise.allSettled([
      this.callTool('get_agent_wallet', { network: this.profile.id, token_id: tokenId }),
      this.callTool('agent_history', { network: this.profile.id, token_id: tokenId }),
    ]);

    if (walletSettled.status === 'fulfilled' && walletSettled.value !== null) {
      const walletNode = asRecord(walletSettled.value);
      if ('agent_wallet' in walletNode || 'wallet' in walletNode) {
        record.agentWallet = asStringOrNull(walletNode.agent_wallet ?? walletNode.wallet);
      }
    }

    // Never turn an agent_history failure into "no transfers" — return explicit `unknown` so the sponsor gate fails closed.
    let custodyEpoch: CustodyEpochState;
    if (historySettled.status !== 'fulfilled' || historySettled.value === null) {
      const reason =
        historySettled.status === 'rejected'
          ? historySettled.reason instanceof Error
            ? historySettled.reason.message
            : String(historySettled.reason)
          : 'agent_history_empty';
      custodyEpoch = { state: 'unknown', reason };
    } else {
      const histNode = asRecord(historySettled.value);
      const events = Array.isArray(histNode.events)
        ? histNode.events
        : Array.isArray(histNode.history)
          ? histNode.history
          : null;
      if (!events) {
        custodyEpoch = { state: 'unknown', reason: 'agent_history_missing_events_array' };
      } else {
        let maxTransferBlock: number | null = null;
        let lastTransferEventId: string | undefined;
        let malformedTransferReason: string | null = null;
        for (const ev of events) {
          const rec = asRecord(ev);
          const kind = String(rec.event_name ?? rec.event_type ?? rec.kind ?? rec.type ?? '').toLowerCase();
          if (kind.includes('transfer')) {
            const rawBh = rec.block_height ?? rec.blockHeight ?? rec.height;
            const bh =
              typeof rawBh === 'number'
                ? rawBh
                : typeof rawBh === 'string' && /^\d+$/.test(rawBh.trim())
                  ? Number(rawBh.trim())
                  : NaN;
            const txHash = asStringOrNull(rec.tx_hash ?? rec.txHash);
            const evIdx = rec.event_index ?? rec.eventIndex ?? 0;
            if (!Number.isInteger(bh) || bh < 0) {
              malformedTransferReason = 'malformed_transfer_event_missing_block_height';
              break;
            }
            if (maxTransferBlock === null || bh >= maxTransferBlock) {
              maxTransferBlock = bh;
              lastTransferEventId = `${bh}:${txHash ?? 'tx'}:${String(evIdx)}`;
            }
          }
        }
        custodyEpoch = malformedTransferReason
          ? { state: 'unknown', reason: malformedTransferReason }
          : maxTransferBlock !== null
            ? { state: 'transferred', lastTransferBlockHeight: maxTransferBlock, lastTransferEventId }
            : { state: 'no_transfers' };
      }
    }

    record.custodyEpoch = custodyEpoch;
    return record;
  }

  public async getAgentByExternalReference(key: ExternalKeySpec): Promise<OnChainAgentRecord | null> {
    const raw = await this.callTool('agent_by_external_reference', {
      network: this.profile.id,
      external_reference: {
        contract_address: { index: this.profile.cis8.index, subindex: this.profile.cis8.subindex },
        kind: 'Cis8',
        key: {
          namespace: key.namespace,
          key_type: key.keyType,
          public_key_hex: key.publicKeyHex,
        },
      },
    });
    const parsed = parseAgentRecord(raw);
    if (!parsed) return null;
    return this.getAgent(parsed.tokenId);
  }

  /**
   * Returns an active or revoked binding, or `null` ONLY when the MCP call succeeded
   * cleanly and confirmed no binding exists. Transport/RPC errors throw so callers never
   * misinterpret service outages as confirmed revocation.
   */
  public async getCis8Binding(key: ExternalKeySpec): Promise<OnChainCis8Binding | null> {
    const raw = await this.callTool('owner_of_key', {
      network: this.profile.id,
      external_key: {
        namespace: key.namespace,
        key_type: key.keyType,
        public_key_hex: key.publicKeyHex,
      },
    });
    if (raw === null) return null;
    if (typeof raw !== 'object' || Array.isArray(raw)) {
      throw new Error('Malformed owner_of_key response: expected JSON object.');
    }
    const node = asRecord(raw);
    if (node.found === false) {
      return null;
    }
    const owner = asStringOrNull(node.owner ?? node.account ?? node.concordium_account);
    if (!owner) {
      if (typeof node.status === 'string' && node.status.trim().toLowerCase() === 'revoked') {
        return {
          owner: '',
          externalKey: key,
          status: 'Revoked',
          lastUpdated: asStringOrNull(node.updated_at ?? node.revoked_at),
        };
      }
      throw new Error('Malformed owner_of_key response: missing owner and found flag.');
    }
    const status = parseStrictStatus(node.status, 'owner_of_key');
    return {
      owner,
      externalKey: key,
      status,
      lastUpdated: asStringOrNull(node.updated_at ?? node.registered_at),
    };
  }
}
