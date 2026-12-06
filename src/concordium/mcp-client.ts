import type { ExternalKeySpec, NetworkProfile, OnChainAgentRecord, OnChainCis8Binding } from '../core';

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

function parseAgentRecord(raw: unknown): OnChainAgentRecord | null {
  const root = asRecord(raw);
  const node = asRecord(root.agent ?? root);
  const tokenIdRaw = node.token_id ?? root.token_id;
  const owner = asStringOrNull(node.owner ?? node.owner_account ?? root.owner);
  if (tokenIdRaw === undefined || tokenIdRaw === null || !owner) {
    return null;
  }

  const rawStatus = String(node.status ?? root.status ?? 'Active');
  const status: 'Active' | 'Revoked' = rawStatus.toLowerCase() === 'revoked' ? 'Revoked' : 'Active';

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
    lastTransferBlockHeight: null,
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
    const [agentRaw, walletRaw, historyRaw] = await Promise.all([
      this.callTool('agent_of', { network: this.profile.id, token_id: tokenId }),
      this.callTool('get_agent_wallet', { network: this.profile.id, token_id: tokenId }).catch(() => null),
      this.callTool('agent_history', { network: this.profile.id, token_id: tokenId }).catch(() => null),
    ]);

    const record = parseAgentRecord(agentRaw);
    if (!record) return null;

    const walletNode = asRecord(walletRaw);
    const explicitWallet = asStringOrNull(walletNode.agent_wallet ?? walletNode.wallet);
    if (walletRaw !== null && ('agent_wallet' in walletNode || 'wallet' in walletNode)) {
      record.agentWallet = explicitWallet;
    }

    const histNode = asRecord(historyRaw);
    const events = Array.isArray(histNode.events)
      ? histNode.events
      : Array.isArray(histNode.history)
        ? histNode.history
        : [];
    let maxTransferBlock: number | null = null;
    for (const ev of events) {
      const rec = asRecord(ev);
      const kind = String(rec.event_name ?? rec.event_type ?? rec.kind ?? rec.type ?? '').toLowerCase();
      if (kind.includes('transfer')) {
        const bh = Number(rec.block_height ?? rec.blockHeight ?? rec.height);
        if (Number.isFinite(bh) && (maxTransferBlock === null || bh > maxTransferBlock)) {
          maxTransferBlock = bh;
        }
      }
    }
    record.lastTransferBlockHeight = maxTransferBlock;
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

  public async getCis8Binding(key: ExternalKeySpec): Promise<OnChainCis8Binding | null> {
    const raw = await this.callTool('owner_of_key', {
      network: this.profile.id,
      external_key: {
        namespace: key.namespace,
        key_type: key.keyType,
        public_key_hex: key.publicKeyHex,
      },
    });
    if (!raw) return null;
    const node = asRecord(raw);
    const owner = asStringOrNull(node.owner ?? node.account ?? node.concordium_account);
    const foundFlag = node.found;
    if (foundFlag === false || !owner) {
      if (String(node.status ?? '').toLowerCase() === 'revoked') {
        return {
          owner: owner ?? '',
          externalKey: key,
          status: 'Revoked',
          lastUpdated: asStringOrNull(node.updated_at ?? node.revoked_at),
        };
      }
      return null;
    }
    const rawStatus = String(node.status ?? 'Active').toLowerCase();
    return {
      owner,
      externalKey: key,
      status: rawStatus === 'revoked' ? 'Revoked' : 'Active',
      lastUpdated: asStringOrNull(node.updated_at ?? node.registered_at),
    };
  }
}
