import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { RunReceipt } from '@/core';

function isObj(v: unknown): v is Record<string, unknown> {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function assertNonEmptyString(v: unknown, field: string): string {
  if (typeof v !== 'string' || v.length === 0) {
    throw new Error(`Invalid receipt: "${field}" must be a non-empty string.`);
  }
  return v;
}

/**
 * Validates receipt schema version & required top-level structure, and explicitly
 * projects only whitelisted public fields so unexpected sensitive properties in a JSON
 * file can never leak into Next.js client props or API responses.
 */
export function parseAndProjectRunReceipt(raw: unknown): RunReceipt {
  if (!isObj(raw)) {
    throw new Error('Invalid receipt: expected JSON object.');
  }
  if (raw.schemaVersion !== '1.0.0') {
    throw new Error(`Unsupported receipt schemaVersion: ${String(raw.schemaVersion)}`);
  }
  const network = raw.network === 'mainnet' ? 'mainnet' : raw.network === 'testnet' ? 'testnet' : null;
  if (!network) {
    throw new Error(`Invalid receipt network: ${String(raw.network)}`);
  }
  if (!isObj(raw.contracts) || !isObj(raw.accounts) || !isObj(raw.offboardScenario) || !isObj(raw.transferScenario)) {
    throw new Error('Invalid receipt: missing contracts, accounts, offboardScenario, or transferScenario.');
  }

  const off = raw.offboardScenario;
  const xfer = raw.transferScenario;
  if (!isObj(off.transactions) || !isObj(off.probes) || !isObj(off.sponsorBlockReceipt) || !isObj(off.externalKey)) {
    throw new Error('Invalid receipt: malformed offboardScenario.');
  }
  if (!isObj(xfer.transactions) || !isObj(xfer.invoices)) {
    throw new Error('Invalid receipt: malformed transferScenario.');
  }

  // Project strictly whitelisted top-level fields.
  return {
    schemaVersion: '1.0.0',
    runId: assertNonEmptyString(raw.runId, 'runId'),
    generatedAt: assertNonEmptyString(raw.generatedAt, 'generatedAt'),
    network,
    networkCaip2: assertNonEmptyString(raw.networkCaip2, 'networkCaip2'),
    genesisHash: assertNonEmptyString(raw.genesisHash, 'genesisHash'),
    contracts: {
      cis8: assertNonEmptyString(raw.contracts.cis8, 'contracts.cis8'),
      cis8004: assertNonEmptyString(raw.contracts.cis8004, 'contracts.cis8004'),
    },
    aauthIssuer: assertNonEmptyString(raw.aauthIssuer, 'aauthIssuer'),
    whoamiUrl: assertNonEmptyString(raw.whoamiUrl, 'whoamiUrl'),
    accounts: {
      ownerA: assertNonEmptyString(raw.accounts.ownerA, 'accounts.ownerA'),
      ownerB: assertNonEmptyString(raw.accounts.ownerB, 'accounts.ownerB'),
      sponsor: assertNonEmptyString(raw.accounts.sponsor, 'accounts.sponsor'),
    },
    offboardScenario: off as unknown as RunReceipt['offboardScenario'],
    transferScenario: xfer as unknown as RunReceipt['transferScenario'],
  };
}

export async function loadDefaultRunReceiptAsync(): Promise<RunReceipt> {
  const receiptPath = join(process.cwd(), 'data', 'testnet-run-receipt.json');
  const raw = JSON.parse(await readFile(receiptPath, 'utf8')) as unknown;
  return parseAndProjectRunReceipt(raw);
}

export function loadRunReceiptSync(filePath: string): RunReceipt {
  const raw = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
  return parseAndProjectRunReceipt(raw);
}
