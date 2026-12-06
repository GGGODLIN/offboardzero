import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { RunReceipt } from '@/core';

export function loadDefaultRunReceipt(): RunReceipt {
  const receiptPath = join(process.cwd(), 'data', 'testnet-run-receipt.json');
  return JSON.parse(readFileSync(receiptPath, 'utf8')) as RunReceipt;
}
