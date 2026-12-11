import { createHash } from 'node:crypto'
import type { ExecutionReceipt, ReceiptEntry } from './types.js'

export const GENESIS_HASH = '0'.repeat(64)

/** Stable JSON: object keys sorted, so the same entry always hashes the same. */
export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value) ?? 'null'
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  const obj = value as Record<string, unknown>
  return `{${Object.keys(obj).sort()
    .filter(k => obj[k] !== undefined)
    .map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
}

export function entryHash(entry: Omit<ReceiptEntry, 'hash'>): string {
  return createHash('sha256').update(canonicalJson({
    seq: entry.seq, kind: entry.kind, at: entry.at, body: entry.body, prev_hash: entry.prev_hash,
  })).digest('hex')
}

/** Append-only, hash-chained log. Entries are deep-copied in and frozen. */
export class ReceiptLog {
  private readonly entries: ReceiptEntry[] = []

  constructor(private readonly clock: () => string = () => new Date().toISOString()) {}

  append(kind: ReceiptEntry['kind'], body: unknown): ReceiptEntry {
    const prev = this.entries[this.entries.length - 1]
    const draft = {
      seq: this.entries.length,
      kind,
      at: this.clock(),
      body: structuredClone(body),
      prev_hash: prev ? prev.hash : GENESIS_HASH,
    }
    const entry = deepFreeze({ ...draft, hash: entryHash(draft) })
    this.entries.push(entry)
    return entry
  }

  snapshot(): ReceiptEntry[] {
    return this.entries.map(e => structuredClone(e))
  }
}

/** Checks that no entry was edited, dropped, reordered or inserted. */
export function verifyReceipt(receipt: ExecutionReceipt): { valid: true } | { valid: false; reason: string } {
  if (!receipt || !Array.isArray(receipt.entries)) return { valid: false, reason: 'receipt has no entries' }
  let prev = GENESIS_HASH
  for (let i = 0; i < receipt.entries.length; i++) {
    const e = receipt.entries[i]
    if (!e || e.seq !== i) return { valid: false, reason: `entry ${i}: sequence broken` }
    if (e.prev_hash !== prev) return { valid: false, reason: `entry ${i}: chain broken` }
    if (entryHash(e) !== e.hash) return { valid: false, reason: `entry ${i}: content changed` }
    prev = e.hash
  }
  const last = receipt.entries[receipt.entries.length - 1]
  if (!last || last.kind !== 'close') return { valid: false, reason: 'receipt is not closed' }
  const closing = last.body as { final_state?: unknown; policy?: unknown }
  if (closing?.final_state !== receipt.final_state) {
    return { valid: false, reason: 'final state does not match the close entry' }
  }
  if (canonicalJson(closing.policy) !== canonicalJson(receipt.policy)) {
    return { valid: false, reason: 'policy does not match the close entry' }
  }
  return { valid: true }
}

export function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v)
  }
  return value
}
