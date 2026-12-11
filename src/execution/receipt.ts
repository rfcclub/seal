import { createHash } from 'node:crypto'
import type { ExecutionReceipt, ReceiptAnchor, ReceiptEntry } from './types.js'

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

export function sha256Json(value: unknown): string {
  return createHash('sha256').update(canonicalJson(value)).digest('hex')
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

export type ReceiptCheck = { valid: true; anchored: boolean } | { valid: false; reason: string }

/**
 * Checks that the receipt is internally consistent: the hash chain is unbroken, it opens
 * and closes with the same run and policy digest, and the header matches the entries.
 *
 * On its own this proves consistency, not origin: anyone who rewrites every entry can
 * rebuild a consistent chain. Pass an anchor (the head hash, policy digest or run id you
 * stored where the agent cannot write) to detect a receipt changed after issuance.
 * `anchored` is true only when a head hash was supplied and matched.
 */
export function verifyReceipt(receipt: ExecutionReceipt, anchor: ReceiptAnchor = {}): ReceiptCheck {
  if (!receipt || !Array.isArray(receipt.entries) || receipt.entries.length < 2) return { valid: false, reason: 'receipt has no entries' }
  let prev = GENESIS_HASH
  for (let i = 0; i < receipt.entries.length; i++) {
    const e = receipt.entries[i]
    if (!e || e.seq !== i) return { valid: false, reason: `entry ${i}: sequence broken` }
    if (e.prev_hash !== prev) return { valid: false, reason: `entry ${i}: chain broken` }
    if (entryHash(e) !== e.hash) return { valid: false, reason: `entry ${i}: content changed` }
    prev = e.hash
  }
  const first = receipt.entries[0]
  const last = receipt.entries[receipt.entries.length - 1]
  if (first.kind !== 'open') return { valid: false, reason: 'receipt does not start with an open entry' }
  if (last.kind !== 'close') return { valid: false, reason: 'receipt is not closed' }
  if (receipt.entries.slice(1, -1).some(e => e.kind === 'open' || e.kind === 'close')) {
    return { valid: false, reason: 'open or close entry in the middle of the receipt' }
  }
  const opening = first.body as { run_id?: unknown; policy?: unknown; policy_sha256?: unknown }
  const closing = last.body as { final_state?: unknown; run_id?: unknown; policy?: unknown; policy_sha256?: unknown }
  for (const [name, a, b] of [
    ['run_id', opening?.run_id, receipt.run_id],
    ['run_id', closing?.run_id, receipt.run_id],
    ['policy_sha256', opening?.policy_sha256, receipt.policy_sha256],
    ['policy_sha256', closing?.policy_sha256, receipt.policy_sha256],
    ['policy', canonicalJson(opening?.policy), canonicalJson(receipt.policy)],
    ['policy', canonicalJson(closing?.policy), canonicalJson(receipt.policy)],
    ['final_state', closing?.final_state, receipt.final_state],
    ['head_hash', last.hash, receipt.head_hash],
  ] as const) {
    if (a !== b) return { valid: false, reason: `${name} does not match the entries` }
  }
  if (anchor.head_hash !== undefined && anchor.head_hash !== receipt.head_hash) {
    return { valid: false, reason: 'head hash does not match the trusted anchor' }
  }
  if (anchor.policy_sha256 !== undefined && anchor.policy_sha256 !== receipt.policy_sha256) {
    return { valid: false, reason: 'policy digest does not match the trusted anchor' }
  }
  if (anchor.run_id !== undefined && anchor.run_id !== receipt.run_id) {
    return { valid: false, reason: 'run id does not match the trusted anchor' }
  }
  return { valid: true, anchored: anchor.head_hash !== undefined }
}

export function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v)
  }
  return value
}
