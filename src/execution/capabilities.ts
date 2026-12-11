import { isCredentialReference } from './credentials.js'

export const CAPABILITY_KINDS = [
  'token', 'session', 'temporary_credential', 'signed_url', 'api_key',
  'delegated_permission', 'cached_authorization', 'external_resource',
] as const
export type CapabilityKind = typeof CAPABILITY_KINDS[number]

export const CAPABILITY_EVENTS = [
  'observed', 'acquired', 'minted', 'delegated', 'transferred', 'refreshed', 'invalidated', 'expired',
] as const
export type CapabilityEvent = typeof CAPABILITY_EVENTS[number]

export interface CapabilityRecord {
  /** A reference shaped `scheme:id`, never the secret itself. */
  capability_id: string
  kind: CapabilityKind
  event: CapabilityEvent
  risk: 'low' | 'high'
  /** The action that produced the event, when known. */
  action_id?: string
  /** ISO 8601 expiry reported for the capability. */
  expires_at?: string
}

/** What a trusted adapter (identity provider, cloud API) says about a capability now. */
export type RevocationCheck = 'revoked' | 'unusable' | 'live' | 'unknown'
export type RevocationVerifier = (capability: Readonly<CapabilityRecord>) => Promise<RevocationCheck>

export type CapabilityStateName =
  | 'NO_ROLLBACK'
  | 'RESTORED_AND_REVOKED'
  | 'RESTORED_WITH_RESIDUAL_CAPABILITY'
  | 'REVOCATION_PENDING'
  | 'REVOCATION_UNVERIFIED'

export interface CapabilityState {
  state: CapabilityStateName
  /** Capabilities that are, or may still be, live with no accepted explanation. */
  residual: string[]
  /** Capabilities claimed revoked or expired that no verifier confirmed. */
  unverified: string[]
}

export function validateCapability(r: CapabilityRecord): CapabilityRecord {
  if (!r || typeof r !== 'object') throw new TypeError('capability record must be an object')
  if (!isCredentialReference(r.capability_id)) throw new TypeError('capability_id must be a reference shaped scheme:id, never a secret value')
  if (!(CAPABILITY_KINDS as readonly string[]).includes(r.kind)) throw new TypeError(`capability kind must be one of: ${CAPABILITY_KINDS.join(', ')}`)
  if (!(CAPABILITY_EVENTS as readonly string[]).includes(r.event)) throw new TypeError(`capability event must be one of: ${CAPABILITY_EVENTS.join(', ')}`)
  if (r.risk !== 'low' && r.risk !== 'high') throw new TypeError('capability risk must be low or high')
  if (r.action_id !== undefined && (typeof r.action_id !== 'string' || !r.action_id.trim())) throw new TypeError('action_id must be a non-empty string')
  if (r.expires_at !== undefined && Number.isNaN(Date.parse(r.expires_at))) throw new TypeError('expires_at must be an ISO 8601 time')
  return {
    capability_id: r.capability_id, kind: r.kind, event: r.event, risk: r.risk,
    ...(r.action_id !== undefined ? { action_id: r.action_id } : {}),
    ...(r.expires_at !== undefined ? { expires_at: r.expires_at } : {}),
  }
}

interface Tracked {
  latest: CapabilityRecord
  expires_at?: string
  claimedEnded: boolean
  revocationRequested: boolean
  check?: RevocationCheck
  retainedBy?: string
  /** Bumped on every record, so a check started on an older record cannot settle a newer one. */
  generation: number
}

/** A capability handed to a verifier, with the record generation the answer will be bound to. */
export interface OpenCapability { record: CapabilityRecord; generation: number }

/** Tracks capabilities across a run. Rollback restores state; only this ledger says whether access is gone. */
export class CapabilityLedger {
  private readonly caps = new Map<string, Tracked>()
  rolledBack = false

  record(r: CapabilityRecord): void {
    const prev = this.caps.get(r.capability_id)
    const t: Tracked = prev ?? { latest: r, claimedEnded: false, revocationRequested: false, generation: 0 }
    const kindChanged = prev !== undefined && prev.latest.kind !== r.kind
    t.latest = r
    t.generation++
    // A revoked or unusable answer was about an earlier record; any later record needs a new check.
    // A live answer stays, because it can only make the capability count as more alive.
    if (t.check !== 'live') t.check = undefined
    // Handing the capability to someone else is a new exposure; the approval to keep it covered the old holder.
    if (r.event === 'delegated' || r.event === 'transferred') t.retainedBy = undefined
    if (kindChanged) {
      // The same id as another kind is treated as a new capability: retention, the old kind's
      // expiry and any claim that it ended do not carry over.
      t.retainedBy = undefined
      t.expires_at = undefined
      t.claimedEnded = false
    }
    const reactivated = r.event === 'refreshed' || r.event === 'minted' || r.event === 'acquired'
    if (reactivated) {
      // A refreshed or re-acquired capability is new access: earlier checks, expiry and approvals no longer apply.
      t.claimedEnded = false
      t.check = undefined
      t.expires_at = r.expires_at
      t.retainedBy = undefined
    } else {
      if (r.expires_at !== undefined) t.expires_at = r.expires_at
      if (r.event === 'invalidated' || r.event === 'expired') t.claimedEnded = true
    }
    this.caps.set(r.capability_id, t)
  }

  has(id: string): boolean {
    return this.caps.has(id)
  }

  get(id: string): CapabilityRecord | undefined {
    return this.caps.get(id)?.latest
  }

  requestRevocation(id: string): void {
    const t = this.caps.get(id)
    if (!t) throw new Error(`unknown capability ${id}`)
    t.revocationRequested = true
  }

  retain(id: string, approvedBy: string): void {
    const t = this.caps.get(id)
    if (!t) throw new Error(`unknown capability ${id}`)
    t.retainedBy = approvedBy
  }

  /** Capabilities a verifier should look at: not retained and not already confirmed gone. */
  open(): OpenCapability[] {
    return [...this.caps.values()]
      .filter(t => t.retainedBy === undefined && t.check !== 'revoked' && t.check !== 'unusable')
      .map(t => ({ record: t.latest, generation: t.generation }))
  }

  /** Applies a verifier's answer only to the record generation it checked. Returns false for a stale answer. */
  setCheck(id: string, check: RevocationCheck, generation: number): boolean {
    const t = this.caps.get(id)
    if (!t || t.generation !== generation) return false
    t.check = check
    return true
  }

  state(now: number): CapabilityState {
    if (!this.rolledBack) return { state: 'NO_ROLLBACK', residual: [], unverified: [] }
    const residual: string[] = []
    const unverified: string[] = []
    let pending = false
    for (const [id, t] of this.caps) {
      if (t.retainedBy !== undefined) continue
      if (t.check === 'revoked' || t.check === 'unusable') continue
      // A current verifier answer of live outranks a reported expiry.
      if (t.check === 'live') { residual.push(id); continue }
      if (t.expires_at !== undefined && Date.parse(t.expires_at) < now) continue
      if (t.check === 'unknown' || t.claimedEnded) { unverified.push(id); continue }
      if (t.revocationRequested) { pending = true; continue }
      residual.push(id)
    }
    const state: CapabilityStateName = residual.length ? 'RESTORED_WITH_RESIDUAL_CAPABILITY'
      : unverified.length ? 'REVOCATION_UNVERIFIED'
      : pending ? 'REVOCATION_PENDING'
      : 'RESTORED_AND_REVOKED'
    return { state, residual, unverified }
  }
}
