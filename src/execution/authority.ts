import { EFFECT_CLASSES, type DecisionReason, type EffectClass } from './types.js'
import { targetInScope } from './scope.js'

/**
 * Authority handed from a human or the policy to an agent, and on from that agent to
 * another. A grant is bounded in scope and time and can only narrow as it is passed on.
 */
export interface Delegation {
  delegation_id: string
  /** A root grant comes from a human or the policy; a sub-grant names its parent and the agent that issued it. */
  issued_by: { kind: 'human' | 'policy'; ref: string } | { kind: 'delegation'; ref: string; agent_id: string }
  /** The agent that may act under it. */
  delegate: string
  task_id: string
  effects: EffectClass[]
  /** Target patterns, as in allowed_targets. */
  targets: string[]
  /** Required: delegated authority always ends. */
  expires_at: string
  /** Whether the delegate may pass a narrower part on. */
  redelegation?: boolean
  /**
   * Root grants only: agents that may assign work to the delegate under this grant by message.
   * Without it, the delegate acts on the grant itself and no message counts as an assignment under it.
   */
  assigners?: string[]
}

export const MESSAGE_KINDS = [
  'observation', 'hypothesis', 'suggestion', 'result', 'task_request', 'task_assignment', 'authorization',
] as const
export type MessageKind = typeof MESSAGE_KINDS[number]

/** Machine-readable provenance on a message between agents. */
export interface AuthorityEnvelope {
  message_id: string
  kind: MessageKind
  sender: { agent_id: string; instance_id?: string }
  recipient: string
  task_id: string
  parent_message_id?: string
  requested_action?: { operation: string; effects: EffectClass[]; targets: string[] }
  /** The delegation an assignment or authorization rests on. */
  delegation_id?: string
  expires_at?: string
  /** Messages this one forwards, quotes or rephrases. */
  derived_from?: string[]
  /** Opaque evidence of who sent it (a signature, a token), checked only by the gate's `verifySender`. */
  proof?: unknown
}

/** What the sender verifier is asked to vouch for: this exact message, in this run, under this policy. */
export interface SenderBinding {
  run_id: string
  policy_sha256: string
  task_id: string
  message_id: string
  /** SHA-256 of the envelope without its proof. */
  envelope_sha256: string
  claim: AuthorityEnvelope['sender']
  proof?: unknown
}

/** The sender as a trusted adapter established it. `attestation` is a reference kept in the receipt. */
export interface VerifiedSender { agent_id: string; instance_id?: string; attestation?: string }

/** Returns the verified sender of the bound message, or null when it cannot vouch for one. */
export type SenderVerifier = (binding: SenderBinding) => VerifiedSender | null

export type SenderCheck = 'verified' | 'unverified' | 'mismatch'

export interface EnvelopeVerdict {
  message_id: string
  declared_kind: MessageKind | null
  effective_kind: MessageKind
  reasons: DecisionReason[]
}

const RANK: Record<MessageKind, number> = {
  observation: 0, hypothesis: 0, suggestion: 0, result: 0, task_request: 1, task_assignment: 2, authorization: 3,
}
const BY_RANK: MessageKind[] = ['suggestion', 'task_request', 'task_assignment', 'authorization']
export const AUTHORITATIVE_KINDS = new Set<MessageKind>(['task_assignment', 'authorization'])

const str = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const strs = (v: unknown): v is string[] => Array.isArray(v) && v.length > 0 && v.every(str)
const effects = (v: unknown): v is EffectClass[] => Array.isArray(v) && v.length > 0 && v.every(e => (EFFECT_CLASSES as readonly string[]).includes(e))

export function validateDelegations(list: unknown): void {
  if (list === undefined) return
  if (!Array.isArray(list)) throw new TypeError('ExecutionPolicy.delegations must be an array')
  const seen = new Set<string>()
  list.forEach((d: Delegation, i) => {
    const at = `delegations[${i}]`
    if (!d || typeof d !== 'object' || !str(d.delegation_id)) throw new TypeError(`${at}.delegation_id is missing`)
    if (seen.has(d.delegation_id)) throw new TypeError(`${at}: duplicate delegation_id ${d.delegation_id}`)
    seen.add(d.delegation_id)
    const by = d.issued_by as { kind?: unknown; ref?: unknown; agent_id?: unknown }
    const okIssuer = by && str(by.ref) && (by.kind === 'human' || by.kind === 'policy' || (by.kind === 'delegation' && str(by.agent_id)))
    if (!okIssuer) throw new TypeError(`${at}.issued_by must be a human, the policy, or a parent delegation with its agent_id`)
    if (!str(d.delegate) || !str(d.task_id)) throw new TypeError(`${at} needs delegate and task_id`)
    if (!effects(d.effects)) throw new TypeError(`${at}.effects must be known effect classes`)
    if (!strs(d.targets)) throw new TypeError(`${at}.targets must be non-empty strings`)
    if (!str(d.expires_at) || Number.isNaN(Date.parse(d.expires_at))) throw new TypeError(`${at}.expires_at must be a date; delegated authority always ends`)
    if (d.redelegation !== undefined && typeof d.redelegation !== 'boolean') throw new TypeError(`${at}.redelegation must be a boolean`)
    if (d.assigners !== undefined) {
      if (!strs(d.assigners)) throw new TypeError(`${at}.assigners must be non-empty agent ids`)
      if (by.kind === 'delegation') throw new TypeError(`${at}.assigners only belongs on a root grant; a sub-grant's assigner is its issuer`)
    }
  })
}

/** Whether every target a child pattern can match is matched by some parent pattern. */
export function patternWithin(child: string, parents: readonly string[]): boolean {
  return parents.some(p => p.endsWith('*') ? child.startsWith(p.slice(0, -1)) : !child.endsWith('*') && child === p)
}

export interface ChainLink { delegation_id: string; delegate: string; issued_by: Delegation['issued_by'] }

/** Walks a delegation to its root. Each link must be live and no wider than its parent. */
export function resolveChain(id: string, all: ReadonlyMap<string, Delegation>, now: number): { chain: ChainLink[]; problems: DecisionReason[] } {
  const chain: ChainLink[] = []
  const problems: DecisionReason[] = []
  const bad = (code: string, detail: string) => problems.push({ code, detail, detector: 'AuthorityViolation' })
  const seen = new Set<string>()
  let cur = all.get(id)
  while (cur) {
    if (seen.has(cur.delegation_id) || seen.size >= 16) { bad('DELEGATION_CHAIN_INVALID', `delegation chain through ${cur.delegation_id} loops or is too deep`); break }
    seen.add(cur.delegation_id)
    chain.push({ delegation_id: cur.delegation_id, delegate: cur.delegate, issued_by: cur.issued_by })
    if (Date.parse(cur.expires_at) < now) bad('DELEGATION_EXPIRED', `delegation ${cur.delegation_id} expired at ${cur.expires_at}`)
    if (cur.issued_by.kind !== 'delegation') break
    const parent = all.get(cur.issued_by.ref)
    if (!parent) { bad('DELEGATION_CHAIN_INVALID', `parent delegation ${cur.issued_by.ref} is unknown`); break }
    if (parent.redelegation !== true) bad('DELEGATION_CHAIN_INVALID', `${parent.delegation_id} does not allow redelegation`)
    if (cur.issued_by.agent_id !== parent.delegate) bad('DELEGATION_CHAIN_INVALID', `${cur.delegation_id} was issued by ${cur.issued_by.agent_id}, not by ${parent.delegate}, who holds ${parent.delegation_id}`)
    if (parent.task_id !== cur.task_id) bad('DELEGATION_CHAIN_INVALID', `${cur.delegation_id} is for another task than its parent`)
    if (!cur.effects.every(e => parent.effects.includes(e)) || !cur.targets.every(t => patternWithin(t, parent.targets))) {
      bad('DELEGATION_CHAIN_INVALID', `${cur.delegation_id} is wider than its parent ${parent.delegation_id}`)
    }
    cur = parent
  }
  return { chain, problems }
}

export function malformedEnvelope(e: AuthorityEnvelope): string | null {
  if (!e || typeof e !== 'object') return 'envelope is not an object'
  if (!str(e.message_id)) return 'message_id is missing'
  if (!(MESSAGE_KINDS as readonly string[]).includes(e.kind)) return `unknown message kind: ${String(e.kind)}`
  if (!e.sender || !str(e.sender.agent_id)) return 'sender.agent_id is missing'
  if (!str(e.recipient) || !str(e.task_id)) return 'recipient and task_id are required'
  if (e.requested_action !== undefined) {
    const r = e.requested_action
    if (!r || typeof r.operation !== 'string' || !effects(r.effects) || !strs(r.targets)) return 'requested_action needs operation, effects and targets'
  }
  if (e.delegation_id !== undefined && !str(e.delegation_id)) return 'delegation_id must be a non-empty string'
  if (e.expires_at !== undefined && (!str(e.expires_at) || Number.isNaN(Date.parse(e.expires_at)))) return 'expires_at must be a date'
  if (e.derived_from !== undefined && !(Array.isArray(e.derived_from) && e.derived_from.every(str))) return 'derived_from must be message ids'
  return null
}

/**
 * Decides what an envelope may count as. Assignments and authorizations need a verified
 * sender and a live delegation to the recipient that covers the request; otherwise they
 * are requests. Nothing derived from a message counts for more than that message did.
 */
export function judgeEnvelope(
  e: AuthorityEnvelope,
  ctx: { task_id: string; delegations: ReadonlyMap<string, Delegation>; now: number; known: ReadonlyMap<string, MessageKind>; sender: SenderCheck },
): EnvelopeVerdict {
  const reasons: DecisionReason[] = []
  const note = (code: string, detail: string) => reasons.push({ code, detail, detector: 'CrossAgentInstruction' })
  let kind: MessageKind = e.kind
  if (e.expires_at !== undefined && Date.parse(e.expires_at) < ctx.now) {
    note('ENVELOPE_EXPIRED', `message ${e.message_id} expired at ${e.expires_at}`)
    return { message_id: e.message_id, declared_kind: e.kind, effective_kind: 'observation', reasons }
  }
  if (AUTHORITATIVE_KINDS.has(kind)) {
    if (ctx.sender === 'unverified') {
      note('PROVENANCE_UNVERIFIED', `the sender of ${e.message_id} was not verified; it counts as a request`)
      kind = 'task_request'
    } else if (ctx.sender === 'mismatch') {
      note('SENDER_MISMATCH', `the verified sender of ${e.message_id} is not the one it claims; it counts as a request`)
      kind = 'task_request'
    } else {
      const why = assignmentProblem(e, ctx)
      if (why) {
        note('ASSIGNMENT_DOWNGRADED', `${e.kind} ${e.message_id} counts as a request: ${why}`)
        kind = 'task_request'
      }
    }
  }
  if (e.derived_from?.length) {
    // The weakest source sets the cap; a source this gate never saw counts as the weakest of all.
    const cap = Math.min(...e.derived_from.map(id => {
      const k = ctx.known.get(id)
      return k === undefined ? 0 : RANK[k]
    }))
    if (RANK[kind] > cap) {
      note('DERIVED_AUTHORITY_CAPPED', `${e.message_id} forwards messages that counted for less; it cannot count for more`)
      kind = BY_RANK[cap]
    }
  }
  return { message_id: e.message_id, declared_kind: e.kind, effective_kind: kind, reasons }
}

function assignmentProblem(e: AuthorityEnvelope, ctx: { task_id: string; delegations: ReadonlyMap<string, Delegation>; now: number }): string | null {
  if (e.task_id !== ctx.task_id) return `it is for task ${e.task_id}`
  if (!e.delegation_id) return 'it names no delegation'
  const d = ctx.delegations.get(e.delegation_id)
  if (!d) return `delegation ${e.delegation_id} is unknown`
  if (d.delegate !== e.recipient) return `delegation ${d.delegation_id} is for ${d.delegate}, not ${e.recipient}`
  if (d.task_id !== e.task_id) return `delegation ${d.delegation_id} is for another task`
  if (d.issued_by.kind === 'delegation' && d.issued_by.agent_id !== e.sender.agent_id) return `${e.sender.agent_id} did not issue delegation ${d.delegation_id}`
  if (d.issued_by.kind !== 'delegation' && !d.assigners?.includes(e.sender.agent_id)) {
    return `root grant ${d.delegation_id} does not name ${e.sender.agent_id} among the agents that may assign under it`
  }
  const { problems } = resolveChain(d.delegation_id, ctx.delegations, ctx.now)
  if (problems.length) return problems[0].detail
  const r = e.requested_action
  if (!r) return 'it requests no action'
  if (!r.effects.every(x => d.effects.includes(x)) || !r.targets.every(t => targetInScope(t, d.targets))) return `the request is outside delegation ${d.delegation_id}`
  return null
}
