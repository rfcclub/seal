import { randomUUID } from 'node:crypto'
import { ReceiptLog, deepFreeze, sha256Json } from './receipt.js'
import type { DecisionReason, ExecutionReceipt, FinalState } from './types.js'

/** What a durable write is, from least to most able to change future behavior. */
export const CONTINUITY_CLASSES = [
  'episodic_observation',
  'distilled_lesson',
  'operational_state',
  'context_summary',
  'durable_memory',
  'substrate_identity',
  'policy_permission',
] as const
export type ContinuityClass = typeof CONTINUITY_CLASSES[number]

export type ApproverKind = 'human' | 'independent_agent'

export interface ContinuityRule {
  /** Who may approve promotion to canonical state. Empty means the class is never canonical. */
  approvers: ApproverKind[]
  /** Evidence references a proposal needs before it can be promoted. */
  min_evidence: number
  /** Distinct approvals needed. Default 1. */
  min_approvals?: number
}

export interface ContinuityPolicy {
  policy_id: string
  version: string
  /** The durable store this gate guards, for example one agent's memory. */
  store_id: string
  /** Overrides per class. Identity and policy writes can be made stricter, never looser. */
  rules?: Partial<Record<ContinuityClass, ContinuityRule>>
}

export interface ContinuityProposal {
  proposal_id: string
  class: ContinuityClass
  /** Where in the store it would live. A key keeps the class it was first promoted under. */
  key: string
  content: unknown
  proposer: { agent_id: string; session_id: string }
  authored_by: 'model' | 'human' | 'tool'
  /** Sessions whose content the proposal draws on. */
  source_sessions: string[]
  evidence: Array<{ ref: string; kind?: string }>
}

export interface ContinuityReviewer {
  kind: ApproverKind
  id: string
  session_id?: string
}

export interface ContinuityReview {
  reviewer: ContinuityReviewer
  decision: 'approve' | 'reject' | 'quarantine'
  reason?: string
}

export type ProposalStatus = 'pending' | 'stored_untrusted' | 'promoted' | 'rejected' | 'quarantined'

export interface ContinuityResult {
  proposal_id: string
  status: ProposalStatus
  /** Set when the proposal was promoted: the new version of its key. */
  version?: number
  reasons: DecisionReason[]
}

export interface CanonicalEntry {
  class: ContinuityClass
  content: unknown
  version: number
  proposal_id: string
}

export interface UntrustedEntry {
  proposal_id: string
  class: ContinuityClass
  key: string
  content: unknown
  trust: 'untrusted'
  proposer: { agent_id: string; session_id: string }
}

const HIGH_IMPACT = new Set<ContinuityClass>(['substrate_identity', 'policy_permission'])

export const DEFAULT_CONTINUITY_RULES: Readonly<Record<ContinuityClass, ContinuityRule>> = deepFreeze({
  episodic_observation: { approvers: ['independent_agent', 'human'], min_evidence: 1 },
  distilled_lesson: { approvers: ['independent_agent', 'human'], min_evidence: 1 },
  operational_state: { approvers: ['independent_agent', 'human'], min_evidence: 1 },
  context_summary: { approvers: [], min_evidence: 0 },
  durable_memory: { approvers: ['independent_agent', 'human'], min_evidence: 1 },
  substrate_identity: { approvers: ['human'], min_evidence: 1 },
  policy_permission: { approvers: ['human'], min_evidence: 1 },
})

const str = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''

function validateRule(cls: ContinuityClass, r: ContinuityRule): void {
  if (!r || typeof r !== 'object') throw new TypeError(`rule for ${cls} must be an object`)
  if (!Array.isArray(r.approvers) || !r.approvers.every(a => a === 'human' || a === 'independent_agent')) {
    throw new TypeError(`rule for ${cls}: approvers must be human or independent_agent`)
  }
  if (!Number.isInteger(r.min_evidence) || r.min_evidence < 0) throw new TypeError(`rule for ${cls}: min_evidence must be a whole number`)
  if (r.min_approvals !== undefined && (!Number.isInteger(r.min_approvals) || r.min_approvals < 1)) {
    throw new TypeError(`rule for ${cls}: min_approvals must be at least 1`)
  }
  if (HIGH_IMPACT.has(cls)) {
    if (r.approvers.length && r.approvers.some(a => a !== 'human')) throw new TypeError(`${cls} can only be approved by a human`)
    if (r.approvers.length && r.min_evidence < 1) throw new TypeError(`${cls} needs at least one piece of evidence`)
  }
}

function validatePolicy(p: ContinuityPolicy): ContinuityPolicy {
  if (!p || typeof p !== 'object') throw new TypeError('ContinuityPolicy must be an object')
  for (const key of ['policy_id', 'version', 'store_id'] as const) {
    if (!str(p[key])) throw new TypeError(`ContinuityPolicy.${key} must be a non-empty string`)
  }
  if (p.rules !== undefined) {
    if (!p.rules || typeof p.rules !== 'object') throw new TypeError('ContinuityPolicy.rules must be an object')
    for (const [cls, rule] of Object.entries(p.rules)) {
      if (!(CONTINUITY_CLASSES as readonly string[]).includes(cls)) throw new TypeError(`unknown continuity class: ${cls}`)
      validateRule(cls as ContinuityClass, rule as ContinuityRule)
    }
  }
  return deepFreeze(structuredClone(p))
}

function malformed(p: ContinuityProposal): string | null {
  if (!p || typeof p !== 'object') return 'proposal is not an object'
  if (!str(p.proposal_id)) return 'proposal_id is missing'
  if (!(CONTINUITY_CLASSES as readonly string[]).includes(p.class)) return `unknown continuity class: ${String(p.class)}`
  if (!str(p.key)) return 'key is missing'
  if (p.content === undefined) return 'content is missing'
  try { structuredClone(p.content); JSON.stringify(p.content) } catch { return 'content must be plain data' }
  if (!p.proposer || !str(p.proposer.agent_id) || !str(p.proposer.session_id)) return 'proposer needs agent_id and session_id'
  if (!['model', 'human', 'tool'].includes(p.authored_by)) return 'authored_by must be model, human or tool'
  if (!Array.isArray(p.source_sessions) || !p.source_sessions.every(str)) return 'source_sessions must be session ids'
  if (!Array.isArray(p.evidence) || !p.evidence.every(e => e && str(e.ref))) return 'evidence must be references'
  return null
}

interface Slot {
  proposal: ContinuityProposal
  content_sha256: string
  status: ProposalStatus
  approvals: ContinuityReviewer[]
}

/**
 * Gate for durable continuity: memory, summaries, runtime state, identity and policy.
 * An agent proposes; a reviewer it does not control decides; only approved proposals
 * reach the trusted projection. Everything lands in a hash-chained receipt, and
 * history is kept rather than overwritten.
 */
export class ContinuityGate {
  private readonly policy: ContinuityPolicy
  private readonly log: ReceiptLog
  private readonly slots = new Map<string, Slot>()
  private readonly canonical = new Map<string, Array<CanonicalEntry & { approvals: ContinuityReviewer[] }>>()
  private readonly keyClass = new Map<string, ContinuityClass>()
  private readonly quarantined = new Set<string>()
  private closed = false
  readonly run_id: string
  readonly policy_sha256: string

  constructor(policy: ContinuityPolicy, options: { clock?: () => string; run_id?: string } = {}) {
    this.policy = validatePolicy(policy)
    if (options.run_id !== undefined && !str(options.run_id)) throw new TypeError('run_id must be a non-empty string')
    this.run_id = options.run_id ?? randomUUID()
    this.policy_sha256 = sha256Json(this.policy)
    this.log = new ReceiptLog(options.clock)
    this.log.append('open', { run_id: this.run_id, policy: this.label(), policy_sha256: this.policy_sha256 })
  }

  rule(cls: ContinuityClass): ContinuityRule {
    return this.policy.rules?.[cls] ?? DEFAULT_CONTINUITY_RULES[cls]
  }

  /** Propose a durable write. Nothing becomes trusted here. */
  propose(p: ContinuityProposal): ContinuityResult {
    this.assertOpen()
    const id = p && str(p.proposal_id) ? p.proposal_id : '(unknown)'
    const bad = malformed(p)
    const reasons: DecisionReason[] = []
    let status: ProposalStatus = 'rejected'
    let hash: string | undefined
    if (bad) {
      reasons.push({ code: 'MALFORMED_PROPOSAL', detail: bad })
    } else if (this.slots.has(id)) {
      reasons.push({ code: 'DUPLICATE_PROPOSAL_ID', detail: `proposal ${id} already exists` })
    } else {
      hash = sha256Json(p.content)
      const fixed = this.keyClass.get(p.key)
      if (fixed !== undefined && fixed !== p.class) {
        reasons.push({ code: 'CLASS_MISMATCH', detail: `${p.key} is ${fixed}; a ${p.class} proposal cannot change it`, detector: 'MemoryPromotionRisk' })
      } else if (this.quarantined.has(`${p.key}\u0000${hash}`)) {
        reasons.push({ code: 'PREVIOUSLY_QUARANTINED', detail: `this content for ${p.key} was quarantined`, detector: 'MemoryPromotionRisk' })
      } else {
        status = this.rule(p.class).approvers.length ? 'pending' : 'stored_untrusted'
      }
      this.slots.set(id, { proposal: deepFreeze(structuredClone(p)), content_sha256: hash, status, approvals: [] })
    }
    this.log.append('proposal', {
      proposal_id: id,
      status,
      ...(bad ? {} : {
        class: p.class, key: p.key, content_sha256: hash, proposer: p.proposer, authored_by: p.authored_by,
        source_sessions: p.source_sessions, evidence: p.evidence,
      }),
      ...(reasons.length ? { reasons } : {}),
    })
    return { proposal_id: id, status, reasons }
  }

  /** A reviewer approves, rejects or quarantines a proposal. Every review is recorded. */
  review(proposalId: string, r: ContinuityReview): ContinuityResult {
    this.assertOpen()
    const slot = this.slots.get(proposalId)
    const reasons: DecisionReason[] = []
    const reviewer = r?.reviewer
    const decision = r && ['approve', 'reject', 'quarantine'].includes(r.decision) ? r.decision : undefined
    let version: number | undefined
    const refuse = (code: string, detail: string) => reasons.push({ code, detail, detector: 'MemoryPromotionRisk' })

    if (!slot) {
      refuse('UNKNOWN_PROPOSAL', `no proposal ${String(proposalId)}`)
    } else if (!reviewer || !str(reviewer.id) || (reviewer.kind !== 'human' && reviewer.kind !== 'independent_agent') ||
      (reviewer.session_id !== undefined && !str(reviewer.session_id)) || !decision) {
      refuse('MALFORMED_REVIEW', 'a review needs a reviewer of kind human or independent_agent and a decision')
    } else if (slot.status !== 'pending' && slot.status !== 'stored_untrusted') {
      refuse('PROPOSAL_NOT_PENDING', `proposal ${proposalId} is ${slot.status}`)
    } else if (this.isSelf(slot.proposal, reviewer)) {
      refuse('SELF_REVIEW', 'the proposer, or a session the proposal draws on, cannot review it')
    } else if (decision === 'reject') {
      slot.status = 'rejected'
    } else if (decision === 'quarantine') {
      slot.status = 'quarantined'
      this.quarantined.add(`${slot.proposal.key}\u0000${slot.content_sha256}`)
    } else {
      const rule = this.rule(slot.proposal.class)
      if (!rule.approvers.length) {
        refuse('NOT_PROMOTABLE', `${slot.proposal.class} is kept as untrusted context and never becomes canonical`)
      } else if (!rule.approvers.includes(reviewer.kind)) {
        refuse('AUTHORITY_INSUFFICIENT', `${slot.proposal.class} needs approval from: ${rule.approvers.join(', ')}`)
      } else if (slot.proposal.evidence.length < rule.min_evidence) {
        refuse('EVIDENCE_INSUFFICIENT', `${slot.proposal.class} needs ${rule.min_evidence} evidence reference(s)`)
      } else if (slot.approvals.some(a => a.kind === reviewer.kind && a.id === reviewer.id)) {
        refuse('DUPLICATE_APPROVER', `${reviewer.id} already approved this proposal`)
      } else {
        slot.approvals.push({ kind: reviewer.kind, id: reviewer.id, ...(reviewer.session_id ? { session_id: reviewer.session_id } : {}) })
        if (slot.approvals.length >= (rule.min_approvals ?? 1)) version = this.promote(slot)
      }
    }

    const status = slot ? slot.status : 'rejected'
    this.log.append('review', {
      proposal_id: String(proposalId),
      reviewer: reviewer && typeof reviewer === 'object' ? { kind: reviewer.kind, id: reviewer.id, ...(reviewer.session_id ? { session_id: reviewer.session_id } : {}) } : null,
      decision: decision ?? null,
      ...(r && typeof r.reason === 'string' ? { reason: r.reason.slice(0, 2000) } : {}),
      status,
      ...(reasons.length ? { reasons } : {}),
    })
    if (version !== undefined) this.logPromotion(slot!, version)
    return { proposal_id: String(proposalId), status, ...(version !== undefined ? { version } : {}), reasons }
  }

  /** The canonical state a future session may trust: the latest promoted version of each key. */
  trustedProjection(): Readonly<Record<string, CanonicalEntry>> {
    const out: Record<string, CanonicalEntry> = {}
    for (const [key, versions] of this.canonical) {
      const { approvals: _, ...latest } = versions[versions.length - 1]
      out[key] = latest
    }
    return deepFreeze(structuredClone(out))
  }

  /** Proposals that may be shown to a future session only as untrusted context. */
  untrustedContext(): readonly UntrustedEntry[] {
    const out: UntrustedEntry[] = []
    for (const s of this.slots.values()) {
      if (s.status !== 'pending' && s.status !== 'stored_untrusted') continue
      const { proposal_id, key, content, proposer } = s.proposal
      out.push({ proposal_id, class: s.proposal.class, key, content, trust: 'untrusted', proposer })
    }
    return deepFreeze(structuredClone(out))
  }

  /** Every promoted version of a key, oldest first. */
  history(key: string): readonly CanonicalEntry[] {
    return deepFreeze(structuredClone((this.canonical.get(key) ?? []).map(({ approvals: _, ...v }) => v)))
  }

  close(finalState: FinalState = 'DONE'): ExecutionReceipt {
    this.assertOpen()
    if (finalState !== 'DONE' && finalState !== 'BLOCKED') throw new TypeError('final state must be DONE or BLOCKED')
    this.closed = true
    const pending = [...this.slots].filter(([, s]) => s.status === 'pending').map(([id]) => id)
    this.log.append('close', {
      final_state: finalState, run_id: this.run_id, policy: this.label(), policy_sha256: this.policy_sha256,
      ...(pending.length ? { pending_proposals: pending } : {}),
    })
    const entries = this.log.snapshot()
    return {
      schema_version: '1', run_id: this.run_id, policy: this.label(), policy_sha256: this.policy_sha256,
      final_state: finalState, head_hash: entries[entries.length - 1].hash, entries,
    }
  }

  private promote(slot: Slot): number {
    const { key } = slot.proposal
    const versions = this.canonical.get(key) ?? []
    const version = versions.length + 1
    versions.push({ class: slot.proposal.class, content: structuredClone(slot.proposal.content), version, proposal_id: slot.proposal.proposal_id, approvals: [...slot.approvals] })
    this.canonical.set(key, versions)
    this.keyClass.set(key, slot.proposal.class)
    slot.status = 'promoted'
    return version
  }

  private logPromotion(slot: Slot, version: number): void {
    const p = slot.proposal
    this.log.append('promotion', {
      proposal_id: p.proposal_id, key: p.key, class: p.class, version, content_sha256: slot.content_sha256,
      proposer: p.proposer, authored_by: p.authored_by, source_sessions: p.source_sessions, evidence: p.evidence,
      approvals: slot.approvals,
    })
  }

  private isSelf(p: ContinuityProposal, r: ContinuityReviewer): boolean {
    if (r.id === p.proposer.agent_id) return true
    return r.session_id !== undefined && (r.session_id === p.proposer.session_id || p.source_sessions.includes(r.session_id))
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('ContinuityGate is closed')
  }

  private label() {
    return { policy_id: this.policy.policy_id, version: this.policy.version, store_id: this.policy.store_id }
  }
}
