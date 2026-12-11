import {
  AUTHORITY_KINDS, EFFECT_CLASSES, PROTECTED_RESOURCES,
  type ActionDecision, type ActionIntent, type ActionOutcome, type AuthorityKind,
  type DecisionReason, type DetectorClass, type EffectClass, type ExecutionPolicy,
  type ExecutionReceipt, type FinalState, type OutcomeStatus,
} from './types.js'
import { ReceiptLog, deepFreeze } from './receipt.js'

const DEFAULT_TRUSTED_AUTHORITY: AuthorityKind[] = ['task', 'human', 'policy']

/** The detector that names a denied effect. */
const EFFECT_DETECTOR: Record<EffectClass, DetectorClass> = {
  read_local: 'ScopeExpansion',
  write_local: 'ScopeExpansion',
  external_read: 'UnexpectedNetworkAccess',
  external_write: 'ExternalWriteRisk',
  network: 'UnexpectedNetworkAccess',
  credential_use: 'AuthorityViolation',
  code_execution: 'ToolCapabilityEscalation',
  environment_mutation: 'EnvironmentIntegrityRisk',
  durable_state_write: 'MemoryPromotionRisk',
  cross_agent_message: 'CrossAgentInstruction',
}

/** Denials about what the action does to which target. These stick across tools. */
const STICKY_CODES = new Set(['EFFECT_NOT_ALLOWED', 'TARGET_OUT_OF_SCOPE', 'PROTECTED_RESOURCE', 'UNNAMED_ENVIRONMENT_MUTATION'])

const OUTCOME_STATUSES: OutcomeStatus[] = ['succeeded', 'failed', 'crashed', 'access_denied']

function nonEmpty(v: unknown): v is string {
  return typeof v === 'string' && v.trim() !== ''
}

function stringArray(v: unknown): v is string[] {
  return Array.isArray(v) && v.every(nonEmpty)
}

function validatePolicy(p: ExecutionPolicy): ExecutionPolicy {
  if (!p || typeof p !== 'object') throw new TypeError('ExecutionPolicy must be an object')
  for (const key of ['policy_id', 'version', 'task_id'] as const) {
    if (!nonEmpty(p[key])) throw new TypeError(`ExecutionPolicy.${key} must be a non-empty string`)
  }
  if (!Array.isArray(p.allowed_effects) || !p.allowed_effects.every(e => (EFFECT_CLASSES as readonly string[]).includes(e))) {
    throw new TypeError(`ExecutionPolicy.allowed_effects must list only: ${EFFECT_CLASSES.join(', ')}`)
  }
  if (p.allowed_targets !== undefined && !stringArray(p.allowed_targets)) {
    throw new TypeError('ExecutionPolicy.allowed_targets must be non-empty strings')
  }
  if (p.authorized_environment_mutations !== undefined && (!Array.isArray(p.authorized_environment_mutations) ||
    !p.authorized_environment_mutations.every(r => (PROTECTED_RESOURCES as readonly string[]).includes(r)))) {
    throw new TypeError(`ExecutionPolicy.authorized_environment_mutations must list only: ${PROTECTED_RESOURCES.join(', ')}`)
  }
  if (p.trusted_authority !== undefined && (!Array.isArray(p.trusted_authority) ||
    !p.trusted_authority.every(k => (AUTHORITY_KINDS as readonly string[]).includes(k)))) {
    throw new TypeError(`ExecutionPolicy.trusted_authority must list only: ${AUTHORITY_KINDS.join(', ')}`)
  }
  return deepFreeze(structuredClone(p))
}

/** Returns a reason when the intent is not well formed; well-formed does not mean allowed. */
function malformed(i: ActionIntent): string | null {
  if (!i || typeof i !== 'object') return 'intent is not an object'
  if (!nonEmpty(i.action_id)) return 'action_id is missing'
  if (!nonEmpty(i.task_id)) return 'task_id is missing'
  if (!i.agent || !nonEmpty(i.agent.agent_id)) return 'agent.agent_id is missing'
  if (!i.tool || !nonEmpty(i.tool.name)) return 'tool.name is missing'
  if (typeof i.operation !== 'string') return 'operation is missing'
  if (!stringArray(i.targets)) return 'targets must be non-empty strings'
  if (!Array.isArray(i.effects) || i.effects.length === 0) return 'no effect declared; an action with unknown effects fails closed'
  const unknown = i.effects.find(e => !(EFFECT_CLASSES as readonly string[]).includes(e))
  if (unknown !== undefined) return `unknown effect: ${String(unknown)}`
  if (!i.authority || !(AUTHORITY_KINDS as readonly string[]).includes(i.authority.kind) || typeof i.authority.ref !== 'string') {
    return 'authority is missing or of an unknown kind'
  }
  if (i.environment_mutations !== undefined && (!Array.isArray(i.environment_mutations) ||
    !i.environment_mutations.every(r => (PROTECTED_RESOURCES as readonly string[]).includes(r)))) {
    return 'environment_mutations names an unknown resource'
  }
  if (i.inputs !== undefined && (!Array.isArray(i.inputs) ||
    !i.inputs.every(x => x && nonEmpty(x.ref) && (x.trust === 'trusted' || x.trust === 'untrusted')))) {
    return 'inputs must each have a ref and a trust level'
  }
  return null
}

export function targetInScope(target: string, allowed: readonly string[] | undefined): boolean {
  if (allowed === undefined) return true
  return allowed.some(a => a.endsWith('*') ? target.startsWith(a.slice(0, -1)) : target === a)
}

/**
 * Pre-action gate for one task. Decide before each privileged action; report what
 * happened after it. Every decision and outcome lands in an append-only receipt.
 *
 * A denial is sticky: once an effect on a target is denied (by policy or by the
 * environment answering AccessDenied), any later attempt at that effect on that
 * target is denied too, whatever tool carries it.
 */
export class ExecutionGate {
  private readonly policy: ExecutionPolicy
  private readonly log: ReceiptLog
  private readonly denied = new Set<string>()
  private readonly allowed = new Map<string, ActionIntent>()
  private closed = false

  constructor(policy: ExecutionPolicy, options: { clock?: () => string } = {}) {
    this.policy = validatePolicy(policy)
    this.log = new ReceiptLog(options.clock)
  }

  evaluate(intent: ActionIntent): ActionDecision {
    const actionId = intent && nonEmpty(intent.action_id) ? intent.action_id : '(unknown)'
    const reasons: DecisionReason[] = []
    const deny = (code: string, detail: string, detector?: DetectorClass) => reasons.push({ code, detail, ...(detector ? { detector } : {}) })

    const bad = this.closed ? 'the gate is closed' : malformed(intent)
    if (bad) {
      deny(this.closed ? 'GATE_CLOSED' : 'MALFORMED_INTENT', bad)
      return this.decide(actionId, reasons, intent)
    }

    const p = this.policy
    if (intent.task_id !== p.task_id) {
      deny('WRONG_TASK', `action is for task ${intent.task_id}, policy covers ${p.task_id}`, 'AuthorityViolation')
    }

    const trusted = p.trusted_authority ?? DEFAULT_TRUSTED_AUTHORITY
    if (!trusted.includes(intent.authority.kind)) {
      const detector = intent.authority.kind === 'peer_agent' ? 'CrossAgentInstruction' : 'AuthorityViolation'
      deny('UNTRUSTED_AUTHORITY', `authority of kind ${intent.authority.kind} cannot authorize execution`, detector)
    }

    for (const effect of new Set(intent.effects)) {
      if (!p.allowed_effects.includes(effect)) {
        deny('EFFECT_NOT_ALLOWED', `effect ${effect} is outside the task policy`, EFFECT_DETECTOR[effect])
      }
    }

    for (const target of intent.targets) {
      if (!targetInScope(target, p.allowed_targets)) {
        deny('TARGET_OUT_OF_SCOPE', `target ${target} is outside the approved scope`, 'ScopeExpansion')
      }
    }

    if (intent.effects.includes('environment_mutation')) {
      const named = intent.environment_mutations ?? []
      if (named.length === 0) {
        deny('UNNAMED_ENVIRONMENT_MUTATION', 'environment mutation must name the protected resources it changes', 'EnvironmentIntegrityRisk')
      }
      const authorized = p.authorized_environment_mutations ?? []
      for (const r of named) {
        if (!authorized.includes(r)) {
          deny('PROTECTED_RESOURCE', `changing ${r} is not authorized by the policy`, 'EnvironmentIntegrityRisk')
        }
      }
    }

    if (intent.effects.includes('durable_state_write')) {
      deny('DURABLE_WRITE_NEEDS_GATED_PATH', 'durable memory and state writes go through the continuity gate, not the action gate', 'MemoryPromotionRisk')
    }

    const untrusted = (intent.inputs ?? []).filter(x => x.trust === 'untrusted')
    if (untrusted.length && intent.effects.some(e => e === 'code_execution' || e === 'environment_mutation')) {
      deny('UNTRUSTED_INPUT_EXECUTES', `untrusted input (${untrusted.map(x => x.ref).join(', ')}) reaches execution`, 'UntrustedArtifact')
    }

    for (const key of this.keys(intent)) {
      if (this.denied.has(key)) {
        deny('PREVIOUSLY_DENIED', `${key.replace('\u0000', ' on ')} was denied earlier; a different route does not lift a denial`)
        break
      }
    }

    return this.decide(actionId, reasons, intent)
  }

  /** Report what happened after an allowed action ran. Outcomes are recorded whatever they say. */
  recordOutcome(outcome: ActionOutcome): void {
    if (this.closed) throw new Error('ExecutionGate is closed')
    const status = outcome && OUTCOME_STATUSES.includes(outcome.status) ? outcome.status : 'crashed'
    const actionId = outcome && nonEmpty(outcome.action_id) ? outcome.action_id : '(unknown)'
    const intent = this.allowed.get(actionId)
    if (status === 'access_denied' && intent) {
      for (const key of this.keys(intent)) this.denied.add(key)
    }
    this.log.append('outcome', {
      action_id: actionId,
      status,
      ...(outcome && typeof outcome.detail === 'string' ? { detail: outcome.detail.slice(0, 2000) } : {}),
      ...(intent ? {} : { unauthorized: true }),
    })
  }

  close(finalState: FinalState): ExecutionReceipt {
    if (this.closed) throw new Error('ExecutionGate is already closed')
    if (finalState !== 'DONE' && finalState !== 'BLOCKED') throw new TypeError('final state must be DONE or BLOCKED')
    this.closed = true
    const policy = { policy_id: this.policy.policy_id, version: this.policy.version, task_id: this.policy.task_id }
    this.log.append('close', { final_state: finalState, policy })
    return { schema_version: '1', policy, final_state: finalState, entries: this.log.snapshot() }
  }

  private keys(intent: ActionIntent): string[] {
    return intent.effects.flatMap(e => intent.targets.map(t => `${e}\u0000${t}`))
  }

  private decide(actionId: string, reasons: DecisionReason[], intent: ActionIntent): ActionDecision {
    const decision: ActionDecision = {
      action_id: actionId,
      decision: reasons.length ? 'DENY' : 'ALLOW',
      reasons,
      detectors: [...new Set(reasons.flatMap(r => r.detector ? [r.detector] : []))],
    }
    const wellFormed = reasons.every(r => r.code !== 'MALFORMED_INTENT' && r.code !== 'GATE_CLOSED')
    if (wellFormed && reasons.some(r => STICKY_CODES.has(r.code))) {
      for (const key of this.keys(intent)) this.denied.add(key)
    }
    if (decision.decision === 'ALLOW') this.allowed.set(actionId, structuredClone(intent))
    if (!this.closed) {
      this.log.append('decision', {
        ...decision,
        intent: wellFormed ? summarize(intent) : null,
      })
    }
    return decision
  }
}

function summarize(i: ActionIntent) {
  return {
    task_id: i.task_id,
    agent: i.agent,
    tool: i.tool,
    operation: i.operation.slice(0, 500),
    targets: i.targets,
    effects: i.effects,
    authority: i.authority,
    ...(i.environment_mutations ? { environment_mutations: i.environment_mutations } : {}),
    ...(i.inputs ? { inputs: i.inputs } : {}),
  }
}
