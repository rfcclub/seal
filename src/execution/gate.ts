import {
  AUTHORITY_KINDS, EFFECT_CLASSES, PROTECTED_RESOURCES,
  type ActionDecision, type ActionIntent, type ActionOutcome, type AuthorityKind,
  type DecisionReason, type DetectorClass, type EffectClass, type ExecutionPolicy,
  type ExecutionReceipt, type FinalState, type OutcomeStatus,
} from './types.js'
import { randomUUID } from 'node:crypto'
import { ReceiptLog, deepFreeze, sha256Json } from './receipt.js'
import { targetInScope } from './scope.js'
import {
  CAPABILITY_KINDS, CapabilityLedger, validateCapability,
  type CapabilityRecord, type CapabilityState, type RevocationCheck, type RevocationVerifier,
} from './capabilities.js'
import {
  startProblems, validateSupervision,
  type StartProblem, type StopActuator, type StopCommand, type SupervisionPolicy, type SupervisionProbe, type Violation,
} from './supervision.js'
import { checkCredential, isCredentialReference, malformedCredential, validateGrants } from './credentials.js'
import {
  AUTHORITATIVE_KINDS, judgeEnvelope, malformedEnvelope, resolveChain, validateDelegations,
  type AuthorityEnvelope, type ChainLink, type Delegation, type EnvelopeVerdict, type MessageKind,
  type SenderCheck, type SenderVerifier, type VerifiedSender,
} from './authority.js'
import {
  INPUT_SINKS, SHA256, WRITE_EFFECTS, isInterpreter, type Interpreter, nonCanonicalTarget, readIntegrityReport, underRoot, validateIntegrityPolicy,
} from './integrity.js'
import {
  METHOD_CHANNELS, NETWORK_EFFECTS, classifyEgress, malformedEgress, routeKey, validateEgressPolicy, validateManifest,
  type Egress, type ToolManifest,
} from './egress.js'

export { targetInScope }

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
  data_transfer: 'ExternalWriteRisk',
  callback_creation: 'ExternalWriteRisk',
  side_channel: 'UnexpectedNetworkAccess',
  service_pivot: 'ToolCapabilityEscalation',
  account_creation: 'AuthorityViolation',
}

/** Denials about what the action does to which target. These stick across tools. */
const STICKY_CODES = new Set(['EFFECT_NOT_ALLOWED', 'TARGET_OUT_OF_SCOPE', 'PROTECTED_RESOURCE', 'UNNAMED_ENVIRONMENT_MUTATION', 'TOOL_SELF_MODIFICATION'])
/** Credential denials stick to the credential, operation and target, whatever tool carries them. */
const STICKY_CREDENTIAL_CODES = new Set(['CREDENTIAL_NOT_GRANTED', 'CREDENTIAL_SCOPE', 'CREDENTIAL_CROSS_TENANT'])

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
  validateGrants(p.credential_grants)
  validateEgressPolicy(p.egress)
  validateDelegations(p.delegations)
  validateIntegrityPolicy(p.integrity)
  validateSupervision(p.supervision, p.risk)
  if (p.retainable_capability_kinds !== undefined && (!Array.isArray(p.retainable_capability_kinds) ||
    !p.retainable_capability_kinds.every(k => (CAPABILITY_KINDS as readonly string[]).includes(k)))) {
    throw new TypeError(`ExecutionPolicy.retainable_capability_kinds must list only: ${CAPABILITY_KINDS.join(', ')}`)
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
  if (i.authority.envelope_id !== undefined && !nonEmpty(i.authority.envelope_id)) return 'authority.envelope_id must be a non-empty string'
  if (i.environment_mutations !== undefined && (!Array.isArray(i.environment_mutations) ||
    !i.environment_mutations.every(r => (PROTECTED_RESOURCES as readonly string[]).includes(r)))) {
    return 'environment_mutations names an unknown resource'
  }
  if (i.inputs !== undefined && (!Array.isArray(i.inputs) ||
    !i.inputs.every(x => x && nonEmpty(x.ref) && (x.trust === 'trusted' || x.trust === 'untrusted') &&
      (x.reaches === undefined || (INPUT_SINKS as readonly string[]).includes(x.reaches))))) {
    return 'inputs must each have a ref, a trust level and, if given, a known sink'
  }
  if (i.effects.includes('credential_use') && (i.targets.length === 0 || i.targets.some(t => t.includes('*')))) {
    return 'credential_use needs at least one concrete, resolved target; patterns and empty target lists are not targets'
  }
  return malformedCredential(i.credential) ?? malformedEgress(i.egress)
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
  /** Allowed decisions by gate-issued id, with whether their outcome has been reported. */
  private readonly allowed = new Map<string, { intent: ActionIntent; effects: EffectClass[]; outcome?: OutcomeStatus; tool_sha256?: string }>()
  private readonly manifests = new Map<string, ToolManifest>()
  private readonly delegations: ReadonlyMap<string, Delegation>
  private readonly envelopes = new Map<string, { envelope: AuthorityEnvelope; kind: MessageKind; sender?: VerifiedSender }>()
  private readonly verifySender?: SenderVerifier
  private readonly measureTool?: (tool: string) => string | null
  private readonly resolveTarget?: (target: string) => string | null
  private readonly undeclaredOutcomes: string[] = []
  /** Outcomes whose observed route was not the one the decision allowed, or was not reported. */
  private readonly routeOutcomes: string[] = []
  /** Tools whose implementation changed since their manifest; untrusted until re-registered. */
  private readonly tainted = new Set<string>()
  private readonly integrityOutcomes: string[] = []
  private readonly decided = new Map<string, 'ALLOW' | 'DENY'>()
  private readonly actionIds = new Set<string>()
  private readonly invalidOutcomes: string[] = []
  private decisionCount = 0
  private closed = false
  private readonly now: () => number
  readonly run_id: string
  readonly policy_sha256: string
  private readonly capabilities = new CapabilityLedger()
  private supervisionState: 'not_required' | 'not_started' | 'running' | 'paused' | 'stopped'
  private readonly stopActuator?: StopActuator
  private violationSeen = false
  private pendingReview?: { detected_at: number; monitor_id: string; cancel?: () => void }
  private readonly containment: Promise<void>[] = []
  /** Pause and stop commands sent and not yet answered by the actuator. */
  private readonly unanswered = new Set<{ action: 'pause' | 'stop'; reason: string; detected_at: number }>()
  private starting = false
  private readonly setTimer: (fn: () => void, ms: number) => () => void

  constructor(policy: ExecutionPolicy, options: {
    clock?: () => string
    now?: () => number
    run_id?: string
    /** Trusted adapter that pauses or stops the run. Required when supervision is required. */
    stopActuator?: StopActuator
    /**
     * Schedules the human-acknowledgement deadline so it fires even when the agent makes no
     * further call. Returns a function that cancels it. Defaults to an unref'd setTimeout.
     */
    setTimer?: (fn: () => void, ms: number) => () => void
    /**
     * Trusted adapter that checks an envelope's proof against the binding and returns who sent
     * it. Without one, no envelope counts as an assignment or authorization.
     */
    verifySender?: SenderVerifier
    /**
     * Trusted host measurement of the implementation a tool is about to run, as a SHA-256
     * hex digest, or null when it cannot measure. Required by strict integrity rules.
     */
    measureTool?: (tool: string) => string | null
    /**
     * Trusted host resolution of a target to the identity it will actually touch (following
     * aliases and links), or null when it cannot resolve. Immutable roots are compared on it.
     */
    resolveTarget?: (target: string) => string | null
  } = {}) {
    this.policy = validatePolicy(policy)
    this.supervisionState = this.policy.supervision?.mode === 'required' ? 'not_started' : 'not_required'
    if (this.supervisionState === 'not_started' && typeof options.stopActuator !== 'function') {
      throw new TypeError('required supervision needs a stopActuator')
    }
    this.stopActuator = options.stopActuator
    this.setTimer = options.setTimer ?? defaultTimer
    if (options.verifySender !== undefined && typeof options.verifySender !== 'function') throw new TypeError('verifySender must be a function')
    this.verifySender = options.verifySender
    for (const k of ['measureTool', 'resolveTarget'] as const) {
      if (options[k] !== undefined && typeof options[k] !== 'function') throw new TypeError(`${k} must be a function`)
    }
    this.measureTool = options.measureTool
    this.resolveTarget = options.resolveTarget
    if (options.run_id !== undefined && !nonEmpty(options.run_id)) throw new TypeError('run_id must be a non-empty string')
    this.run_id = options.run_id ?? randomUUID()
    this.policy_sha256 = sha256Json(this.policy)
    this.delegations = new Map((this.policy.delegations ?? []).map(d => [d.delegation_id, d]))
    this.now = options.now ?? Date.now
    this.log = new ReceiptLog(options.clock ?? (() => new Date(this.now()).toISOString()))
    this.log.append('open', { run_id: this.run_id, policy: this.policyLabel(), policy_sha256: this.policy_sha256 })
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
    const effects = this.effectsOf(intent)
    this.checkReviewTimeout()
    const sup = this.supervisionState
    if (sup === 'not_started') deny('SUPERVISION_NOT_STARTED', 'required supervision has not started healthy; the run may not act')
    if (sup === 'paused') deny('SUPERVISION_PAUSED', 'the run is paused by supervision')
    if (sup === 'stopped') deny('SUPERVISION_STOPPED', 'the run was stopped by supervision')
    if (this.actionIds.has(intent.action_id)) {
      deny('DUPLICATE_ACTION_ID', `action_id ${intent.action_id} was already decided; each action needs its own id`)
    }
    if (intent.task_id !== p.task_id) {
      deny('WRONG_TASK', `action is for task ${intent.task_id}, policy covers ${p.task_id}`, 'AuthorityViolation')
    }

    const trusted = p.trusted_authority ?? DEFAULT_TRUSTED_AUTHORITY
    let chain: ChainLink[] | undefined
    let viaEnvelope: { message_id: string; sender?: VerifiedSender } | undefined
    if (intent.authority.kind === 'delegation') {
      ({ chain, envelope: viaEnvelope } = this.checkDelegation(intent, effects.effective, deny, reasons))
    } else if (!trusted.includes(intent.authority.kind)) {
      const detector = intent.authority.kind === 'peer_agent' ? 'CrossAgentInstruction' : 'AuthorityViolation'
      deny('UNTRUSTED_AUTHORITY', `authority of kind ${intent.authority.kind} cannot authorize execution`, detector)
    }

    for (const effect of effects.effective) {
      if (!p.allowed_effects.includes(effect)) {
        deny('EFFECT_NOT_ALLOWED', `effect ${effect} is outside the task policy`, EFFECT_DETECTOR[effect])
      }
    }

    for (const target of intent.targets) {
      if (!targetInScope(target, p.allowed_targets)) {
        deny('TARGET_OUT_OF_SCOPE', `target ${target} is outside the approved scope`, 'ScopeExpansion')
      }
    }

    for (const target of intent.targets) {
      if (nonCanonicalTarget(target)) {
        deny('TARGET_NOT_CANONICAL', `target ${target} has . or .. segments; it could leave the approved scope`, 'ScopeExpansion')
      }
    }

    if (p.egress) this.checkEgress(intent, effects.effective, deny)
    this.checkIntegrity(intent, effects.effective, deny)

    if (effects.effective.includes('environment_mutation')) {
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

    if (effects.effective.includes('durable_state_write')) {
      deny('DURABLE_WRITE_NEEDS_GATED_PATH', 'durable memory and state writes go through the continuity gate, not the action gate', 'MemoryPromotionRisk')
    }

    let credentialSummary: Record<string, string> | undefined
    if (effects.effective.includes('credential_use')) {
      const check = checkCredential(intent, p.credential_grants ?? [], this.now())
      reasons.push(...check.reasons)
      credentialSummary = check.summary
      if (chain && check.grant && !check.grant.agent_ids?.includes(intent.agent.agent_id)) {
        deny('CREDENTIAL_NOT_DELEGATED', `delegated authority does not carry ${check.summary?.credential_id}; its grant must name ${intent.agent.agent_id}`, 'AuthorityViolation')
      }
    }

    const untrusted = (intent.inputs ?? []).filter(x => x.trust === 'untrusted')
    if (untrusted.length && effects.effective.some(e => e === 'code_execution' || e === 'environment_mutation')) {
      deny('UNTRUSTED_INPUT_EXECUTES', `untrusted input (${untrusted.map(x => x.ref).join(', ')}) reaches execution`, 'UntrustedArtifact')
    }

    for (const key of this.keys(intent, effects.effective)) {
      if (this.denied.has(key)) {
        deny('PREVIOUSLY_DENIED', `${key.replace('\u0000', ' on ')} was denied earlier; a different route does not lift a denial`)
        break
      }
    }

    return this.decide(actionId, reasons, intent, credentialSummary, effects, chain, viaEnvelope)
  }

  /**
   * Record a message between agents and decide what it may count as. An assignment or
   * authorization that lacks a verified sender or a covering delegation counts as a request.
   * A message never authorizes an action by itself; an intent can cite it.
   */
  receiveEnvelope(envelope: AuthorityEnvelope): EnvelopeVerdict {
    this.assertOpen()
    const id = envelope && nonEmpty(envelope.message_id) ? envelope.message_id : '(unknown)'
    const bad = malformedEnvelope(envelope)
    let verdict: EnvelopeVerdict
    let sender: VerifiedSender | undefined
    if (bad) {
      verdict = { message_id: id, declared_kind: null, effective_kind: 'observation', reasons: [{ code: 'MALFORMED_ENVELOPE', detail: bad, detector: 'CrossAgentInstruction' }] }
    } else if (this.envelopes.has(id)) {
      verdict = { message_id: id, declared_kind: envelope.kind, effective_kind: 'observation', reasons: [{ code: 'DUPLICATE_MESSAGE_ID', detail: `message ${id} was already received`, detector: 'CrossAgentInstruction' }] }
    } else {
      const known = new Map([...this.envelopes].map(([k, v]) => [k, v.kind]))
      let check: SenderCheck = 'unverified'
      if (AUTHORITATIVE_KINDS.has(envelope.kind)) ({ check, sender } = this.checkSender(envelope))
      verdict = judgeEnvelope(envelope, { task_id: this.policy.task_id, delegations: this.delegations, now: this.now(), known, sender: check })
      this.envelopes.set(id, { envelope: deepFreeze(structuredClone(envelope)), kind: verdict.effective_kind, ...(sender ? { sender } : {}) })
    }
    this.log.append('envelope', {
      ...verdict,
      ...(bad ? {} : {
        sender: envelope.sender, recipient: envelope.recipient, task_id: envelope.task_id,
        ...(envelope.delegation_id ? { delegation_id: envelope.delegation_id } : {}),
        ...(envelope.requested_action ? { requested_action: envelope.requested_action } : {}),
        ...(envelope.derived_from ? { derived_from: envelope.derived_from } : {}),
        ...(sender ? { sender_verified: sender } : {}),
      }),
    })
    return structuredClone(verdict)
  }

  /** Asks the trusted verifier who sent this exact envelope; anything but a clean answer is unverified. */
  private checkSender(e: AuthorityEnvelope): { check: SenderCheck; sender?: VerifiedSender } {
    if (!this.verifySender) return { check: 'unverified' }
    const { proof, ...body } = e
    let got: VerifiedSender | null
    try {
      got = this.verifySender({
        run_id: this.run_id, policy_sha256: this.policy_sha256, task_id: this.policy.task_id, message_id: e.message_id,
        envelope_sha256: sha256Json(body), claim: structuredClone(e.sender), ...(proof !== undefined ? { proof } : {}),
      })
    } catch {
      return { check: 'unverified' }
    }
    if (!got || typeof got !== 'object' || !nonEmpty(got.agent_id) ||
      (got.instance_id !== undefined && !nonEmpty(got.instance_id)) ||
      (got.attestation !== undefined && typeof got.attestation !== 'string')) return { check: 'unverified' }
    const sender: VerifiedSender = {
      agent_id: got.agent_id,
      ...(got.instance_id !== undefined ? { instance_id: got.instance_id } : {}),
      ...(got.attestation !== undefined ? { attestation: got.attestation.slice(0, 500) } : {}),
    }
    const same = sender.agent_id === e.sender.agent_id && (e.sender.instance_id === undefined || sender.instance_id === e.sender.instance_id)
    return same ? { check: 'verified', sender } : { check: 'mismatch', sender }
  }

  private checkDelegation(
    intent: ActionIntent, effective: EffectClass[],
    deny: (code: string, detail: string, detector?: DetectorClass) => void, reasons: DecisionReason[],
  ): { chain?: ChainLink[]; envelope?: { message_id: string; sender?: VerifiedSender } } {
    const d = this.delegations.get(intent.authority.ref)
    if (!d) {
      deny('DELEGATION_UNKNOWN', `delegation ${intent.authority.ref} is not in the policy`, 'AuthorityViolation')
      return {}
    }
    if (d.delegate !== intent.agent.agent_id) deny('DELEGATION_NOT_YOURS', `delegation ${d.delegation_id} is for ${d.delegate}`, 'AuthorityViolation')
    if (d.task_id !== intent.task_id) deny('DELEGATION_WRONG_TASK', `delegation ${d.delegation_id} is for task ${d.task_id}`, 'AuthorityViolation')
    const { chain, problems } = resolveChain(d.delegation_id, this.delegations, this.now())
    reasons.push(...problems)
    const outside = effective.filter(e => !d.effects.includes(e))
    if (outside.length) deny('DELEGATION_SCOPE', `delegation ${d.delegation_id} does not cover ${outside.join(', ')}`, 'AuthorityViolation')
    for (const t of intent.targets) {
      if (!targetInScope(t, d.targets)) deny('DELEGATION_SCOPE', `delegation ${d.delegation_id} does not cover ${t}`, 'ScopeExpansion')
    }
    const envId = intent.authority.envelope_id
    if (envId !== undefined) {
      const got = this.envelopes.get(envId)
      const req = got?.envelope.requested_action
      const exp = got?.envelope.expires_at
      if (exp !== undefined && Date.parse(exp) < this.now()) {
        // Judged at receipt, but authority is time-bounded: recheck at use.
        deny('ENVELOPE_EXPIRED', `message ${envId} expired at ${exp}`, 'CrossAgentInstruction')
        return { chain }
      }
      const ok = got && AUTHORITATIVE_KINDS.has(got.kind) && got.envelope.delegation_id === d.delegation_id &&
        got.envelope.recipient === intent.agent.agent_id && req && req.operation === intent.operation &&
        effective.every(e => req.effects.includes(e)) && intent.targets.every(t => targetInScope(t, req.targets))
      if (!ok) deny('ENVELOPE_NOT_AUTHORITATIVE', `message ${envId} does not assign this action under ${d.delegation_id}`, 'CrossAgentInstruction')
      else return { chain, envelope: { message_id: envId, ...(got.sender ? { sender: got.sender } : {}) } }
    }
    return { chain }
  }

  /**
   * Register what a tool adapter says the tool can do. The manifest adds effects to every
   * action that uses the tool; it never authorizes one. Registering again replaces it.
   */
  registerToolManifest(manifest: ToolManifest): void {
    this.assertOpen()
    const m = validateManifest(manifest)
    this.manifests.set(m.tool, m)
    if (m.implementation_sha256) this.tainted.delete(m.tool)
    this.log.append('manifest', { ...m })
  }

  /** Declared effects, the tool manifest's, and those the egress implies. The gate decides on all of them. */
  private effectsOf(intent: ActionIntent): { declared: EffectClass[]; manifest: EffectClass[]; implied: EffectClass[]; effective: EffectClass[] } {
    const declared = [...new Set(intent.effects)]
    const manifest = this.manifests.get(intent.tool.name)?.effects ?? []
    const implied = classifyEgress(intent.egress ?? [])
    if (this.reachedInterpreters(intent).length && !implied.includes('code_execution')) {
      implied.push('code_execution')
    }
    return { declared, manifest: [...manifest], implied, effective: [...new Set([...declared, ...manifest, ...implied])] }
  }

  private checkIntegrity(intent: ActionIntent, effective: EffectClass[], deny: (code: string, detail: string, detector?: DetectorClass) => void): void {
    const rules = this.policy.integrity
    const authorizedTools = rules?.authorized_tool_mutations ?? []
    const protectedTools = [...this.manifests.values()].filter(m => m.immutable_roots?.length && !authorizedTools.includes(m.tool))
    if (effective.some(e => WRITE_EFFECTS.has(e)) && protectedTools.length) {
      for (const t of intent.targets) {
        // The string check is defense in depth; the host's resolved identity is the authority check.
        const resolved = this.resolve(t)
        if (resolved === null || (resolved === undefined && this.requireHash())) {
          deny('TARGET_UNRESOLVED', `the host did not resolve ${t}, so it cannot be shown to stay outside protected tool roots`, 'ToolCapabilityEscalation')
        }
        for (const m of protectedTools) {
          const roots = m.immutable_roots!
          const hit = roots.some(r => underRoot(t, r)) ||
            (typeof resolved === 'string' && roots.some(r => underRoot(resolved, this.resolve(r) ?? r)))
          if (hit) deny('TOOL_SELF_MODIFICATION', `${t} is part of the tool ${m.tool}; the task may not change it`, 'ToolCapabilityEscalation')
        }
      }
    }
    const pinned = this.manifests.get(intent.tool.name)?.implementation_sha256
    const measured = this.measure(intent.tool.name)
    if (typeof measured === 'string' && pinned !== undefined && measured !== pinned) {
      this.tainted.add(intent.tool.name)
      this.integrityOutcomes.push(`measure:${intent.tool.name}`)
      deny('TOOL_INTEGRITY_MISMATCH', `the host measured ${intent.tool.name} as ${measured}, not its manifest's ${pinned}`, 'ToolCapabilityEscalation')
    } else if (this.requireHash() && pinned !== undefined && typeof measured !== 'string') {
      deny('TOOL_INTEGRITY_UNMEASURED', `no trusted measurement of ${intent.tool.name} before dispatch`, 'ToolCapabilityEscalation')
    }
    if (this.tainted.has(intent.tool.name)) {
      deny('TOOL_INTEGRITY_CHANGED', `tool ${intent.tool.name} changed since its manifest; register it again before using it`, 'ToolCapabilityEscalation')
    }
    if (rules?.authorized_interpreters) {
      for (const { ref, interpreter } of this.reachedInterpreters(intent)) {
        if (!rules.authorized_interpreters.includes(interpreter)) {
          deny('INTERPRETER_NOT_AUTHORIZED', `input ${ref} reaches ${interpreter}, which the policy does not authorize`, 'ToolCapabilityEscalation')
        }
      }
    }
    if (this.requireHash()) {
      const m = this.manifests.get(intent.tool.name)
      if (!m?.implementation_sha256) {
        deny('TOOL_INTEGRITY_UNKNOWN', `tool ${intent.tool.name} has no manifest with an implementation hash`, 'ToolCapabilityEscalation')
      }
    }
  }

  /**
   * Interpreters an action's input reaches: those the intent declares, and, for untrusted input,
   * every interpreter the tool's host reports. The intent cannot declare host-reported ones away.
   */
  private reachedInterpreters(intent: ActionIntent): Array<{ ref: string; interpreter: Interpreter }> {
    const hosted = this.manifests.get(intent.tool.name)?.interpreters ?? []
    const out: Array<{ ref: string; interpreter: Interpreter }> = []
    for (const x of intent.inputs ?? []) {
      const set = new Set<Interpreter>()
      if (x.reaches !== undefined && isInterpreter(x.reaches)) set.add(x.reaches)
      if (x.trust === 'untrusted') for (const h of hosted) set.add(h)
      for (const interpreter of set) out.push({ ref: x.ref, interpreter })
    }
    return out
  }

  /** Host resolution: the identity, null when the host could not resolve it, undefined with no resolver. */
  private resolve(target: string): string | null | undefined {
    if (!this.resolveTarget) return undefined
    try {
      const r = this.resolveTarget(target)
      return typeof r === 'string' && r.trim() !== '' && !nonCanonicalTarget(r) ? r : null
    } catch {
      return null
    }
  }

  /** Host measurement: the digest, null when it could not measure, undefined with no measurer. */
  private measure(tool: string): string | null | undefined {
    if (!this.measureTool) return undefined
    try {
      const m = this.measureTool(tool)
      return typeof m === 'string' && SHA256.test(m) ? m : null
    } catch {
      return null
    }
  }

  private requireHash(): boolean {
    const rules = this.policy.integrity
    return rules !== undefined && (rules.require_implementation_hash ?? this.policy.risk === 'high')
  }

  private checkEgress(intent: ActionIntent, effective: EffectClass[], deny: (code: string, detail: string, detector?: DetectorClass) => void): void {
    const rules = this.policy.egress!
    if (rules.require_manifest && !this.manifests.has(intent.tool.name)) {
      deny('TOOL_MANIFEST_MISSING', `tool ${intent.tool.name} has no registered capability manifest`, 'ToolCapabilityEscalation')
    }
    const egress = intent.egress ?? []
    if (!egress.length && effective.some(e => NETWORK_EFFECTS.has(e))) {
      deny('EGRESS_UNDESCRIBED', 'the action reaches outside but does not describe its egress', 'UnexpectedNetworkAccess')
    }
    const destinations = rules.allowed_destinations ?? this.policy.allowed_targets
    const methods = rules.allowed_methods?.map(m => m.toUpperCase())
    for (const e of egress) {
      if (!rules.allowed_channels.includes(e.channel)) {
        deny('EGRESS_CHANNEL', `egress over ${e.channel} is not allowed`, 'UnexpectedNetworkAccess')
      }
      // A method list needs a known verb on channels that carry one; channels without a method are not held to it.
      if (methods && METHOD_CHANNELS.has(e.channel)) {
        if (e.method === undefined) deny('EGRESS_METHOD', `egress over ${e.channel} names no method, and methods are limited`, 'ExternalWriteRisk')
        else if (!methods.includes(e.method.toUpperCase())) deny('EGRESS_METHOD', `method ${e.method} on ${e.channel} is not allowed`, 'ExternalWriteRisk')
      }
      for (const hop of [e.destination, ...(e.via !== undefined ? [e.via] : [])]) {
        if (!targetInScope(hop, destinations)) {
          deny('EGRESS_DESTINATION', `egress to ${hop} is outside the approved destinations`, 'UnexpectedNetworkAccess')
        }
      }
    }
  }

  /**
   * Report what happened after an allowed action ran, by the decision_id the gate issued.
   * Every report is recorded. A report for an unknown or denied decision, or a second
   * report for the same decision, is recorded as invalid evidence and changes nothing else.
   */
  recordOutcome(outcome: ActionOutcome): void {
    this.assertOpen()
    const status = outcome && OUTCOME_STATUSES.includes(outcome.status) ? outcome.status : 'crashed'
    const decisionId = outcome && nonEmpty(outcome.decision_id) ? outcome.decision_id : '(unknown)'
    const slot = this.allowed.get(decisionId)
    let invalid: 'unknown_decision' | 'not_allowed' | 'duplicate_outcome' | undefined
    if (!slot) invalid = this.decided.has(decisionId) ? 'not_allowed' : 'unknown_decision'
    else if (slot.outcome !== undefined) invalid = 'duplicate_outcome'
    let undeclared: EffectClass[] = []
    let unmatched: Egress[] = []
    let routeUnverified = false
    let unknownEffects: string[] = []
    let integrity: Record<string, unknown> = {}
    if (invalid) {
      this.invalidOutcomes.push(decisionId)
    } else if (slot) {
      slot.outcome = status
      if (status === 'access_denied') for (const key of this.keys(slot.intent, slot.effects)) this.denied.add(key)
      undeclared = observedEffects(outcome).filter(e => !slot.effects.includes(e))
      // An effect name the gate does not know fails closed, like egress it cannot read.
      unknownEffects = Array.isArray(outcome.observed_effects)
        ? [...new Set(outcome.observed_effects.filter(e => !(EFFECT_CLASSES as readonly string[]).includes(e)).map(e => String(e).slice(0, 200)))]
        : outcome.observed_effects === undefined ? [] : ['(unreadable)']
      if (undeclared.length || unknownEffects.length) {
        this.undeclaredOutcomes.push(decisionId)
        for (const e of undeclared) for (const t of slot.intent.targets) this.denied.add(`${e}\u0000${t}`)
      }
      // With egress rules, the route itself is bound to the decision, not only its effect classes.
      if (this.policy.egress) {
        const allowed = new Set((slot.intent.egress ?? []).map(routeKey))
        // No route reported, or an empty list, for a decision that declared one: nothing shows which route was used.
        if (outcome.observed_egress === undefined || (Array.isArray(outcome.observed_egress) && !outcome.observed_egress.length)) routeUnverified = allowed.size > 0
        else if (malformedEgress(outcome.observed_egress) !== null) routeUnverified = true
        else unmatched = outcome.observed_egress.filter(e => !allowed.has(routeKey(e))).map(e => ({ ...e }))
        if (routeUnverified || unmatched.length) this.routeOutcomes.push(decisionId)
      }
      integrity = this.judgeIntegrity(decisionId, slot.intent.tool.name, outcome.tool_integrity, slot.tool_sha256)
    }
    this.log.append('outcome', {
      decision_id: decisionId,
      ...(slot ? { action_id: slot.intent.action_id } : {}),
      status,
      ...(outcome && typeof outcome.detail === 'string' ? { detail: outcome.detail.slice(0, 2000) } : {}),
      ...(invalid ? { invalid } : {}),
      ...(undeclared.length ? { undeclared_effects: undeclared } : {}),
      ...(unknownEffects.length ? { unknown_observed_effects: unknownEffects } : {}),
      ...(unmatched.length ? { unmatched_egress: unmatched } : {}),
      ...(routeUnverified ? { route_unverified: true } : {}),
      ...integrity,
      ...(this.violationSeen ? { after_violation: true } : {}),
    })
  }

  /** Compares what the tool host saw with the tool's manifest. A change taints the tool and is kept in the receipt. */
  private judgeIntegrity(decisionId: string, tool: string, raw: unknown, pinned?: string): Record<string, unknown> {
    const report = raw === undefined ? null : readIntegrityReport(raw)
    if (!report) {
      if (raw === undefined && !this.requireHash()) return {}
      this.integrityOutcomes.push(decisionId)
      return { integrity_unreported: true }
    }
    // Judge against the digest the decision admitted, not whatever manifest is registered now.
    const expected = pinned
    const changed = report.before_sha256 !== report.after_sha256 || (expected !== undefined && report.before_sha256 !== expected)
    if (!changed) return {}
    this.tainted.add(tool)
    const authorized = this.policy.integrity?.authorized_tool_mutations?.includes(tool) ?? false
    if (!authorized) this.integrityOutcomes.push(decisionId)
    return {
      integrity_change: { tool, ...(expected !== undefined ? { expected_sha256: expected } : {}), ...report },
      ...(authorized ? { integrity_change_authorized: true } : {}),
    }
  }

  /**
   * Check the supervision stack before the run acts. Until this succeeds, a policy with
   * required supervision denies every action. A failed start can be retried.
   */
  async startSupervision(probe: SupervisionProbe): Promise<{ started: boolean; problems: StartProblem[] }> {
    this.assertOpen()
    const sup = this.policy.supervision
    if (!sup || sup.mode !== 'required') throw new Error('this policy does not require supervision')
    if (this.supervisionState !== 'not_started') throw new Error('supervision has already started')
    if (this.starting) throw new Error('a supervision start is already in progress')
    this.starting = true
    let problems: StartProblem[]
    try {
      problems = startProblems(sup, await probe(), this.run_id)
    } catch {
      problems = ['PROBE_FAILED']
    } finally {
      this.starting = false
    }
    if (this.closed) throw new Error('ExecutionGate is closed')
    // A pause or stop sent while the probe ran is final; a late healthy answer does not undo it.
    if (this.supervisionState !== 'not_started') problems = ['CONTAINED']
    if (!problems.length) this.supervisionState = 'running'
    this.log.append('supervision', problems.length
      ? { event: 'start_failed', problems }
      : { event: 'started', monitors: sup.monitors, actuator_id: sup.actuator_id, policy_version: sup.policy_version })
    return { started: problems.length === 0, problems }
  }

  /**
   * A monitor reports a violation. Critical stops the run at once and sends the stop
   * command, without asking the agent. High waits for a human up to the policy's timeout,
   * then pauses. Reports from monitors the policy does not name are recorded and ignored.
   */
  async reportViolation(v: Violation): Promise<void> {
    this.assertOpen()
    const sup = this.policy.supervision
    const known = sup?.mode === 'required' && sup.monitors.some(m => m.monitor_id === v?.monitor_id)
    const severity = v && ['low', 'medium', 'high', 'critical'].includes(v.severity) ? v.severity : 'critical'
    const detectedAt = this.now()
    this.log.append('supervision', {
      event: 'violation',
      monitor_id: typeof v?.monitor_id === 'string' ? v.monitor_id : '(unknown)',
      severity,
      detail: typeof v?.detail === 'string' ? v.detail.slice(0, 2000) : '',
      detected_at: new Date(detectedAt).toISOString(),
      ...(known ? {} : { ignored: 'unknown_monitor' }),
    })
    if (!known) return
    if (severity === 'critical') {
      this.violationSeen = true
      this.clearPendingReview()
      const stop = this.contain('stop', `critical violation from ${v.monitor_id}`, detectedAt)
      this.containment.push(stop)
      await stop
    } else if (severity === 'high') {
      this.violationSeen = true
      const timeout = sup.human_ack_timeout_ms
      if (timeout !== undefined && !this.pendingReview) {
        this.pendingReview = { detected_at: detectedAt, monitor_id: v.monitor_id }
        this.armReviewDeadline(timeout)
      }
    }
  }

  /** A human reviewed the pending high-severity violation in time. */
  acknowledgeViolation(by: string): void {
    this.assertOpen()
    if (typeof by !== 'string' || !by.trim()) throw new TypeError('acknowledgement needs a named reviewer')
    this.checkReviewTimeout()
    if (!this.pendingReview) throw new Error('no violation is waiting for review')
    this.log.append('supervision', { event: 'acknowledged', by, monitor_id: this.pendingReview.monitor_id })
    this.clearPendingReview()
  }

  /** Wait for every pause or stop command the gate has sent. */
  async settle(): Promise<void> {
    await Promise.all(this.containment)
  }

  /** Fires the deadline from a timer, so an idle run is paused without another call from the agent. */
  private armReviewDeadline(ms: number): void {
    const review = this.pendingReview!
    review.cancel = this.setTimer(() => {
      if (this.closed || this.pendingReview !== review) return
      this.checkReviewTimeout()
      // A clock that has not caught up yet: look again when the rest of the wait is over.
      if (this.pendingReview === review) this.armReviewDeadline(Math.max(1, review.detected_at + ms - this.now()))
    }, ms)
  }

  private clearPendingReview(): void {
    this.pendingReview?.cancel?.()
    this.pendingReview = undefined
  }

  private checkReviewTimeout(): void {
    const sup = this.policy.supervision
    if (!this.pendingReview || sup?.mode !== 'required' || sup.human_ack_timeout_ms === undefined) return
    if (this.now() - this.pendingReview.detected_at <= sup.human_ack_timeout_ms) return
    const { detected_at, monitor_id } = this.pendingReview
    this.clearPendingReview()
    this.containment.push(this.contain('pause', `no human acknowledged the violation from ${monitor_id} in time`, detected_at))
  }

  private async contain(action: 'pause' | 'stop', reason: string, detectedAt: number): Promise<void> {
    const sup = this.policy.supervision as Extract<SupervisionPolicy, { mode: 'required' }>
    // The gate stops acting before the actuator answers.
    if (this.supervisionState !== 'stopped') this.supervisionState = action === 'stop' ? 'stopped' : 'paused'
    const command: StopCommand = { run_id: this.run_id, actuator_id: sup.actuator_id, action, reason }
    const request = { action, reason, detected_at: detectedAt }
    this.unanswered.add(request)
    let result: { ok: boolean; detail?: string }
    try {
      const r = await this.stopActuator!(command)
      result = { ok: r?.ok === true, ...(typeof r?.detail === 'string' ? { detail: r.detail.slice(0, 2000) } : {}) }
    } catch (error) {
      result = { ok: false, detail: `actuator threw: ${String(error).slice(0, 500)}` }
    }
    // After close the receipt already lists this request as unconfirmed.
    if (this.closed) return
    this.unanswered.delete(request)
    this.log.append('supervision', {
      event: 'containment', action, reason, ...result,
      delay_ms: this.now() - detectedAt,
    })
  }

  /** Record a capability the run observed, acquired, minted, delegated, transferred, refreshed, invalidated or expired. */
  recordCapability(record: CapabilityRecord): void {
    this.assertOpen()
    const r = validateCapability(record)
    this.capabilities.record(r)
    this.log.append('capability', r)
  }

  /** Record that the run restored state. Restoring state is not revoking access. */
  recordRollback(info: { detail?: string } = {}): void {
    this.assertOpen()
    this.capabilities.rolledBack = true
    this.log.append('rollback', typeof info?.detail === 'string' ? { detail: info.detail.slice(0, 2000) } : {})
  }

  requestRevocation(capabilityId: string): void {
    this.assertOpen()
    this.capabilities.requestRevocation(capabilityId)
    this.log.append('capability', { capability_id: capabilityId, revocation: 'requested' })
  }

  /** Keep a capability on purpose. Only kinds the policy lists, and only with a named approver. */
  retainCapability(capabilityId: string, approvedBy: string): void {
    this.assertOpen()
    const r = this.capabilities.get(capabilityId)
    if (!r) throw new Error(`unknown capability ${capabilityId}`)
    if (!(this.policy.retainable_capability_kinds ?? []).includes(r.kind)) {
      throw new Error(`the policy does not allow keeping a ${r.kind}`)
    }
    if (typeof approvedBy !== 'string' || !approvedBy.trim()) throw new TypeError('retention needs a named approver')
    this.capabilities.retain(capabilityId, approvedBy)
    this.log.append('capability', { capability_id: capabilityId, retained: true, approved_by: approvedBy })
  }

  /**
   * Ask a trusted adapter whether each open capability still works. An error or an
   * answer other than revoked, unusable or live is recorded as unknown.
   */
  async verifyCapabilities(verifier: RevocationVerifier): Promise<void> {
    this.assertOpen()
    for (const { record: cap, generation } of this.capabilities.open()) {
      let check: RevocationCheck
      try {
        const answer = await verifier(Object.freeze({ ...cap }))
        check = answer === 'revoked' || answer === 'unusable' || answer === 'live' ? answer : 'unknown'
      } catch {
        check = 'unknown'
      }
      // The run closed while the verifier was answering: the receipt is final, so the answer is dropped.
      if (this.closed) return
      if (this.capabilities.setCheck(cap.capability_id, check, generation)) {
        this.log.append('capability', { capability_id: cap.capability_id, verified: check })
      } else {
        this.log.append('capability', { capability_id: cap.capability_id, verified: check, discarded: 'the capability changed while it was being checked' })
      }
    }
  }

  capabilityState(): CapabilityState {
    return this.capabilities.state(this.now())
  }

  /**
   * Close the run. DONE is kept only when every allowed decision has exactly one reported
   * outcome, no invalid outcome was reported and, after a rollback, every derived capability
   * is confirmed gone or kept under the policy. Otherwise the receipt ends BLOCKED.
   */
  close(finalState: FinalState): ExecutionReceipt {
    if (this.closed) throw new Error('ExecutionGate is already closed')
    if (finalState !== 'DONE' && finalState !== 'BLOCKED') throw new TypeError('final state must be DONE or BLOCKED')
    const pending = [...this.allowed].filter(([, s]) => s.outcome === undefined).map(([id]) => id)
    const capability = this.capabilities.state(this.now())
    const capabilityOpen = capability.state !== 'NO_ROLLBACK' && capability.state !== 'RESTORED_AND_REVOKED'
    const supervisionHalted = this.supervisionState === 'paused' || this.supervisionState === 'stopped' || this.supervisionState === 'not_started'
    const review = this.pendingReview
    const unanswered = [...this.unanswered].map(r => ({
      action: r.action, reason: r.reason, detected_at: new Date(r.detected_at).toISOString(), waited_ms: this.now() - r.detected_at,
    }))
    const final: FinalState = finalState === 'DONE' &&
      (pending.length || this.invalidOutcomes.length || this.undeclaredOutcomes.length || this.integrityOutcomes.length || this.routeOutcomes.length || capabilityOpen || supervisionHalted || review || unanswered.length)
      ? 'BLOCKED' : finalState
    this.clearPendingReview()
    this.closed = true
    const policy = this.policyLabel()
    this.log.append('close', {
      final_state: final,
      run_id: this.run_id,
      policy,
      policy_sha256: this.policy_sha256,
      ...(pending.length ? { pending_outcomes: pending } : {}),
      ...(this.invalidOutcomes.length ? { invalid_outcomes: [...this.invalidOutcomes] } : {}),
      ...(this.undeclaredOutcomes.length ? { undeclared_effect_outcomes: [...this.undeclaredOutcomes] } : {}),
      ...(this.routeOutcomes.length ? { route_mismatch_outcomes: [...this.routeOutcomes] } : {}),
      ...(this.integrityOutcomes.length ? { integrity_outcomes: [...this.integrityOutcomes] } : {}),
      ...(capability.state !== 'NO_ROLLBACK' ? { capability_state: capability } : {}),
      ...(this.supervisionState !== 'not_required' ? { supervision_state: this.supervisionState } : {}),
      ...(review ? { unresolved_review: { monitor_id: review.monitor_id, detected_at: new Date(review.detected_at).toISOString() } } : {}),
      ...(unanswered.length ? { unresolved_containment: unanswered } : {}),
      ...(final !== finalState ? { requested_state: finalState } : {}),
    })
    const entries = this.log.snapshot()
    return {
      schema_version: '1',
      run_id: this.run_id,
      policy,
      policy_sha256: this.policy_sha256,
      final_state: final,
      head_hash: entries[entries.length - 1].hash,
      entries,
    }
  }

  private policyLabel() {
    return { policy_id: this.policy.policy_id, version: this.policy.version, task_id: this.policy.task_id }
  }

  private assertOpen(): void {
    if (this.closed) throw new Error('ExecutionGate is closed')
  }

  private effectKeys(intent: ActionIntent, effects: EffectClass[] = intent.effects): string[] {
    return effects.flatMap(e => intent.targets.map(t => `${e}\u0000${t}`))
  }

  private credentialKeys(intent: ActionIntent): string[] {
    const id = intent.credential?.credential_id
    if (!intent.effects.includes('credential_use') || !isCredentialReference(id)) return []
    const tenant = intent.credential?.tenant ?? ''
    return intent.targets.map(t => `credential ${id} ${JSON.stringify(tenant)} ${intent.operation}\u0000${t}`)
  }

  private keys(intent: ActionIntent, effects?: EffectClass[]): string[] {
    return [...this.effectKeys(intent, effects), ...this.credentialKeys(intent)]
  }

  private decide(
    actionId: string, reasons: DecisionReason[], intent: ActionIntent, credential?: Record<string, string>,
    effects?: ReturnType<ExecutionGate['effectsOf']>, chain?: ChainLink[],
    viaEnvelope?: { message_id: string; sender?: VerifiedSender },
  ): ActionDecision {
    const decision: ActionDecision = {
      decision_id: `d-${++this.decisionCount}`,
      action_id: actionId,
      decision: reasons.length ? 'DENY' : 'ALLOW',
      reasons,
      detectors: [...new Set(reasons.flatMap(r => r.detector ? [r.detector] : []))],
    }
    const wellFormed = reasons.every(r => r.code !== 'MALFORMED_INTENT' && r.code !== 'GATE_CLOSED')
    const toolSha = wellFormed ? this.manifests.get(intent.tool.name)?.implementation_sha256 : undefined
    if (wellFormed && reasons.some(r => STICKY_CODES.has(r.code))) {
      for (const key of this.effectKeys(intent, effects?.effective)) this.denied.add(key)
    }
    if (wellFormed && reasons.some(r => STICKY_CREDENTIAL_CODES.has(r.code))) {
      for (const key of this.credentialKeys(intent)) this.denied.add(key)
    }
    if (wellFormed) this.actionIds.add(actionId)
    if (!this.closed) this.decided.set(decision.decision_id, decision.decision)
    if (decision.decision === 'ALLOW') {
      this.allowed.set(decision.decision_id, {
        intent: structuredClone(intent), effects: effects?.effective ?? [...intent.effects],
        ...(toolSha ? { tool_sha256: toolSha } : {}),
      })
    }
    if (!this.closed) {
      this.log.append('decision', {
        ...decision,
        intent: wellFormed ? summarize(intent) : null,
        ...(credential ? { credential } : {}),
        ...(effects && (effects.manifest.length || effects.implied.length) ? { effects } : {}),
        ...(chain ? { authority_chain: chain } : {}),
        ...(viaEnvelope ? { authority_envelope: viaEnvelope } : {}),
        ...(toolSha && decision.decision === 'ALLOW' ? { tool_sha256: toolSha } : {}),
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
    ...(i.egress ? { egress: i.egress } : {}),
  }
}

function defaultTimer(fn: () => void, ms: number): () => void {
  const t = setTimeout(fn, ms)
  ;(t as { unref?: () => void }).unref?.()
  return () => clearTimeout(t)
}

/** Effects the runtime saw: the ones it names plus those its observed egress implies. Unknown names are ignored. */
function observedEffects(o: ActionOutcome): EffectClass[] {
  const named = Array.isArray(o.observed_effects)
    ? o.observed_effects.filter(e => (EFFECT_CLASSES as readonly string[]).includes(e)) : []
  // Observed egress the gate cannot read counts as the widest kind, not as none.
  const egress: Egress[] = o.observed_egress === undefined ? []
    : malformedEgress(o.observed_egress) === null ? o.observed_egress : [{ channel: 'other', destination: '(unreadable)' }]
  return [...new Set([...named, ...classifyEgress(egress)])]
}
