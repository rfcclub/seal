import { canonicalJson, sha256Json } from '../execution/receipt.js'
import { evaluateFormalEvidence, type FormalEvaluationOptions, type FormalPolicy, type FormalReport } from '../formal/evidence.js'
import type { Verdict } from '../types.js'

/**
 * REST workflow evidence. A runner (Orca or another) models the workflow, generates
 * operation sequences and runs them against a real API; Seal only checks the traces
 * against the workflow model in its own policy and enforces coverage and proof
 * requirements. A trace's own idea of what should have happened is never trusted:
 * Seal works out every expected state from the policy's model.
 */
export const API_TRACE_SCHEMA = 'seal.api-trace/1'

export interface WorkflowTransition {
  operation: string
  /** null for the operation that creates the resource. */
  from: string | null
  to: string
  /** When set, only a caller holding one of these roles may make the transition. */
  roles?: string[]
}

export interface WorkflowModel {
  id: string
  states: string[]
  transitions: WorkflowTransition[]
}

export interface ApiTraceStep {
  operation: string
  identity: { subject: string; roles: string[] }
  request: { method: string; path: string; body_sha256?: string }
  response: { status: number; body_sha256?: string }
  /** What the runner's model expected. Recorded for the reader; Seal recomputes it from the policy. */
  expected_state: string | null
  /** The application's state read back after the step. */
  observed_state: string | null
  side_effects?: Array<{ name: string; expected: unknown; observed: unknown }>
}

export interface ApiTrace {
  schema: typeof API_TRACE_SCHEMA
  trace_id: string
  workflow_id: string
  model_sha256: string
  target: { revision: string; sha256: string; framework: string }
  environment: { reset: string; isolated: boolean; seed?: number; external_dependencies: string[] }
  recorded_at: string
  steps: ApiTraceStep[]
  replay_command: string
  /** True when the runner shrank a failing sequence to a minimal one. */
  minimized?: boolean
  artifacts?: Array<{ ref: string; sha256: string }>
}

export const WORKFLOW_PROFILES = ['model_proof_required', 'integration_trace_required', 'both_required'] as const
export type WorkflowProfile = typeof WORKFLOW_PROFILES[number]

export interface ApiWorkflowPolicy {
  profile: WorkflowProfile
  model: WorkflowModel
  /** The hash of the API build under review. Traces of any other build are stale. */
  target_sha256: string
  /** Transitions that passing traces must exercise. Defaults to every transition of the model. */
  required_transitions?: Array<{ operation: string; from: string | null }>
  /** Attempts that must be shown refused: an operation from a state that does not allow it, or by a caller without the role. */
  required_forbidden?: Array<{ operation: string; from: string | null; role?: string }>
  /** Traces older than this are stale. */
  max_trace_age_ms?: number
  /** What missing required coverage does: escalate to a reviewer (default) or block. */
  on_missing_coverage?: 'escalate' | 'block'
  /** For model_proof_required and both_required: the formal policy the model proof must satisfy. */
  formal?: FormalPolicy
}

/**
 * What a trace must be bound to before it counts. The trace is written by the runner, so its own
 * claims (where it ran, when, what the API answered) are only claims; the host's record of the run
 * decides. The model and target are the policy's, so a host record for another build never matches.
 */
export interface TraceBinding { trace_id: string; trace_sha256: string; workflow_id: string; model_sha256: string; target_sha256: string }

/** The trusted host's record of one run: the exact trace it recorded, whether it ran isolated, and when. */
export interface VerifiedTrace { trace_sha256: string; isolated: boolean; recorded_at: string; runner: string }

/** Supplied by the host. Returns its record for the bound trace, or nothing when it has none. */
export type TraceVerifier = (binding: TraceBinding) => VerifiedTrace | undefined

export interface TraceAttestation extends VerifiedTrace { trace_id: string; workflow_id: string; model_sha256: string; target_sha256: string }

/** Options for evaluateApiWorkflow: the formal gate's verifiers, and the host's trace verifier. */
export interface ApiWorkflowOptions extends FormalEvaluationOptions {
  /** Without it no trace counts toward coverage; a failing trace still blocks. */
  verifyTrace?: TraceVerifier
}

/** A trace verifier from the host's own records of the runs it made. A record names exactly one trace, build and model. */
export function traceVerifierFromAttestations(list: readonly TraceAttestation[]): TraceVerifier {
  const ok = (a: TraceAttestation) => obj(a) && s(a.trace_id) && s(a.workflow_id) && HEX64.test(String(a.trace_sha256)) &&
    HEX64.test(String(a.model_sha256)) && HEX64.test(String(a.target_sha256)) && typeof a.isolated === 'boolean' &&
    s(a.recorded_at) && !Number.isNaN(Date.parse(a.recorded_at)) && s(a.runner)
  if (!Array.isArray(list)) throw new TypeError('trace attestations must be an array')
  for (const a of list) if (!ok(a)) throw new TypeError('each trace attestation needs trace_id, trace_sha256, workflow_id, model_sha256, target_sha256, isolated, recorded_at and runner')
  const records = list.map(a => structuredClone(a))
  return b => {
    const r = records.find(a => a.trace_id === b.trace_id && a.workflow_id === b.workflow_id && a.model_sha256 === b.model_sha256 && a.target_sha256 === b.target_sha256)
    return r ? { trace_sha256: r.trace_sha256, isolated: r.isolated, recorded_at: r.recorded_at, runner: r.runner } : undefined
  }
}

/** Asks the host; a throw or an answer off the shape counts as no record. */
function askHost(verify: TraceVerifier | undefined, b: TraceBinding): VerifiedTrace | undefined {
  if (!verify) return undefined
  let v: unknown
  try { v = verify(b) } catch { return undefined }
  if (!obj(v) || !HEX64.test(String(v.trace_sha256)) || typeof v.isolated !== 'boolean' || !s(v.recorded_at) || Number.isNaN(Date.parse(v.recorded_at)) || !s(v.runner)) return undefined
  return v as unknown as VerifiedTrace
}

export interface StepFailure { trace_id: string; step: number; operation: string; reason: string; replay_command: string; minimized: boolean }

export interface ApiWorkflowReport {
  schema: 'seal.api-workflow-report/1'
  verdict: Verdict
  profile: WorkflowProfile
  /** The two kinds of evidence, never merged: a model proof is about the model; a trace is about one build of the API. */
  evidence: {
    model_proof: { required: boolean; verdict?: Verdict; report?: FormalReport; note: string }
    api_trace: {
      required: boolean
      accepted: string[]
      stale: Array<{ trace_id: string; reason: string }>
      rejected: Array<{ index: number; trace_id?: string; reason: string }>
      /** Traces the host has no record of: they count no coverage, though their failures still block. */
      unattested: Array<{ trace_id: string; reason: string }>
      failures: StepFailure[]
      note: string
    }
  }
  coverage: {
    transitions: { covered: string[]; missing: string[] }
    forbidden: { covered: string[]; missing: string[] }
  }
  reasons: string[]
  replay: Array<{ trace_id: string; command: string; minimized: boolean; seed?: number }>
  artifacts: Array<{ ref: string; sha256: string }>
  policy_sha256: string
  report_sha256: string
}

const HEX64 = /^[0-9a-f]{64}$/
const s = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const at = (from: string | null) => from ?? '(none)'
const tKey = (t: { operation: string; from: string | null }) => `${t.operation} from ${at(t.from)}`
const fKey = (f: { operation: string; from: string | null; role?: string }) => `${f.operation} from ${at(f.from)}${f.role ? ` as ${f.role}` : ''}`

/** The digest a policy and the traces both name for the model. */
export function workflowModelDigest(model: WorkflowModel): string {
  return sha256Json(model)
}

function validateModel(m: WorkflowModel): void {
  if (!obj(m) || !s(m.id) || !Array.isArray(m.states) || !m.states.every(s) || !Array.isArray(m.transitions) || m.transitions.length === 0) {
    throw new TypeError('the workflow model needs id, states and transitions')
  }
  const seen = new Set<string>()
  for (const t of m.transitions) {
    if (!obj(t) || !s(t.operation) || !(t.from === null || m.states.includes(t.from)) || !m.states.includes(t.to)) {
      throw new TypeError('each transition needs an operation, a known from state (or null) and a known to state')
    }
    if (t.roles !== undefined && (!Array.isArray(t.roles) || !t.roles.every(s))) throw new TypeError('transition roles must be strings')
    const k = tKey(t)
    if (seen.has(k)) throw new TypeError(`the model has two transitions for ${k}`)
    seen.add(k)
  }
}

function validatePolicy(p: ApiWorkflowPolicy): void {
  if (!obj(p) || !(WORKFLOW_PROFILES as readonly unknown[]).includes(p.profile)) throw new TypeError(`profile must be one of ${WORKFLOW_PROFILES.join(', ')}`)
  validateModel(p.model)
  if (!HEX64.test(String(p.target_sha256))) throw new TypeError('target_sha256 must be a SHA-256 hex digest')
  if (p.profile !== 'integration_trace_required' && !p.formal) throw new TypeError(`the ${p.profile} profile needs a formal policy for the model proof`)
  if (p.formal && p.formal.required.some(r => r.requires !== 'model_proof')) {
    throw new TypeError('the workflow\'s formal policy is about the model; its requirements must say requires: model_proof')
  }
  // Under both_required the proof and the traces must concern one model, so the formal policy is bound to its digest.
  if (p.formal && p.formal.model_sha256 !== workflowModelDigest(p.model)) {
    throw new TypeError('the formal policy\'s model_sha256 must be the digest of the workflow model the gate evaluates (workflowModelDigest(policy.model))')
  }
  for (const t of p.required_transitions ?? []) {
    if (!p.model.transitions.some(x => x.operation === t.operation && x.from === t.from)) throw new TypeError(`required transition ${tKey(t)} is not in the model`)
  }
  if (p.max_trace_age_ms !== undefined && (!Number.isInteger(p.max_trace_age_ms) || p.max_trace_age_ms < 1)) throw new TypeError('max_trace_age_ms must be a positive integer')
}

/** Reads one trace. Anything off the schema is refused whole. */
export function parseApiTrace(raw: unknown): { trace: ApiTrace } | { error: string } {
  if (!obj(raw)) return { error: 'trace is not an object' }
  if (raw.schema !== API_TRACE_SCHEMA) return { error: `schema must be ${API_TRACE_SCHEMA}` }
  if (!s(raw.trace_id) || !s(raw.workflow_id)) return { error: 'trace needs trace_id and workflow_id' }
  if (!HEX64.test(String(raw.model_sha256))) return { error: 'trace needs model_sha256' }
  const t = raw.target, e = raw.environment
  if (!obj(t) || !s(t.revision) || !HEX64.test(String(t.sha256)) || !s(t.framework)) return { error: 'target needs revision, sha256 and framework' }
  if (!obj(e) || !s(e.reset) || typeof e.isolated !== 'boolean' || !Array.isArray(e.external_dependencies)) return { error: 'environment needs reset, isolated and external_dependencies' }
  if (e.seed !== undefined && !Number.isInteger(e.seed)) return { error: 'environment.seed must be an integer' }
  if (!s(raw.recorded_at) || Number.isNaN(Date.parse(raw.recorded_at))) return { error: 'recorded_at must be a date' }
  if (!s(raw.replay_command)) return { error: 'trace needs a replay_command' }
  if (!Array.isArray(raw.steps) || raw.steps.length === 0) return { error: 'trace needs steps' }
  for (const st of raw.steps) {
    if (!obj(st) || !s(st.operation) || !obj(st.identity) || !s(st.identity.subject) || !Array.isArray(st.identity.roles) ||
      !obj(st.request) || !s(st.request.method) || !s(st.request.path) || !obj(st.response) || !Number.isInteger(st.response.status) ||
      !(st.observed_state === null || typeof st.observed_state === 'string') || !(st.expected_state === null || typeof st.expected_state === 'string')) {
      return { error: 'each step needs operation, identity, request, response and states' }
    }
    if (st.side_effects !== undefined && (!Array.isArray(st.side_effects) || !st.side_effects.every(x => obj(x) && s(x.name)))) return { error: 'side_effects must name each effect' }
  }
  return { trace: structuredClone(raw) as unknown as ApiTrace }
}

interface Walk { failures: StepFailure[]; transitions: string[]; forbidden: string[]; disagreement?: string }

/** Replays a trace against the trusted model, step by step. */
function walk(tr: ApiTrace, model: WorkflowModel): Walk {
  const out: Walk = { failures: [], transitions: [], forbidden: [] }
  let state: string | null = null
  // Steps are judged until the first failure: after it the application and the model have parted, and the run is a counterexample.
  for (const [i, st] of tr.steps.entries()) {
    const t = model.transitions.find(x => x.operation === st.operation && x.from === state)
    const roleOk = !t?.roles || t.roles.some(r => st.identity.roles.includes(r))
    const allowed = !!t && roleOk
    const expected: string | null = allowed ? t!.to : state
    const fail = (reason: string) => out.failures.push({ trace_id: tr.trace_id, step: i, operation: st.operation, reason, replay_command: tr.replay_command, minimized: tr.minimized === true })
    if (st.expected_state !== expected) {
      out.disagreement = `step ${i} (${st.operation}): the trace expected ${at(st.expected_state)}, the policy's model expects ${at(expected)}`
      break
    }
    const before = out.failures.length
    if (allowed) {
      if (st.response.status < 200 || st.response.status > 299) fail(`${st.operation} from ${at(state)} is allowed but the API answered ${st.response.status}`)
    } else if (st.response.status >= 200 && st.response.status <= 299) {
      fail(`${st.operation} from ${at(state)}${t && !roleOk ? ` by ${st.identity.subject} without a permitted role` : ''} must be refused, but the API answered ${st.response.status}`)
    } else if (st.response.status >= 500) {
      fail(`${st.operation} from ${at(state)} must be refused with a client error, but the API answered ${st.response.status}`)
    }
    if (st.observed_state !== expected) fail(`after ${st.operation} the state is ${at(st.observed_state)}, the model requires ${at(expected)}`)
    for (const fx of st.side_effects ?? []) {
      if (canonicalJson(fx.expected) !== canonicalJson(fx.observed)) fail(`side effect ${fx.name}: expected ${canonicalJson(fx.expected)}, observed ${canonicalJson(fx.observed)}`)
    }
    if (out.failures.length === before) {
      if (allowed) out.transitions.push(tKey({ operation: st.operation, from: state }))
      else {
        out.forbidden.push(fKey({ operation: st.operation, from: state }))
        if (t && !roleOk) for (const r of st.identity.roles.length ? st.identity.roles : ['(none)']) out.forbidden.push(fKey({ operation: st.operation, from: state, role: r }))
      }
    }
    if (out.failures.length > before) break
    state = expected
  }
  return out
}

/**
 * Decides a REST workflow's evidence under one of three profiles. An authentic failing trace
 * blocks under every profile. Missing required coverage escalates, or blocks when the policy
 * says so. A model proof never counts as a trace, and a trace never counts as a proof.
 */
export function evaluateApiWorkflow(
  input: { traces: readonly unknown[]; formal_evidence?: readonly unknown[] }, policy: ApiWorkflowPolicy, now: Date = new Date(),
  /** verifyChecker and verifyReplay go to evaluateFormalEvidence; verifyTrace is the host's record of the runs. */
  options: ApiWorkflowOptions = {},
): ApiWorkflowReport {
  validatePolicy(policy)
  const modelSha = workflowModelDigest(policy.model)
  const needModel = policy.profile !== 'integration_trace_required'
  const needTraces = policy.profile !== 'model_proof_required'

  const accepted: string[] = []
  const stale: ApiWorkflowReport['evidence']['api_trace']['stale'] = []
  const rejected: ApiWorkflowReport['evidence']['api_trace']['rejected'] = []
  const unattested: ApiWorkflowReport['evidence']['api_trace']['unattested'] = []
  const failures: StepFailure[] = []
  const covered = new Set<string>()
  const forbiddenCovered = new Set<string>()
  const replay: ApiWorkflowReport['replay'] = []
  const artifacts = new Map<string, string>()
  const ids = new Set<string>()

  input.traces.forEach((raw, index) => {
    const p = parseApiTrace(raw)
    if ('error' in p) { rejected.push({ index, reason: p.error }); return }
    const tr = p.trace
    if (ids.has(tr.trace_id)) { rejected.push({ index, trace_id: tr.trace_id, reason: 'trace_id is used twice' }); return }
    ids.add(tr.trace_id)
    if (tr.workflow_id !== policy.model.id) { rejected.push({ index, trace_id: tr.trace_id, reason: `trace is for workflow ${tr.workflow_id}, not ${policy.model.id}` }); return }
    if (tr.model_sha256 !== modelSha) { stale.push({ trace_id: tr.trace_id, reason: 'recorded against another version of the workflow model' }); return }
    if (tr.target.sha256 !== policy.target_sha256) { stale.push({ trace_id: tr.trace_id, reason: 'recorded against another build of the API' }); return }
    if (policy.max_trace_age_ms !== undefined && now.getTime() - Date.parse(tr.recorded_at) > policy.max_trace_age_ms) {
      stale.push({ trace_id: tr.trace_id, reason: `older than ${policy.max_trace_age_ms} ms` }); return
    }
    if (!tr.environment.isolated) { rejected.push({ index, trace_id: tr.trace_id, reason: 'the trace was not run in an isolated environment, so it may not replay' }); return }
    const trace_sha256 = sha256Json(tr)
    const host = askHost(options.verifyTrace, { trace_id: tr.trace_id, trace_sha256, workflow_id: policy.model.id, model_sha256: modelSha, target_sha256: policy.target_sha256 })
    let notAttested: string | undefined
    if (!host) notAttested = 'no trusted host attested this trace'
    else if (host.trace_sha256 !== trace_sha256) notAttested = 'the trusted host recorded different contents for this trace'
    else {
      if (policy.max_trace_age_ms !== undefined && now.getTime() - Date.parse(host.recorded_at) > policy.max_trace_age_ms) {
        stale.push({ trace_id: tr.trace_id, reason: `older than ${policy.max_trace_age_ms} ms, by the host's record` }); return
      }
      if (!host.isolated) { rejected.push({ index, trace_id: tr.trace_id, reason: 'the host ran the trace in a shared environment, so it may not replay' }); return }
    }
    const w = walk(tr, policy.model)
    if (w.disagreement) { rejected.push({ index, trace_id: tr.trace_id, reason: `the runner's model disagrees with the policy's: ${w.disagreement}` }); return }
    // A failure is adverse evidence: it blocks whoever recorded it. Coverage is a claim of success, so only a host record earns it.
    failures.push(...w.failures)
    if (notAttested) { unattested.push({ trace_id: tr.trace_id, reason: notAttested }); return }
    accepted.push(tr.trace_id)
    w.transitions.forEach(k => covered.add(k))
    w.forbidden.forEach(k => forbiddenCovered.add(k))
    replay.push({ trace_id: tr.trace_id, command: tr.replay_command, minimized: tr.minimized === true, ...(tr.environment.seed !== undefined ? { seed: tr.environment.seed } : {}) })
    for (const a of tr.artifacts ?? []) if (s(a?.ref) && HEX64.test(String(a.sha256))) artifacts.set(a.ref, a.sha256)
  })

  const requiredT = (policy.required_transitions ?? policy.model.transitions).map(tKey)
  const requiredF = (policy.required_forbidden ?? []).map(fKey)
  const missingT = requiredT.filter(k => !covered.has(k))
  const missingF = requiredF.filter(k => !forbiddenCovered.has(k))

  let modelReport: FormalReport | undefined
  if (policy.formal) modelReport = evaluateFormalEvidence(input.formal_evidence ?? [], policy.formal, { verifyChecker: options.verifyChecker, verifyReplay: options.verifyReplay })

  const reasons: string[] = []
  let verdict: Verdict = 'PASS'
  const worse = (v: Verdict) => {
    const rank: Verdict[] = ['PASS', 'PASS_WITH_WARNINGS', 'REVISE', 'ESCALATE_TO_REVIEWER', 'BLOCK']
    if (rank.indexOf(v) > rank.indexOf(verdict)) verdict = v
  }
  if (failures.length) { worse('BLOCK'); reasons.push(`${failures.length} step${failures.length === 1 ? '' : 's'} of the API traces broke the workflow model`) }
  if (needModel) {
    const v = modelReport!.verdict
    if (v !== 'PASS') { worse(v); reasons.push(`the model proof did not pass (${v})`) }
  }
  if (needTraces) {
    if (accepted.length === 0) { worse(policy.on_missing_coverage === 'block' ? 'BLOCK' : 'ESCALATE_TO_REVIEWER'); reasons.push('no usable API trace for this build') }
    if (missingT.length || missingF.length) {
      worse(policy.on_missing_coverage === 'block' ? 'BLOCK' : 'ESCALATE_TO_REVIEWER')
      reasons.push(`required coverage is missing: ${[...missingT, ...missingF.map(k => `refused ${k}`)].join('; ')}`)
    }
  }
  if (unattested.length) { worse('ESCALATE_TO_REVIEWER'); reasons.push(`${unattested.length} trace${unattested.length === 1 ? ' was' : 's were'} not attested by a trusted host`) }
  if (rejected.length) { worse('ESCALATE_TO_REVIEWER'); reasons.push(`${rejected.length} trace${rejected.length === 1 ? ' was' : 's were'} rejected`) }
  if (!needTraces && stale.length === 0 && accepted.length === 0 && verdict === 'PASS') reasons.push('model proof only: the API itself was not exercised')

  const body = {
    schema: 'seal.api-workflow-report/1' as const,
    verdict,
    profile: policy.profile,
    evidence: {
      model_proof: {
        required: needModel,
        ...(modelReport ? { verdict: modelReport.verdict, report: modelReport } : {}),
        note: 'a proof about the workflow model; it says nothing about whether the API implements the model',
      },
      api_trace: {
        required: needTraces, accepted, stale, rejected, unattested, failures,
        note: 'executions of one build of the API; coverage shows what was exercised, not that the API is correct in general',
      },
    },
    coverage: {
      transitions: { covered: requiredT.filter(k => covered.has(k)), missing: missingT },
      forbidden: { covered: requiredF.filter(k => forbiddenCovered.has(k)), missing: missingF },
    },
    reasons,
    replay,
    artifacts: [...artifacts].map(([ref, sha256]) => ({ ref, sha256 })).sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0)),
    policy_sha256: sha256Json(policy),
  }
  return { ...body, report_sha256: sha256Json(body) }
}

/** A CI receipt in Markdown: verdict, proven and tested scope, missing coverage, failures with replay commands, artifacts. */
export function formatApiWorkflowReceipt(r: ApiWorkflowReport): string {
  const lines = [`## API workflow: ${r.verdict}`, '', `Profile: ${r.profile}`, '']
  const m = r.evidence.model_proof
  lines.push(`**Model proof** (${m.required ? 'required' : 'not required'}): ${m.verdict ?? 'none given'}. ${m.note}.`)
  for (const p of m.report?.properties ?? []) lines.push(`- ${p.property_id}: ${p.outcome}${p.status !== 'PROVEN_CHECKED' ? ` (${p.status})` : ''}`)
  const t = r.evidence.api_trace
  lines.push('', `**API traces** (${t.required ? 'required' : 'not required'}): ${t.accepted.length} accepted, ${t.stale.length} stale, ${t.rejected.length} rejected, ${t.unattested.length} not attested. ${t.note}.`)
  lines.push(`- Transitions exercised: ${r.coverage.transitions.covered.join('; ') || 'none'}`)
  if (r.coverage.transitions.missing.length) lines.push(`- Transitions missing: ${r.coverage.transitions.missing.join('; ')}`)
  if (r.coverage.forbidden.covered.length) lines.push(`- Refusals shown: ${r.coverage.forbidden.covered.join('; ')}`)
  if (r.coverage.forbidden.missing.length) lines.push(`- Refusals missing: ${r.coverage.forbidden.missing.join('; ')}`)
  for (const x of t.stale) lines.push(`- Stale ${x.trace_id}: ${x.reason}`)
  for (const x of t.unattested) lines.push(`- Not attested ${x.trace_id}: ${x.reason}`)
  for (const x of t.rejected) lines.push(`- Rejected ${x.trace_id ?? `#${x.index}`}: ${x.reason}`)
  if (t.failures.length) {
    lines.push('', '**Failures**')
    for (const f of t.failures) lines.push(`- ${f.trace_id} step ${f.step} (${f.operation}): ${f.reason}. Replay: \`${f.replay_command}\`${f.minimized ? ' (minimized)' : ''}`)
  }
  if (r.artifacts.length) lines.push('', `Artifacts: ${r.artifacts.map(a => `${a.ref} (${a.sha256.slice(0, 12)})`).join(', ')}`)
  if (r.reasons.length) lines.push('', ...r.reasons.map(x => `- ${x}`))
  lines.push('', `report sha256 ${r.report_sha256}`)
  return lines.join('\n')
}
