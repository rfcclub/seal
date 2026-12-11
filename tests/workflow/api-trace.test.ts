import { afterAll, describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  API_TRACE_SCHEMA, checkerVerifierFromAttestations, evaluateApiWorkflow, sha256Json, formatApiWorkflowReceipt, parseApiTrace, traceVerifierFromAttestations, workflowModelDigest,
  type ApiTrace, type TraceAttestation, type ApiTraceStep, type ApiWorkflowPolicy, type FormalPolicy,
} from '../../src/index.ts'
import { ORDER_MODEL, OrderServer, buildSha, op, type Op } from './orders-runner.ts'

const H = (c: string) => c.repeat(64)
const MODEL_SHA = workflowModelDigest(ORDER_MODEL)
const BUILD = H('b')

/** An in-memory order API with the same behavior as the Java fixture, for tests that need no JDK. */
function simulate(ops: Op[], opts: { bug?: boolean; id?: string; target?: string; recorded_at?: string; minimized?: boolean } = {}): ApiTrace {
  let state: string | null = null
  let refunds = 0
  let modelState: string | null = null
  let modelRefunds = 0
  const need: Record<string, string> = { create: 'customer', pay: 'customer', ship: 'warehouse', refund: 'support' }
  const steps: ApiTraceStep[] = ops.map(o => {
    let status: number
    const roleOk = o.roles.includes(need[o.operation])
    const allowedFrom = o.operation === 'create' ? state === null : o.operation === 'pay' ? state === 'NEW' : o.operation === 'ship' ? state === 'PAID'
      : state === 'PAID' || (!!opts.bug && state === 'SHIPPED')
    if (!roleOk) status = 403
    else if (!allowedFrom) status = 409
    else {
      status = o.operation === 'create' ? 201 : 200
      state = { create: 'NEW', pay: 'PAID', ship: 'SHIPPED', refund: 'REFUNDED' }[o.operation]!
      if (o.operation === 'refund') refunds++
    }
    const t = ORDER_MODEL.transitions.find(x => x.operation === o.operation && x.from === modelState)
    if (t && t.roles!.some(r => o.roles.includes(r))) { modelState = t.to; if (o.operation === 'refund') modelRefunds++ }
    return {
      operation: o.operation, identity: { subject: o.roles[0] ?? 'anonymous', roles: o.roles },
      request: { method: 'POST', path: `/orders/1/${o.operation}` }, response: { status },
      expected_state: modelState, observed_state: state,
      side_effects: [{ name: 'refunds issued', expected: modelRefunds, observed: refunds }],
    }
  })
  return {
    schema: API_TRACE_SCHEMA, trace_id: opts.id ?? ops.map(o => o.operation).join('-'), workflow_id: 'order', model_sha256: MODEL_SHA,
    target: { revision: 'r1', sha256: opts.target ?? BUILD, framework: 'simulated' },
    environment: { reset: 'fresh store', isolated: true, seed: 7, external_dependencies: [] },
    recorded_at: opts.recorded_at ?? '2026-12-11T10:00:00Z', steps,
    replay_command: `replay ${ops.map(o => o.operation).join(' ')}`,
    ...(opts.minimized ? { minimized: true } : {}),
  }
}

const seq = (...s: string[]) => s.map(op)
const C = 'create:customer', P = 'pay:customer', S = 'ship:warehouse', R = 'refund:support'
const SUITE: Op[][] = [
  seq(C, P, S),
  seq(C, P, R, R),
  seq(C, 'ship:warehouse', 'refund:support', P, 'ship:customer', S, R),
]
const FORBIDDEN = [
  { operation: 'ship', from: 'NEW' },
  { operation: 'refund', from: 'SHIPPED' },
  { operation: 'refund', from: 'REFUNDED' },
  { operation: 'ship', from: 'PAID', role: 'customer' },
]

const policy = (over: Partial<ApiWorkflowPolicy> = {}): ApiWorkflowPolicy => ({
  profile: 'integration_trace_required', model: ORDER_MODEL, target_sha256: BUILD, required_forbidden: FORBIDDEN, ...over,
})

const formalPolicy: FormalPolicy = {
  required: [{ property_id: 'never refund a shipped order', contract_id: 'order', contract_sha256: H('c'), requires: 'model_proof' }],
  source_sha256: BUILD, model_sha256: MODEL_SHA,
}
const modelProof = (status: 'PROVEN_CHECKED' | 'UNKNOWN' = 'PROVEN_CHECKED') => ({
  schema: 'seal.formal-evidence/1', evidence_kind: 'model_proof',
  contract: { id: 'order', sha256: H('c') }, target: { revision: 'r1', sha256: MODEL_SHA },
  prover: { name: 'gdp-wired', version: '0.66.0', configuration_sha256: H('d') },
  invocation: { command: 'gdp-wired', args: ['check', 'order.ts'] }, assumptions: [],
  scope: { properties: ['never refund a shipped order'] },
  results: [{ property_id: 'never refund a shipped order', status, ...(status === 'PROVEN_CHECKED' ? { checker: { name: 'gdp-wired-check', version: '0.66.0', accepted: true, certificate_sha256: H('e') } } : {}) }],
  reproducibility: {}, trust_boundary: { implementation_gap: 'the model is written by hand from the API' },
})
// What the host's own run of the checker recorded for the model proof's certificate, in exactly that evidence.
const verifyChecker = checkerVerifierFromAttestations([{
  property_id: 'never refund a shipped order', contract_sha256: H('c'), target_sha256: MODEL_SHA, certificate_sha256: H('e'),
  evidence_sha256: sha256Json(modelProof()),
  checker: { name: 'gdp-wired-check', version: '0.66.0' },
}])
/** What the host's own runner recorded for each trace it ran: the exact trace, where it ran, and when. */
const hostRecord = (t: ApiTrace, over: Partial<TraceAttestation> = {}): TraceAttestation => ({
  trace_id: t.trace_id, trace_sha256: sha256Json(t), workflow_id: t.workflow_id, model_sha256: t.model_sha256, target_sha256: t.target.sha256,
  isolated: t.environment.isolated, recorded_at: t.recorded_at, runner: 'host-runner', ...over,
})
const isTrace = (t: unknown): t is ApiTrace => !!t && typeof t === 'object' && typeof (t as ApiTrace).trace_id === 'string' && Array.isArray((t as ApiTrace).steps)
const seenIds = (ts: readonly unknown[]) => ts.filter(isTrace).filter((t, i, a) => a.findIndex(x => x.trace_id === t.trace_id) === i)
const wf = (input: Parameters<typeof evaluateApiWorkflow>[0], p: ApiWorkflowPolicy, now?: Date) =>
  evaluateApiWorkflow(input, p, now, { verifyChecker, verifyTrace: traceVerifierFromAttestations(seenIds(input.traces).map(t => hostRecord(t))) })

describe('evaluateApiWorkflow', () => {
  it('the correct handler passes the integration profile with full transition and refusal coverage', () => {
    const r = wf({ traces: SUITE.map(s => simulate(s)) }, policy())
    expect(r.verdict).toBe('PASS')
    expect(r.coverage.transitions.missing).toEqual([])
    expect(r.coverage.forbidden).toEqual({ covered: FORBIDDEN.map(f => `${f.operation} from ${f.from}${f.role ? ` as ${f.role}` : ''}`), missing: [] })
    expect(r.evidence.api_trace.failures).toEqual([])
  })

  it('the buggy refund handler is blocked, with the failing step and its replay command', () => {
    const bad = simulate(seq(C, P, S, R), { bug: true, id: 'refund-after-ship', minimized: true })
    const r = wf({ traces: [...SUITE.map(s => simulate(s)), bad] }, policy())
    expect(r.verdict).toBe('BLOCK')
    const at = { trace_id: 'refund-after-ship', step: 3, operation: 'refund', replay_command: 'replay create pay ship refund', minimized: true }
    expect(r.evidence.api_trace.failures).toEqual([
      { ...at, reason: 'refund from SHIPPED must be refused, but the API answered 200' },
      { ...at, reason: 'after refund the state is REFUNDED, the model requires SHIPPED' },
      { ...at, reason: 'side effect refunds issued: expected 0, observed 1' },
    ])
  })

  it('a failing trace blocks even under the model-only profile, where traces are not required', () => {
    const bad = simulate(seq(C, P, S, R), { bug: true })
    const r = wf({ traces: [bad], formal_evidence: [modelProof()] }, policy({ profile: 'model_proof_required', formal: formalPolicy }))
    expect(r.verdict).toBe('BLOCK')
  })

  it('a trace whose runner model disagrees with the policy is rejected, not believed', () => {
    const bad = simulate(seq(C, P, S, R), { bug: true })
    // A runner that thinks refund after ship is fine records REFUNDED as expected.
    bad.steps[3].expected_state = 'REFUNDED'
    const r = wf({ traces: [...SUITE.map(s => simulate(s)), bad] }, policy())
    expect(r.evidence.api_trace.rejected[0].reason).toContain('the trace expected REFUNDED, the policy\'s model expects SHIPPED')
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('stale traces are listed and not counted; missing coverage escalates, or blocks when the policy says so', () => {
    const traces = [
      simulate(SUITE[0], { target: H('e'), id: 'old-build' }),
      { ...simulate(SUITE[1], { id: 'old-model' }), model_sha256: H('f') },
      simulate(SUITE[2], { id: 'too-old', recorded_at: '2026-01-01T00:00:00Z' }),
    ]
    const p = policy({ max_trace_age_ms: 7 * 24 * 3600 * 1000 })
    const r = wf({ traces }, p, new Date('2026-12-11T12:00:00Z'))
    expect(r.evidence.api_trace.stale.map(s => [s.trace_id, s.reason])).toEqual([
      ['old-build', 'recorded against another build of the API'],
      ['old-model', 'recorded against another version of the workflow model'],
      ['too-old', 'older than 604800000 ms'],
    ])
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(wf({ traces }, { ...p, on_missing_coverage: 'block' }, new Date('2026-12-11T12:00:00Z')).verdict).toBe('BLOCK')
  })

  it('partial coverage names exactly what is missing', () => {
    const r = wf({ traces: [simulate(SUITE[0])] }, policy())
    expect(r.coverage.transitions).toEqual({ covered: ['create from (none)', 'pay from NEW', 'ship from PAID'], missing: ['refund from PAID'] })
    expect(r.coverage.forbidden.missing).toEqual(['ship from NEW', 'refund from SHIPPED', 'refund from REFUNDED', 'ship from PAID as customer'])
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('keeps model proof and API traces as distinct evidence: a model proof never satisfies the integration profile', () => {
    const r = wf({ traces: [], formal_evidence: [modelProof()] }, policy({ formal: formalPolicy }))
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.evidence.model_proof).toMatchObject({ required: false, verdict: 'PASS' })
    expect(r.evidence.api_trace.required).toBe(true)
  })

  it('a model proof no trusted verifier confirmed does not pass', () => {
    const r = evaluateApiWorkflow({ traces: [], formal_evidence: [modelProof()] }, policy({ profile: 'model_proof_required', formal: formalPolicy }))
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.evidence.model_proof.report?.properties[0].status).toBe('CHECKER_UNVERIFIED')
  })

  it('model_proof_required passes on a checked model proof alone and says the API was not exercised', () => {
    const r = wf({ traces: [], formal_evidence: [modelProof()] }, policy({ profile: 'model_proof_required', formal: formalPolicy }))
    expect(r.verdict).toBe('PASS')
    expect(r.reasons).toEqual(['model proof only: the API itself was not exercised'])
    const unproven = wf({ traces: [], formal_evidence: [modelProof('UNKNOWN')] }, policy({ profile: 'model_proof_required', formal: formalPolicy }))
    expect(unproven.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('both_required needs both kinds', () => {
    const p = policy({ profile: 'both_required', formal: formalPolicy })
    const traces = SUITE.map(s => simulate(s))
    expect(wf({ traces, formal_evidence: [modelProof()] }, p).verdict).toBe('PASS')
    expect(wf({ traces }, p).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(wf({ traces: [], formal_evidence: [modelProof()] }, p).verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('refuses a trace from a shared environment, a duplicate trace id and a malformed trace', () => {
    const shared = simulate(SUITE[0], { id: 'shared' })
    shared.environment.isolated = false
    const r = wf({ traces: [shared, simulate(SUITE[1], { id: 'x' }), simulate(SUITE[2], { id: 'x' }), { schema: 'nope' }] }, policy())
    expect(r.evidence.api_trace.rejected.map(x => x.reason)).toEqual([
      'the trace was not run in an isolated environment, so it may not replay',
      'trace_id is used twice',
      `schema must be ${API_TRACE_SCHEMA}`,
    ])
  })

  it('refuses a policy that would turn a model proof into an implementation proof, or names transitions the model lacks', () => {
    expect(() => wf({ traces: [] }, policy({ profile: 'model_proof_required' }))).toThrow('needs a formal policy')
    const sourceReq = { ...formalPolicy, required: [{ ...formalPolicy.required[0], requires: 'source_proof' as const }] }
    expect(() => wf({ traces: [] }, policy({ profile: 'both_required', formal: sourceReq }))).toThrow('requires: model_proof')
    expect(() => wf({ traces: [] }, policy({ required_transitions: [{ operation: 'refund', from: 'SHIPPED' }] }))).toThrow('not in the model')
  })

  it('the formal policy must be about the workflow model the gate evaluates', () => {
    for (const profile of ['model_proof_required', 'both_required'] as const) {
      expect(() => wf({ traces: [] }, policy({ profile, formal: { ...formalPolicy, model_sha256: H('f') } }))).toThrow('digest of the workflow model')
      const { model_sha256: _, ...noModel } = formalPolicy
      expect(() => wf({ traces: [] }, policy({ profile, formal: noModel }))).toThrow('digest of the workflow model')
    }
    // A proof of another model cannot pass, even if the formal gate alone would accept it.
    const otherModel = { ...ORDER_MODEL, transitions: ORDER_MODEL.transitions.slice(0, -1) }
    expect(() => wf({ traces: [], formal_evidence: [modelProof()] }, policy({ profile: 'model_proof_required', model: otherModel, formal: formalPolicy, required_forbidden: [] }))).toThrow('digest of the workflow model')
  })

  it('is deterministic and prints a CI receipt with both kinds of evidence, coverage and replay', () => {
    const traces = [...SUITE.map(s => simulate(s)), simulate(seq(C, P, S, R), { bug: true, id: 'bug', minimized: true })]
    const p = policy({ profile: 'both_required', formal: formalPolicy })
    const a = wf({ traces, formal_evidence: [modelProof()] }, p)
    const b = wf({ traces, formal_evidence: [modelProof()] }, p)
    expect(a.report_sha256).toBe(b.report_sha256)
    const text = formatApiWorkflowReceipt(a)
    expect(text).toContain('## API workflow: BLOCK')
    expect(text).toContain('**Model proof** (required): PASS')
    expect(text).toContain('**API traces** (required): 4 accepted')
    expect(text).toContain('bug step 3 (refund): refund from SHIPPED must be refused, but the API answered 200. Replay: `replay create pay ship refund` (minimized)')
  })

  it('a trace no trusted host attested counts no coverage, so the integration profile does not pass on it', () => {
    const r = evaluateApiWorkflow({ traces: SUITE.map(s => simulate(s)) }, policy(), undefined, { verifyChecker })
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.evidence.api_trace.accepted).toEqual([])
    expect(r.coverage.transitions.covered).toEqual([])
    expect(r.evidence.api_trace.unattested.map(x => x.reason)).toEqual(Array(3).fill('no trusted host attested this trace'))
    expect(formatApiWorkflowReceipt(r)).toContain('3 not attested')
  })

  it('a failing trace still blocks when no host attested it: adverse evidence is never dropped', () => {
    const bad = simulate(seq(C, P, S, R), { bug: true, id: 'refund-after-ship' })
    const r = evaluateApiWorkflow({ traces: [bad] }, policy(), undefined, { verifyChecker })
    expect(r.verdict).toBe('BLOCK')
    expect(r.evidence.api_trace.failures.length).toBeGreaterThan(0)
  })

  it('a host record of different bytes does not cover the trace', () => {
    const traces = SUITE.map(s => simulate(s))
    const verifyTrace = traceVerifierFromAttestations(traces.map(t => hostRecord(t)))
    // The runner edits a recorded response after the host saw it.
    const edited = structuredClone(traces[0])
    edited.steps[0].response.status = 200
    const r = evaluateApiWorkflow({ traces: [edited, traces[1], traces[2]] }, policy(), undefined, { verifyChecker, verifyTrace })
    expect(r.evidence.api_trace.accepted).not.toContain(edited.trace_id)
    expect(r.evidence.api_trace.unattested[0]).toEqual({ trace_id: edited.trace_id, reason: 'the trusted host recorded different contents for this trace' })
  })

  it('the host\'s record of isolation and recording time decides, not what the trace says about itself', () => {
    const t = simulate(SUITE[0], { id: 'claims-fresh', recorded_at: '2026-12-11T11:00:00Z' })
    const old = traceVerifierFromAttestations([hostRecord(t, { recorded_at: '2026-01-01T00:00:00Z' })])
    const p = policy({ max_trace_age_ms: 7 * 24 * 3600 * 1000 })
    const r = evaluateApiWorkflow({ traces: [t] }, p, new Date('2026-12-11T12:00:00Z'), { verifyChecker, verifyTrace: old })
    expect(r.evidence.api_trace.stale).toEqual([{ trace_id: 'claims-fresh', reason: 'older than 604800000 ms, by the host\'s record' }])
    const shared = traceVerifierFromAttestations([hostRecord(t, { isolated: false })])
    const s2 = evaluateApiWorkflow({ traces: [t] }, policy(), undefined, { verifyChecker, verifyTrace: shared })
    expect(s2.evidence.api_trace.rejected.map(x => x.reason)).toEqual(['the host ran the trace in a shared environment, so it may not replay'])
  })

  it('a host verifier that throws or answers nonsense counts as no attestation', () => {
    const traces = [simulate(SUITE[0])]
    const thrower = () => { throw new Error('host unavailable') }
    const junk = () => ({ trace_sha256: 'x' } as unknown as ReturnType<ReturnType<typeof traceVerifierFromAttestations>>)
    for (const verifyTrace of [thrower, junk]) {
      const r = evaluateApiWorkflow({ traces }, policy(), undefined, { verifyChecker, verifyTrace })
      expect(r.evidence.api_trace.accepted).toEqual([])
      expect(r.evidence.api_trace.unattested).toHaveLength(1)
    }
  })

  it('traceVerifierFromAttestations refuses a malformed host record and names the record only for its own build and model', () => {
    const t = simulate(SUITE[0])
    expect(() => traceVerifierFromAttestations([{ ...hostRecord(t), trace_sha256: 'nope' }])).toThrow(TypeError)
    expect(() => traceVerifierFromAttestations([{ ...hostRecord(t), isolated: 'yes' as unknown as boolean }])).toThrow(TypeError)
    const v = traceVerifierFromAttestations([hostRecord(t)])
    const b = { trace_id: t.trace_id, trace_sha256: sha256Json(t), workflow_id: 'order', model_sha256: MODEL_SHA, target_sha256: BUILD }
    expect(v(b)).toMatchObject({ trace_sha256: sha256Json(t), isolated: true, runner: 'host-runner' })
    expect(v({ ...b, target_sha256: H('9') })).toBeUndefined()
  })

  it('parseApiTrace refuses a step without a status', () => {
    const t = simulate(SUITE[0]) as unknown as { steps: Array<{ response: Record<string, unknown> }> }
    delete t.steps[0].response.status
    expect(parseApiTrace(t)).toEqual({ error: 'each step needs operation, identity, request, response and states' })
  })
})

const hasJava = spawnSync('javac', ['-version']).status === 0 && spawnSync('java', ['-version']).status === 0
const servers: OrderServer[] = []
afterAll(() => servers.forEach(s => s.stop()))

describe('against the real order API (JDK HTTP server)', () => {
  it.skipIf(!hasJava)('the correct build passes and the buggy build is blocked with a minimized create, pay, ship, refund', async () => {
    const good = await OrderServer.start(false)
    const bad = await OrderServer.start(true)
    servers.push(good, bad)

    // One store per server: runs go one after another, each starting with a reset.
    const goodTraces: ApiTrace[] = []
    for (const [i, s] of SUITE.entries()) goodTraces.push(await good.run(s, false, `good-${i}`))
    const ok = wf({ traces: goodTraces }, policy({ target_sha256: buildSha(false) }))
    expect(ok.evidence.api_trace.failures).toEqual([])
    expect(ok.verdict).toBe('PASS')

    const fails = (t: ApiTrace) => wf({ traces: [t] }, policy({ target_sha256: buildSha(true), required_forbidden: [] })).evidence.api_trace.failures.length > 0
    const long = seq(C, 'pay:warehouse', P, 'refund:customer', S, 'ship:warehouse', R, R)
    expect(fails(await bad.run(long, true, 'long'))).toBe(true)
    const shrunk = await bad.minimize(long, true, fails)
    expect(shrunk.map(o => o.operation)).toEqual(['create', 'pay', 'ship', 'refund'])

    const trace = { ...(await bad.run(shrunk, true, 'minimized')), minimized: true }
    const r = wf({ traces: [...goodTraces.map(t => ({ ...t, target: { ...t.target, sha256: buildSha(true) } })), trace] }, policy({ target_sha256: buildSha(true) }))
    expect(r.verdict).toBe('BLOCK')
    expect(r.evidence.api_trace.failures.find(f => f.trace_id === 'minimized')).toMatchObject({
      step: 3, operation: 'refund', minimized: true,
      replay_command: 'bun tests/workflow/orders-runner.ts --bug create:customer pay:customer ship:warehouse refund:support',
    })
  }, 120_000)
})
