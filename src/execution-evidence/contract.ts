import { canonicalJson, sha256Json } from '../execution/receipt.js'
import { makeIssue, type SealInput, type SealIssue } from '../types.js'
import { diagnostic, withDiagnostics, type DiagnosticCause } from '../diagnostics/diagnostics.js'

/**
 * Trusted execution evidence for build, test, regression, static analysis and benchmark
 * obligations. The obligations and the verifier come from trusted caller code, outside the
 * agent-controlled SealInput, in the same way as propertyEvidenceVerifier. Seal does not run
 * anything and does not check signatures: it checks that what the verifier returns is bound to
 * the expected run and target, and applies the policy. Anything in the input that says
 * "verified" is ignored.
 */
export const EXECUTION_CONTRACT_SCHEMA = 'seal.execution-contract/1'
export const EXECUTION_EVIDENCE_SCHEMA = 'seal.execution-evidence/1'
export const EXECUTION_KINDS = ['BUILD', 'UNIT_TEST', 'REGRESSION', 'STATIC_ANALYSIS', 'BENCHMARK'] as const
export type ExecutionKind = typeof EXECUTION_KINDS[number]
export const FAILURE_KINDS = ['assertion', 'compilation', 'timeout', 'infrastructure', 'other'] as const
export type FailureKind = typeof FAILURE_KINDS[number]

/** What a run must have been run on and with. Every field the obligation sets must match the receipt exactly. */
export interface ExecutionBinding {
  /** Digest of the source tree that was built or tested, dirty changes included. */
  source_sha256: string
  tests_sha256?: string
  config_sha256?: string
  tool: { name: string; version: string }
  parameters_sha256?: string
  environment_sha256?: string
}

export interface ExecutionObligation {
  id: string
  kind: ExecutionKind
  /** A mandatory obligation that is missing, stale, mismatched, unavailable or failed can never PASS. */
  mandatory: boolean
  /** The approved spec criterion this obligation serves, such as SC-0003. */
  criterion_id?: string
  binding: ExecutionBinding
  /** UNIT_TEST and REGRESSION: test ids that must have run (and passed). */
  tests?: string[]
  /** REGRESSION: the same test must fail by assertion on the baseline and pass on the fixed revision. */
  regression?: {
    test_id: string
    baseline_revision: string
    /** The digest of the baseline's source tree. A revision name is a label; this is what the baseline run must have been on. */
    baseline_source_sha256: string
    /** The fixed run must be on binding.source_sha256, the tree under review. */
    fixed_revision: string
  }
  /** BENCHMARK: what is compared, and how much change and noise is tolerated. */
  benchmark?: {
    metric: string
    workload_sha256: string
    /** The source tree the baseline samples must come from. The candidate samples must come from binding.source_sha256. */
    baseline_source_sha256: string
    direction: 'lower_is_better' | 'higher_is_better'
    /** A change worse than this, in percent of the baseline mean, is a regression. */
    threshold_pct: number
    min_repetitions: number
    /** A sample set whose relative standard deviation is above this is too noisy to judge. */
    max_rel_stddev_pct: number
  }
  /** Evidence older than this is stale. Defaults to the contract's max_age_ms. */
  max_age_ms?: number
}

export interface ExecutionEvidenceContract {
  schema: typeof EXECUTION_CONTRACT_SCHEMA
  contract_id: string
  obligations: ExecutionObligation[]
  max_age_ms?: number
}

/** What the trusted verifier found for one obligation, after checking the receipt itself. */
export interface ExecutionEvidenceReview {
  schema: typeof EXECUTION_EVIDENCE_SCHEMA
  obligation_id: string
  /** The digest of the contract the verifier checked against (executionContractDigest). */
  contract_sha256: string
  /** Whether the receipt is authentic and belongs to this run. Says nothing about whether the run passed. */
  status: 'verified' | 'invalid' | 'unavailable'
  /** What the receipt says was run. */
  binding: ExecutionBinding
  executed_at: string
  outcome: 'success' | 'failure'
  failures?: Array<{ test_id: string; kind: FailureKind }>
  /** The tests the run actually executed. */
  scope: { tests: string[] }
  artifacts: Array<{ ref: string; sha256: string }>
  reproducibility: { command: string; seed?: number }
  regression?: {
    test_id: string
    /**
     * Each run carries its own verified binding. The baseline must be on the declared baseline tree and the
     * fixed run on the tree under review; tests, config, parameters, environment and tool must be the same in both.
     */
    baseline: { revision: string; binding: ExecutionBinding; outcome: 'success' | 'failure'; failure_kind?: FailureKind }
    fixed: { revision: string; binding: ExecutionBinding; outcome: 'success' | 'failure' }
  }
  benchmark?: {
    metric: string; workload_sha256: string
    /** The source trees the two sample sets were measured on. */
    baseline_source_sha256: string; candidate_source_sha256: string
    baseline: number[]; candidate: number[]
  }
}

export type ExecutionEvidenceVerifier = (
  input: Readonly<SealInput>,
  contract: Readonly<ExecutionEvidenceContract>,
  contract_sha256: string,
) => Promise<readonly unknown[]>

export interface ExecutionEvidenceOptions {
  /**
   * Strict mode. Trusted application code supplies both the obligations and the verifier;
   * neither can come from SealInput. Without this, execution logs are read as text (heuristic mode).
   */
  executionEvidence?: {
    contract: ExecutionEvidenceContract
    verifier: ExecutionEvidenceVerifier
    /** How long the verifier may take before its silence counts as unavailable. Default 30000. */
    timeout_ms?: number
    now?: () => number
  }
}

export type ObligationOutcome =
  | 'satisfied' | 'missing' | 'unavailable' | 'invalid' | 'mismatch' | 'stale'
  | 'failed' | 'regression_invalid' | 'benchmark_regression' | 'benchmark_inconclusive'

export interface ObligationResult {
  id: string
  kind: ExecutionKind
  mandatory: boolean
  criterion_id?: string
  outcome: ObligationOutcome
  detail: string
  artifacts: Array<{ ref: string; sha256: string }>
  reproducibility?: { command: string; seed?: number }
}

export type ExecutionEvidenceReport =
  | { mode: 'heuristic'; verified: false; note: string }
  | {
    mode: 'strict'
    /** True only when every mandatory obligation is satisfied. */
    verified: boolean
    contract_id: string
    contract_sha256: string
    obligations: ObligationResult[]
    /** Reviews for obligations the contract does not name. They satisfy nothing. */
    ignored_reviews: string[]
  }

export const HEURISTIC_NOTE = 'test_log and build_log were read as text; nothing shows they came from a real run'

const HEX64 = /^[0-9a-f]{64}$/
const str = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)

export function executionContractDigest(contract: ExecutionEvidenceContract): string {
  return sha256Json(contract)
}

function validBinding(b: unknown): b is ExecutionBinding {
  if (!obj(b) || !str(b.source_sha256) || !HEX64.test(b.source_sha256)) return false
  if (!obj(b.tool) || !str(b.tool.name) || !str(b.tool.version)) return false
  return (['tests_sha256', 'config_sha256', 'parameters_sha256', 'environment_sha256'] as const)
    .every(k => b[k] === undefined || (typeof b[k] === 'string' && HEX64.test(b[k] as string)))
}

/** Checks a contract; returns a reason when it cannot be used. */
export function contractProblem(c: unknown): string | null {
  if (!obj(c) || c.schema !== EXECUTION_CONTRACT_SCHEMA) return `the contract's schema must be ${EXECUTION_CONTRACT_SCHEMA}`
  if (!str(c.contract_id)) return 'the contract needs a contract_id'
  if (!Array.isArray(c.obligations) || c.obligations.length === 0) return 'the contract lists no obligations'
  if (c.max_age_ms !== undefined && !(Number.isSafeInteger(c.max_age_ms) && (c.max_age_ms as number) > 0)) return 'max_age_ms must be a positive integer'
  const ids = new Set<string>()
  for (const o of c.obligations as unknown[]) {
    if (!obj(o) || !str(o.id) || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(o.id)) return 'each obligation needs an id of letters, digits, dot, dash or underscore'
    if (ids.has(o.id)) return `obligation ${o.id} is listed twice`
    ids.add(o.id)
    if (!(EXECUTION_KINDS as readonly unknown[]).includes(o.kind)) return `${o.id}: kind must be one of ${EXECUTION_KINDS.join(', ')}`
    if (typeof o.mandatory !== 'boolean') return `${o.id}: mandatory must be true or false`
    if (!validBinding(o.binding)) return `${o.id}: binding needs source_sha256, tool name and version, and 64-hex digests`
    if (o.tests !== undefined && (!Array.isArray(o.tests) || !o.tests.every(str))) return `${o.id}: tests must be a list of test ids`
    if (o.max_age_ms !== undefined && !(Number.isSafeInteger(o.max_age_ms) && (o.max_age_ms as number) > 0)) return `${o.id}: max_age_ms must be a positive integer`
    if (o.kind === 'REGRESSION') {
      const r = o.regression
      if (!obj(r) || !str(r.test_id) || !str(r.baseline_revision) || !str(r.fixed_revision)) return `${o.id}: a REGRESSION obligation needs test_id, baseline_revision and fixed_revision`
      if (r.baseline_revision === r.fixed_revision) return `${o.id}: the baseline and fixed revisions must differ`
      if (!str(r.baseline_source_sha256) || !HEX64.test(r.baseline_source_sha256)) return `${o.id}: a REGRESSION obligation needs baseline_source_sha256, the digest of the baseline's source tree`
      if (r.baseline_source_sha256 === (o.binding as ExecutionBinding).source_sha256) return `${o.id}: the baseline and fixed source trees must differ`
    }
    if (o.kind === 'BENCHMARK') {
      const b = o.benchmark
      if (!obj(b) || !str(b.metric) || !str(b.workload_sha256) || !HEX64.test(b.workload_sha256) ||
        (b.direction !== 'lower_is_better' && b.direction !== 'higher_is_better') ||
        !(typeof b.threshold_pct === 'number' && b.threshold_pct >= 0) ||
        !(Number.isSafeInteger(b.min_repetitions) && (b.min_repetitions as number) >= 2) ||
        !(typeof b.max_rel_stddev_pct === 'number' && b.max_rel_stddev_pct >= 0)) {
        return `${o.id}: a BENCHMARK obligation needs metric, workload_sha256, direction, threshold_pct, min_repetitions (2 or more) and max_rel_stddev_pct`
      }
      if (!str(b.baseline_source_sha256) || !HEX64.test(b.baseline_source_sha256)) return `${o.id}: a BENCHMARK obligation needs baseline_source_sha256, the digest of the baseline's source tree`
    }
  }
  return null
}

function reviewProblem(r: Record<string, unknown>): string | null {
  if (r.schema !== EXECUTION_EVIDENCE_SCHEMA) return `unknown evidence schema ${JSON.stringify(r.schema)}`
  if (!['verified', 'invalid', 'unavailable'].includes(r.status as string)) return 'status must be verified, invalid or unavailable'
  if (r.status !== 'verified') return null
  if (!validBinding(r.binding)) return 'the receipt binding is malformed'
  if (!str(r.executed_at) || Number.isNaN(Date.parse(r.executed_at))) return 'executed_at must be an ISO 8601 time'
  if (r.outcome !== 'success' && r.outcome !== 'failure') return 'outcome must be success or failure'
  if (!obj(r.scope) || !Array.isArray(r.scope.tests) || !r.scope.tests.every(str)) return 'scope.tests must list the tests that ran'
  if (!Array.isArray(r.artifacts) || !r.artifacts.every(a => obj(a) && str(a.ref) && typeof a.sha256 === 'string' && HEX64.test(a.sha256))) return 'artifacts must each have a ref and a sha256'
  if (!obj(r.reproducibility) || !str(r.reproducibility.command)) return 'reproducibility.command is missing'
  if (r.outcome === 'success' && Array.isArray(r.failures) && r.failures.length > 0) return 'the receipt reports success and failures at once'
  if (r.failures !== undefined && (!Array.isArray(r.failures) || !r.failures.every(f => obj(f) && str(f.test_id) && (FAILURE_KINDS as readonly unknown[]).includes(f.kind)))) {
    return `each failure needs a test_id and a kind of ${FAILURE_KINDS.join(', ')}`
  }
  return null
}

const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length
const sd = (xs: number[]) => { const m = mean(xs); return Math.sqrt(xs.reduce((a, x) => a + (x - m) ** 2, 0) / (xs.length - 1)) }
const pct = (n: number) => `${Math.round(n * 10) / 10}%`

/** Issue #29: a judgment can name its cause when the outcome alone does not; see diagnose(). */
type Judgment = { outcome: ObligationOutcome; detail: string; cause?: DiagnosticCause; expected?: Record<string, unknown>; observed?: Record<string, unknown> }

function judgeBenchmark(o: ExecutionObligation, r: ExecutionEvidenceReview): Judgment {
  const spec = o.benchmark!
  const b = r.benchmark
  if (!b || !Array.isArray(b.baseline) || !Array.isArray(b.candidate) || ![...b.baseline, ...b.candidate].every(x => typeof x === 'number' && Number.isFinite(x))) {
    return { outcome: 'invalid', detail: 'the receipt has no usable baseline and candidate samples', cause: 'MALFORMED' }
  }
  if (b.candidate_source_sha256 !== o.binding.source_sha256) return { outcome: 'mismatch', detail: 'the candidate samples were not measured on the source tree under review' }
  if (b.baseline_source_sha256 !== spec.baseline_source_sha256) return { outcome: 'mismatch', detail: 'the baseline samples were not measured on the declared baseline source tree' }
  if (b.metric !== spec.metric || b.workload_sha256 !== spec.workload_sha256) {
    return { outcome: 'benchmark_inconclusive', detail: 'incomparable: the run measured another metric or workload than the obligation declares' }
  }
  if (b.baseline.length < spec.min_repetitions || b.candidate.length < spec.min_repetitions) {
    return {
      outcome: 'benchmark_inconclusive', detail: `too few repetitions: ${b.baseline.length} baseline and ${b.candidate.length} candidate, ${spec.min_repetitions} required`,
      cause: 'INSUFFICIENT_RUNS', expected: { repetitions_min: spec.min_repetitions }, observed: { baseline_repetitions: b.baseline.length, candidate_repetitions: b.candidate.length },
    }
  }
  const mb = mean(b.baseline), mc = mean(b.candidate)
  if (mb === 0) return { outcome: 'benchmark_inconclusive', detail: 'incomparable: the baseline mean is zero' }
  const noise = Math.max(sd(b.baseline) / Math.abs(mb), sd(b.candidate) / Math.abs(mc || mb)) * 100
  if (noise > spec.max_rel_stddev_pct) return { outcome: 'benchmark_inconclusive', detail: `too noisy: relative standard deviation ${pct(noise)}, at most ${pct(spec.max_rel_stddev_pct)} allowed` }
  const change = ((mc - mb) / Math.abs(mb)) * 100
  // Uncertainty model: the two sample sets are independent; Welch's t interval on the difference of the means,
  // at 95% two-sided, expressed in percent of the baseline mean and oriented so that positive is worse.
  const sign = spec.direction === 'lower_is_better' ? 1 : -1
  const vb = sd(b.baseline) ** 2 / b.baseline.length, vc = sd(b.candidate) ** 2 / b.candidate.length
  const se = Math.sqrt(vb + vc)
  const df = se === 0 ? Infinity : (vb + vc) ** 2 / ((vb ** 2) / (b.baseline.length - 1) + (vc ** 2) / (b.candidate.length - 1))
  const half = tCritical(df) * se
  const worse = sign * change
  const lower = ((sign * (mc - mb) - half) / Math.abs(mb)) * 100
  const upper = ((sign * (mc - mb) + half) / Math.abs(mb)) * 100
  if (upper <= spec.threshold_pct) {
    return { outcome: 'satisfied', detail: `${spec.metric} changed ${pct(change)}, and at 95% confidence it is at most ${pct(upper)} worse, within ${pct(spec.threshold_pct)}` }
  }
  if (lower > spec.threshold_pct) {
    return {
      outcome: 'benchmark_regression', detail: `${spec.metric} is ${pct(worse)} worse than the baseline, and at 95% confidence at least ${pct(lower)} worse, more than the ${pct(spec.threshold_pct)} allowed`,
      expected: { worse_pct_max: spec.threshold_pct }, observed: { worse_pct_lower_bound: Math.round(lower * 10) / 10 },
    }
  }
  return { outcome: 'benchmark_inconclusive', detail: `${spec.metric} changed ${pct(change)}, but the 95% interval of how much worse it is, ${pct(lower)} to ${pct(upper)}, straddles the ${pct(spec.threshold_pct)} allowed` }
}

// Two-sided 95% critical values of Student's t, df 1 to 30; beyond that the normal value. A fractional df rounds down.
const T95 = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.160, 2.145, 2.131,
  2.120, 2.110, 2.101, 2.093, 2.086, 2.080, 2.074, 2.069, 2.064, 2.060, 2.056, 2.052, 2.048, 2.045, 2.042]
const tCritical = (df: number) => { const d = Math.floor(df); return d >= 1 && d <= 30 ? T95[d - 1] : d < 1 ? T95[0] : 1.96 }

function judge(o: ExecutionObligation, r: ExecutionEvidenceReview, contractSha: string, now: number, contractMaxAge?: number): Judgment {
  if (r.status === 'unavailable') return { outcome: 'unavailable', detail: 'the verifier could not check a receipt for this obligation' }
  if (r.status === 'invalid') return { outcome: 'invalid', detail: 'the verifier found the receipt not authentic or not from this run' }
  if (r.contract_sha256 !== contractSha) {
    return { outcome: 'mismatch', detail: 'the receipt was checked against another contract', cause: 'STALE', expected: { contract_sha256: contractSha }, observed: { contract_sha256: String(r.contract_sha256) } }
  }
  for (const k of ['source_sha256', 'tests_sha256', 'config_sha256', 'parameters_sha256', 'environment_sha256'] as const) {
    if (o.binding[k] !== undefined && r.binding[k] !== o.binding[k]) {
      return { outcome: 'mismatch', detail: `${k.replace('_sha256', '')} digest differs from the one this obligation is bound to`, expected: { [k]: o.binding[k] }, observed: { [k]: String(r.binding[k] ?? '') } }
    }
  }
  if (canonicalJson(r.binding.tool) !== canonicalJson(o.binding.tool)) {
    return { outcome: 'mismatch', detail: `ran with ${r.binding.tool.name} ${r.binding.tool.version}, the obligation names ${o.binding.tool.name} ${o.binding.tool.version}` }
  }
  const age = now - Date.parse(r.executed_at)
  const maxAge = o.max_age_ms ?? contractMaxAge
  if (age < -60_000) return { outcome: 'stale', detail: 'executed_at is in the future' }
  if (maxAge !== undefined && age > maxAge) return { outcome: 'stale', detail: `the run is ${age} ms old, at most ${maxAge} ms allowed` }

  const notRun = (o.tests ?? []).filter(t => !r.scope.tests.includes(t))
  if (notRun.length) {
    return { outcome: 'failed', detail: `required tests did not run: ${notRun.join(', ')}`, cause: 'NOT_RUN', expected: { required_tests: (o.tests ?? []).length }, observed: { required_tests_not_run: notRun.length } }
  }

  if (o.kind === 'REGRESSION') {
    const spec = o.regression!
    const g = r.regression
    if (!obj(g) || !obj(g.baseline) || !obj(g.fixed)) return { outcome: 'regression_invalid', detail: 'the receipt has no baseline and fixed runs', cause: 'MALFORMED' }
    if (g.test_id !== spec.test_id) return { outcome: 'regression_invalid', detail: `the receipt ran ${String(g.test_id)}, not the declared test ${spec.test_id}` }
    if (g.baseline.revision !== spec.baseline_revision || g.fixed.revision !== spec.fixed_revision) {
      return { outcome: 'regression_invalid', detail: 'the baseline or fixed revision differs from the declared ones' }
    }
    // Each run is bound on its own. A revision name is only a label: the runs are bound to source tree digests.
    if (!validBinding(g.baseline.binding) || !validBinding(g.fixed.binding)) {
      return { outcome: 'regression_invalid', detail: 'each run needs its own execution binding with its source tree, test content and tool' }
    }
    const bb = g.baseline.binding, fb = g.fixed.binding
    if (bb.source_sha256 !== spec.baseline_source_sha256) return { outcome: 'regression_invalid', detail: 'the baseline ran on another source tree than the declared baseline' }
    if (fb.source_sha256 !== o.binding.source_sha256) return { outcome: 'regression_invalid', detail: 'the fixed run was not on the source tree under review' }
    if (bb.tests_sha256 === undefined || fb.tests_sha256 === undefined) {
      return { outcome: 'regression_invalid', detail: 'the runs do not name the test content they ran, so nothing shows the same test ran on both' }
    }
    // Only the source tree may differ between the two runs.
    for (const k of ['tests_sha256', 'config_sha256', 'parameters_sha256', 'environment_sha256'] as const) {
      if (bb[k] !== fb[k]) return { outcome: 'regression_invalid', detail: `the ${k.replace('_sha256', '')} digest differs between the baseline and fixed runs` }
      if (o.binding[k] !== undefined && bb[k] !== o.binding[k]) {
        return { outcome: 'regression_invalid', detail: `the ${k.replace('_sha256', '')} digest of the baseline run differs from the one this obligation is bound to` }
      }
    }
    if (canonicalJson(bb.tool) !== canonicalJson(fb.tool)) return { outcome: 'regression_invalid', detail: 'the tool differs between the baseline and fixed runs' }
    if (canonicalJson(bb.tool) !== canonicalJson(o.binding.tool)) return { outcome: 'regression_invalid', detail: 'the runs used another tool than the obligation names' }
    if (g.baseline.outcome !== 'failure') return { outcome: 'regression_invalid', detail: 'the test passed on the baseline, so it does not show the bug', cause: 'REGRESSION_NOT_SHOWN' }
    if (g.baseline.failure_kind !== 'assertion') {
      return { outcome: 'regression_invalid', detail: `the baseline failed by ${g.baseline.failure_kind ?? 'an unstated cause'}, not by the test's assertion`, cause: 'REGRESSION_NOT_SHOWN' }
    }
    if (g.fixed.outcome !== 'success') {
      // The fixed run states only an outcome; a cause comes only from the receipt's failures for this test.
      const own = (r.failures ?? []).filter(f => f.test_id === spec.test_id)
      return { outcome: 'failed', detail: `${spec.test_id} still fails on the fixed revision`, cause: failureCause(own) }
    }
  }

  if (r.outcome === 'failure') {
    const fs = (r.failures ?? []).map(f => `${f.test_id} (${f.kind})`)
    return { outcome: 'failed', detail: `the run failed${fs.length ? `: ${fs.join(', ')}` : ''}`, cause: failureCause(r.failures ?? []), observed: { failures: (r.failures ?? []).length } }
  }
  if (o.kind === 'BENCHMARK') return judgeBenchmark(o, r)
  return { outcome: 'satisfied', detail: 'authentic, fresh and bound to this change' }
}

const RULES: Record<Exclude<ObligationOutcome, 'satisfied'>, { rule: string; type: SealIssue['type'] }> = {
  missing: { rule: 'EX101', type: 'MISSING_EVIDENCE' },
  unavailable: { rule: 'EX101', type: 'MISSING_EVIDENCE' },
  invalid: { rule: 'EX102', type: 'FABRICATED_EVIDENCE' },
  mismatch: { rule: 'EX102', type: 'MISSING_EVIDENCE' },
  stale: { rule: 'EX102', type: 'MISSING_EVIDENCE' },
  failed: { rule: 'EX103', type: 'SPEC_MISMATCH' },
  regression_invalid: { rule: 'EX104', type: 'TEST_GAP' },
  benchmark_regression: { rule: 'EX105', type: 'SPEC_MISMATCH' },
  benchmark_inconclusive: { rule: 'EX106', type: 'TEST_GAP' },
}

/**
 * Issue #29: what the receipt's failures say about the cause. A failure the receipt does not classify
 * is EXECUTION_FAILED, which asks for review rather than a code change. A failure in the change
 * (assertion, compilation) outranks a broken runner, and an unclassified one outranks both timeout and
 * infrastructure, because then nothing shows the change is not at fault.
 */
function failureCause(failures: Array<{ kind: FailureKind }>): DiagnosticCause {
  const kinds = new Set(failures.map(f => f.kind))
  if (kinds.has('assertion')) return 'ASSERTION_FAILED'
  if (kinds.has('compilation')) return 'BUILD_FAILED'
  if (kinds.has('other') || kinds.size === 0) return 'EXECUTION_FAILED'
  if (kinds.has('timeout')) return 'TIMEOUT'
  return 'INFRASTRUCTURE_FAILURE'
}

/** The cause an outcome has when the judgment names none. */
const OUTCOME_CAUSE: Record<Exclude<ObligationOutcome, 'satisfied'>, DiagnosticCause> = {
  missing: 'NOT_RUN', unavailable: 'VERIFIER_UNAVAILABLE', invalid: 'NOT_AUTHENTIC', mismatch: 'BINDING_MISMATCH',
  stale: 'STALE', failed: 'EXECUTION_FAILED', regression_invalid: 'BINDING_MISMATCH',
  benchmark_regression: 'PERFORMANCE_REGRESSION', benchmark_inconclusive: 'INCONCLUSIVE',
}

const CAUSE_REPAIR: Partial<Record<DiagnosticCause, 'FIX_IMPLEMENTATION' | 'STRENGTHEN_TESTS' | 'RESTORE_VERIFIER' | 'PROVIDE_CONTRACT' | 'REQUEST_REVIEW'>> = {
  ASSERTION_FAILED: 'FIX_IMPLEMENTATION', BUILD_FAILED: 'FIX_IMPLEMENTATION', EXECUTION_FAILED: 'REQUEST_REVIEW',
  PERFORMANCE_REGRESSION: 'FIX_IMPLEMENTATION', REGRESSION_NOT_SHOWN: 'STRENGTHEN_TESTS',
  VERIFIER_MISSING: 'RESTORE_VERIFIER', VERIFIER_UNAVAILABLE: 'RESTORE_VERIFIER', MALFORMED: 'RESTORE_VERIFIER',
}

type ExecutionDiagnosis = {
  cause: DiagnosticCause; obligation_id?: string; contract_sha256?: string; stage?: 'CONTRACT' | 'EVIDENCE' | 'POLICY'
  /** The source tree the obligation declares, never the one a receipt reports. */
  target_sha256?: string
  expected?: Record<string, unknown>; observed?: Record<string, unknown>
}

const POLICY_CAUSES = new Set<DiagnosticCause>(['ASSERTION_FAILED', 'BUILD_FAILED', 'EXECUTION_FAILED', 'PERFORMANCE_REGRESSION', 'REGRESSION_NOT_SHOWN', 'INCONCLUSIVE', 'INSUFFICIENT_RUNS'])

function finding(rule: string, type: SealIssue['type'], mandatory: boolean, detail: string, escalateOnly = false, d?: ExecutionDiagnosis): SealIssue {
  const severity = !mandatory ? 'LOW' : escalateOnly ? 'MEDIUM' : 'HIGH'
  const f = makeIssue({
    type, severity, layer: 'L4', source: 'core', rule_id: rule, evidence: detail,
    ...(mandatory ? { required_verdict: escalateOnly ? 'ESCALATE_TO_REVIEWER' as const : 'BLOCK' as const } : {}),
    required_fix: 'Provide fresh execution evidence for this change through the trusted verifier',
  })
  if (!d) return f
  const stage = d.stage ?? (POLICY_CAUSES.has(d.cause) ? 'POLICY' : 'EVIDENCE')
  return withDiagnostics(f, [diagnostic({
    code: `SEAL_EXECUTION_${d.cause === 'MALFORMED' && stage === 'CONTRACT' ? 'CONTRACT_MALFORMED' : d.cause}`,
    rule_id: rule, stage, cause: d.cause,
    repair_kind: stage === 'CONTRACT' ? 'PROVIDE_CONTRACT' : CAUSE_REPAIR[d.cause] ?? 'RECOLLECT_EVIDENCE',
    required_verification: 'EXECUTION',
    ...(d.obligation_id !== undefined ? { obligation_id: d.obligation_id } : {}),
    ...(d.contract_sha256 !== undefined ? { contract_sha256: d.contract_sha256 } : {}),
    ...(d.target_sha256 !== undefined ? { target_sha256: d.target_sha256 } : {}),
    ...(d.expected ? { expected: d.expected } : {}),
    ...(d.observed ? { observed: d.observed } : {}),
  })])
}

/** True when a finding comes from a mandatory execution obligation and must force its verdict. */
export function isMandatoryExecutionFinding(f: SealIssue): boolean {
  return /^EX10[1-6]$/.test(f.rule_id ?? '') && f.required_verdict !== undefined && f.severity !== 'LOW'
}

/** Strict mode: binds the verifier's reviews to the trusted contract and turns problems into findings. */
export async function evaluateExecutionEvidence(
  input: SealInput,
  options: ExecutionEvidenceOptions = {},
): Promise<{ issues: SealIssue[]; report: ExecutionEvidenceReport | null }> {
  const cfg = options.executionEvidence
  if (!cfg) {
    const hasLogs = [input.evidence?.test_log, input.evidence?.build_log].some(v => typeof v === 'string' && v.trim() !== '')
    return { issues: [], report: hasLogs ? { mode: 'heuristic', verified: false, note: HEURISTIC_NOTE } : null }
  }
  const problem = contractProblem(cfg.contract)
  if (problem) {
    return { issues: [finding('EX101', 'MISSING_EVIDENCE', true, `execution contract unusable: ${problem}`, false, { cause: 'MALFORMED', stage: 'CONTRACT' })], report: null }
  }
  const contract = cfg.contract
  const contractSha = executionContractDigest(contract)
  const now = (cfg.now ?? Date.now)()
  const results: ObligationResult[] = []
  const issues: SealIssue[] = []
  const base = (o: ExecutionObligation) => ({ id: o.id, kind: o.kind, mandatory: o.mandatory, ...(o.criterion_id ? { criterion_id: o.criterion_id } : {}) })
  const allMissing = (detail: string, cause: DiagnosticCause) => {
    for (const o of contract.obligations) {
      results.push({ ...base(o), outcome: 'unavailable', detail, artifacts: [] })
      issues.push(finding('EX101', 'MISSING_EVIDENCE', o.mandatory, `${o.id}: ${detail}`, false, { cause, obligation_id: o.id, contract_sha256: contractSha, target_sha256: o.binding.source_sha256 }))
    }
  }
  const report = (ignored: string[] = []): ExecutionEvidenceReport => ({
    mode: 'strict',
    verified: results.every(r => !r.mandatory || r.outcome === 'satisfied'),
    contract_id: contract.contract_id, contract_sha256: contractSha, obligations: results, ignored_reviews: ignored,
  })

  if (typeof cfg.verifier !== 'function') { allMissing('no trusted verifier was supplied', 'VERIFIER_MISSING'); return { issues, report: report() } }
  let raw: readonly unknown[]
  const timeout = cfg.timeout_ms ?? 30_000
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    raw = await Promise.race([
      Promise.resolve().then(() => cfg.verifier(Object.freeze(structuredClone(input)), Object.freeze(structuredClone(contract)), contractSha)),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`timed out after ${timeout} ms`)), timeout) }),
    ])
  } catch (error) {
    allMissing(`the verifier failed: ${String(error instanceof Error ? error.message : error).slice(0, 300)}`, 'VERIFIER_UNAVAILABLE')
    return { issues, report: report() }
  } finally {
    clearTimeout(timer)
  }
  if (!Array.isArray(raw)) { allMissing('the verifier did not return a list of reviews', 'MALFORMED'); return { issues, report: report() } }

  const byId = new Map<string, Record<string, unknown>[]>()
  const ignored: string[] = []
  for (const r of raw) {
    if (!obj(r) || !str(r.obligation_id)) { ignored.push('(a review without an obligation_id)'); continue }
    if (!contract.obligations.some(o => o.id === r.obligation_id)) { ignored.push(r.obligation_id); continue }
    byId.set(r.obligation_id, [...(byId.get(r.obligation_id) ?? []), r])
  }

  for (const o of contract.obligations) {
    const rs = byId.get(o.id) ?? []
    let j: Judgment
    let review: ExecutionEvidenceReview | undefined
    if (rs.length === 0) j = { outcome: 'missing', detail: 'no review for this obligation' }
    else if (rs.length > 1) j = { outcome: 'missing', detail: 'the verifier returned more than one review for this obligation', cause: 'MALFORMED' }
    else {
      const p = reviewProblem(rs[0])
      if (p) j = { outcome: 'unavailable', detail: p, cause: 'MALFORMED' }
      else { review = rs[0] as unknown as ExecutionEvidenceReview; j = judge(o, review, contractSha, now, contract.max_age_ms) }
    }
    const { outcome, detail } = j
    const verified = review?.status === 'verified'
    results.push({
      ...base(o), outcome, detail,
      artifacts: verified ? [...review!.artifacts].sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0)) : [],
      ...(verified ? { reproducibility: review!.reproducibility } : {}),
    })
    if (outcome !== 'satisfied') {
      const { rule, type } = RULES[outcome]
      issues.push(finding(rule, type, o.mandatory, `${o.id} (${o.kind}${o.criterion_id ? `, ${o.criterion_id}` : ''}): ${detail}`, outcome === 'benchmark_inconclusive', {
        cause: j.cause ?? OUTCOME_CAUSE[outcome], obligation_id: o.id, contract_sha256: contractSha, target_sha256: o.binding.source_sha256,
        ...(j.expected ? { expected: j.expected } : {}), ...(j.observed ? { observed: j.observed } : {}),
      }))
    }
  }
  return { issues, report: report(ignored) }
}
