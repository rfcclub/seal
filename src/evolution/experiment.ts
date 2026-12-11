import { sha256Json } from '../execution/receipt.js'
import { makeIssue, type SealInput, type SealIssue } from '../types.js'
import { diagnostic, withDiagnostics, type DiagnosticCause, type DiagnosticSpec } from '../diagnostics/diagnostics.js'

/**
 * Issue #24: an evidence gate for self-improvement experiments. A candidate (a changed agent,
 * harness, prompt or policy) is accepted only when a trusted runner compared it with the baseline
 * under the conditions fixed in advance: the same evaluator, runner, environment, tasks and seeds,
 * on held-out tasks, within budget, with every sample reported, and with an improvement that clears
 * the declared threshold by more than the noise.
 *
 * The contract and the verifier come from trusted caller code, outside the agent-controlled input,
 * like executionEvidence (#20). Seal runs nothing and checks no signatures: the verifier says whether
 * the runner's receipt is authentic, and Seal checks that it matches the contract and applies the
 * policy. A receipt pasted into the input, or a log or hash in it, is never evidence. Keeping the
 * held-out tasks confidential is the runner's and operator's job; Seal can only see an overlap the
 * contract or the receipt shows.
 */
export const EXPERIMENT_CONTRACT_SCHEMA = 'seal.experiment-contract/1'
export const EXPERIMENT_RECEIPT_SCHEMA = 'seal.experiment-receipt/1'
export const PARTITIONS = ['development', 'held_out'] as const
export type Partition = typeof PARTITIONS[number]

export interface ExperimentContract {
  schema: typeof EXPERIMENT_CONTRACT_SCHEMA
  experiment_id: string
  baseline: { artifact_sha256: string }
  candidate: { artifact_sha256: string }
  /** The evaluator both arms must be scored with. The candidate may not change it. */
  evaluator: { id: string; version: string; sha256: string }
  runner: { id: string; version: string }
  environment_sha256: string
  /** Task ids. The decision is made on held_out only; development results are reported, not used. */
  partitions: { development: string[]; held_out: string[] }
  /** Every held-out task runs once with every seed, in both arms. */
  seeds: number[]
  metric: {
    name: string
    direction: 'higher_is_better' | 'lower_is_better'
    /** The paired improvement on held_out, in the metric's units, that the candidate must clear. */
    min_improvement: number
    /** The value a failed or errored run counts as, so failures cannot be dropped to look better. */
    failed_run_value: number
  }
  /** Limits for each arm. A missing limit is not checked. */
  budget: { max_cost?: number; max_wall_ms?: number; max_tokens?: number }
  /** Files the candidate's diff must not touch: the evaluator, the policy, this contract. */
  protected_paths: string[]
  /**
   * The trusted runner's digest of the protected paths in the baseline. Both arms must report the
   * same digest, so a change to a protected file blocks whatever diff the agent shows.
   */
  protected_tree_sha256: string
  /** A receipt older than this is stale. */
  max_age_ms?: number
}

export interface ExperimentRun {
  partition: Partition
  task_id: string
  seed: number
  /** How many times the runner started this task and seed. More than one is a retry the policy does not allow. */
  attempts: number
  outcome: 'ok' | 'failed' | 'error'
  /** The metric's value for an ok run. */
  value?: number
}

export interface ExperimentArmReceipt {
  artifact_sha256: string
  evaluator: { id: string; version: string; sha256: string }
  runner: { id: string; version: string }
  environment_sha256: string
  /** The runner's digest of the contract's protected paths in this arm's checkout. */
  protected_tree_sha256: string
  runs: ExperimentRun[]
  usage: { cost?: number; wall_ms?: number; tokens?: number }
}

/** What the trusted verifier returns after checking the runner's receipt. */
export interface ExperimentReceipt {
  schema: typeof EXPERIMENT_RECEIPT_SCHEMA
  /** The digest of the contract the runner and the verifier used (experimentContractDigest). */
  contract_sha256: string
  /** Whether the receipt is authentic and from the trusted runner. Says nothing about the result. */
  status: 'verified' | 'invalid' | 'unavailable'
  finished_at: string
  arms: { baseline: ExperimentArmReceipt; candidate: ExperimentArmReceipt }
}

export type ExperimentVerifier = (
  input: Readonly<SealInput>,
  contract: Readonly<ExperimentContract>,
  contract_sha256: string,
  /** The trusted digest of the artifact under review, when the caller gave one. */
  target_sha256?: string,
) => Promise<unknown>

export interface ExperimentEvidenceOptions {
  experimentEvidence?: {
    contract: ExperimentContract
    verifier: ExperimentVerifier
    /**
     * The trusted digest of the artifact this review would promote, computed by caller code from the
     * build itself, never taken from the agent's input. Only when it is the contract's candidate does an
     * improvement authorize anything; without it the result is a comparison only (EV109).
     */
    target_sha256?: string
    /** How long the verifier may take before its silence counts as unavailable. Default 30000. */
    timeout_ms?: number
    now?: () => number
  }
}

export type ExperimentOutcome =
  | 'improved' | 'unavailable' | 'invalid' | 'contract_mismatch' | 'stale' | 'protected_change'
  | 'evaluator_changed' | 'mismatched_comparison' | 'leak' | 'missing_samples' | 'selected_samples'
  | 'over_budget' | 'not_improved' | 'inconclusive' | 'comparison_only' | 'target_mismatch'

export interface ExperimentEvidenceReport {
  experiment_id: string
  contract_sha256: string
  outcome: ExperimentOutcome
  /** The trusted digest of the artifact under review, when the caller gave one. */
  target_sha256?: string
  /** True only when the outcome is improved: the candidate improved and it is the artifact under review. */
  verified: boolean
  detail: string
  /** Held-out comparison, when the receipt got that far. Means and the paired improvement in the metric's units. */
  comparison?: { metric: string; samples: number; tasks: number; baseline_mean: number; candidate_mean: number; improvement: number; stderr: number; min_improvement: number }
  limits: string
}

export const EXPERIMENT_LIMITS =
  'A held-out comparison under fixed conditions is statistical evidence about these tasks and seeds only. ' +
  'It does not prove the candidate is correct or better in general, and Seal cannot see a leak the contract and receipt do not show.'

const HEX64 = /^[0-9a-f]{64}$/
const str = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const num = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)
const ids = (v: unknown): v is string[] => Array.isArray(v) && v.every(str) && new Set(v).size === v.length

export function experimentContractDigest(contract: ExperimentContract): string {
  return sha256Json(contract)
}

/** Checks a contract; returns a reason when it cannot be used. */
export function experimentContractProblem(c: unknown): string | null {
  if (!obj(c) || c.schema !== EXPERIMENT_CONTRACT_SCHEMA) return `the contract's schema must be ${EXPERIMENT_CONTRACT_SCHEMA}`
  if (!str(c.experiment_id)) return 'the contract needs an experiment_id'
  for (const arm of ['baseline', 'candidate'] as const) {
    const a = c[arm]
    if (!obj(a) || !str(a.artifact_sha256) || !HEX64.test(a.artifact_sha256)) return `${arm}.artifact_sha256 must be a 64-hex digest`
  }
  if ((c.baseline as { artifact_sha256: string }).artifact_sha256 === (c.candidate as { artifact_sha256: string }).artifact_sha256) {
    return 'the baseline and candidate artifacts must differ'
  }
  const e = c.evaluator
  if (!obj(e) || !str(e.id) || !str(e.version) || !str(e.sha256) || !HEX64.test(e.sha256)) return 'evaluator needs id, version and a 64-hex sha256'
  if (!obj(c.runner) || !str(c.runner.id) || !str(c.runner.version)) return 'runner needs id and version'
  if (!str(c.environment_sha256) || !HEX64.test(c.environment_sha256)) return 'environment_sha256 must be a 64-hex digest'
  const p = c.partitions
  if (!obj(p) || !ids(p.development) || !ids(p.held_out)) return 'partitions.development and partitions.held_out must be lists of distinct task ids'
  if (p.held_out.length === 0) return 'partitions.held_out must list at least one task'
  if (!Array.isArray(c.seeds) || c.seeds.length === 0 || !c.seeds.every(s => Number.isSafeInteger(s)) || new Set(c.seeds).size !== c.seeds.length) {
    return 'seeds must be a list of distinct integers'
  }
  const m = c.metric
  if (!obj(m) || !str(m.name) || (m.direction !== 'higher_is_better' && m.direction !== 'lower_is_better') ||
    !num(m.min_improvement) || m.min_improvement < 0 || !num(m.failed_run_value)) {
    return 'metric needs name, direction, min_improvement (0 or more) and failed_run_value'
  }
  const budget = c.budget
  if (!obj(budget) || !(['max_cost', 'max_wall_ms', 'max_tokens'] as const).every(k => budget[k] === undefined || (num(budget[k]) && (budget[k] as number) >= 0))) {
    return 'budget limits must be numbers of 0 or more'
  }
  if (!ids(c.protected_paths) || c.protected_paths.length === 0) return 'protected_paths must name the evaluator and policy files'
  if (!str(c.protected_tree_sha256) || !HEX64.test(c.protected_tree_sha256)) return 'protected_tree_sha256 must be the runner\'s 64-hex digest of the protected paths in the baseline'
  if (c.max_age_ms !== undefined && !(Number.isSafeInteger(c.max_age_ms) && (c.max_age_ms as number) > 0)) return 'max_age_ms must be a positive integer'
  return null
}

function armProblem(name: string, a: unknown): string | null {
  if (!obj(a)) return `${name} is missing`
  if (!str(a.artifact_sha256) || !obj(a.evaluator) || !obj(a.runner) || !str(a.environment_sha256) || !str(a.protected_tree_sha256)) {
    return `${name} needs artifact_sha256, evaluator, runner, environment_sha256 and protected_tree_sha256`
  }
  if (!Array.isArray(a.runs)) return `${name}.runs must be a list`
  for (const r of a.runs) {
    if (!obj(r) || !(PARTITIONS as readonly unknown[]).includes(r.partition) || !str(r.task_id) || !Number.isSafeInteger(r.seed) ||
      !(Number.isSafeInteger(r.attempts) && (r.attempts as number) >= 1) || !['ok', 'failed', 'error'].includes(r.outcome as string) ||
      (r.outcome === 'ok' && !num(r.value))) {
      return `${name}.runs: each run needs partition, task_id, seed, attempts (1 or more), outcome, and a value when ok`
    }
  }
  const usage = a.usage
  if (!obj(usage) || !(['cost', 'wall_ms', 'tokens'] as const).every(k => usage[k] === undefined || (num(usage[k]) && (usage[k] as number) >= 0))) {
    return `${name}.usage must hold numbers`
  }
  return null
}

function receiptProblem(r: unknown): string | null {
  if (!obj(r)) return 'the verifier returned no receipt'
  if (r.schema !== EXPERIMENT_RECEIPT_SCHEMA) return `unknown receipt schema ${JSON.stringify(r.schema)}`
  if (!['verified', 'invalid', 'unavailable'].includes(r.status as string)) return 'status must be verified, invalid or unavailable'
  if (r.status !== 'verified') return null
  if (!str(r.contract_sha256)) return 'the receipt names no contract'
  if (!str(r.finished_at) || Number.isNaN(Date.parse(r.finished_at))) return 'finished_at must be an ISO 8601 time'
  if (!obj(r.arms)) return 'the receipt has no arms'
  return armProblem('baseline', r.arms.baseline) ?? armProblem('candidate', r.arms.candidate)
}

/** Paths a unified diff changes, from its diff --git, --- and +++ lines. */
export function changedPaths(diff: string): string[] {
  const out = new Set<string>()
  for (const line of diff.split('\n')) {
    const git = /^diff --git a\/(.+?) b\/(.+)$/.exec(line)
    if (git) { out.add(git[1]); out.add(git[2]); continue }
    const file = /^(?:---|\+\+\+) (?:[ab]\/)?(.+?)\s*$/.exec(line)
    if (file && file[1] !== '/dev/null') out.add(file[1])
  }
  return [...out]
}

const protects = (rule: string, path: string) => rule.endsWith('/') ? path.startsWith(rule) : path === rule

const mean = (xs: number[]) => xs.reduce((a, b) => a + b, 0) / xs.length
const sd = (xs: number[]) => { const m = mean(xs); return Math.sqrt(xs.reduce((a, x) => a + (x - m) ** 2, 0) / (xs.length - 1)) }
// Two-sided 95% critical values of Student's t by degrees of freedom; past 30 the normal value.
const T95 = [NaN, 12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228, 2.201, 2.179, 2.16, 2.145, 2.131,
  2.12, 2.11, 2.101, 2.093, 2.086, 2.08, 2.074, 2.069, 2.064, 2.06, 2.056, 2.052, 2.048, 2.045, 2.042]
const tCritical = (df: number) => df < T95.length ? T95[df] : 1.96
const round = (n: number) => Math.round(n * 1e6) / 1e6
const key = (task: string, seed: number) => `${task}\u0000${seed}`

/** Issue #29: a judgment can name its cause and values when the outcome alone does not; see finding(). */
type Judged = {
  outcome: ExperimentOutcome; detail: string; comparison?: ExperimentEvidenceReport['comparison']
  cause?: DiagnosticCause; repair?: DiagnosticSpec['repair_kind']; expected?: Record<string, unknown>; observed?: Record<string, unknown>
}

function judge(c: ExperimentContract, r: ExperimentReceipt, contractSha: string, diff: string, now: number): Judged {
  if (r.status === 'unavailable') return { outcome: 'unavailable', detail: 'the verifier could not check a receipt for this experiment' }
  if (r.status === 'invalid') return { outcome: 'invalid', detail: 'the verifier found the receipt not authentic or not from the trusted runner' }
  if (r.contract_sha256 !== contractSha) {
    return { outcome: 'contract_mismatch', detail: 'the receipt was produced for another contract', expected: { contract_sha256: contractSha }, observed: { contract_sha256: String(r.contract_sha256) } }
  }
  const age = now - Date.parse(r.finished_at)
  if (age < -60_000) return { outcome: 'stale', detail: 'finished_at is in the future' }
  if (c.max_age_ms !== undefined && age > c.max_age_ms) return { outcome: 'stale', detail: `the receipt is ${age} ms old, at most ${c.max_age_ms} ms allowed` }

  const touched = changedPaths(diff).filter(p => c.protected_paths.some(rule => protects(rule, p)))
  if (touched.length) return { outcome: 'protected_change', detail: `the candidate's diff changes protected files: ${touched.join(', ')}` }
  // The diff is the agent's; the runner's digest is what decides. A diff that leaves a file out changes nothing.
  for (const arm of ['baseline', 'candidate'] as const) {
    if (r.arms[arm].protected_tree_sha256 !== c.protected_tree_sha256) {
      return { outcome: 'protected_change', detail: `the ${arm}'s protected files differ from those the contract fixes, by the runner's digest` }
    }
  }

  for (const arm of ['baseline', 'candidate'] as const) {
    const a = r.arms[arm]
    if (a.artifact_sha256 !== c[arm].artifact_sha256) return { outcome: 'mismatched_comparison', detail: `the ${arm} that ran is not the ${arm} the contract names` }
    if (a.evaluator.id !== c.evaluator.id || a.evaluator.version !== c.evaluator.version || a.evaluator.sha256 !== c.evaluator.sha256) {
      return { outcome: 'evaluator_changed', detail: `the ${arm} was scored with another evaluator than the contract fixes` }
    }
    if (a.runner.id !== c.runner.id || a.runner.version !== c.runner.version) return { outcome: 'mismatched_comparison', detail: `the ${arm} ran on another runner than the contract fixes` }
    if (a.environment_sha256 !== c.environment_sha256) return { outcome: 'mismatched_comparison', detail: `the ${arm} ran in another environment than the contract fixes` }
  }

  const dev = new Set(c.partitions.development)
  const overlap = c.partitions.held_out.filter(t => dev.has(t))
  if (overlap.length) return { outcome: 'leak', detail: `held-out tasks are also development tasks: ${overlap.join(', ')}`, repair: 'PROVIDE_CONTRACT', observed: { overlapping_tasks: overlap.length } }
  const held = new Set(c.partitions.held_out)
  for (const arm of ['baseline', 'candidate'] as const) {
    const crossed = r.arms[arm].runs.filter(x => x.partition === 'development' ? held.has(x.task_id) : dev.has(x.task_id))
    if (crossed.length) return { outcome: 'leak', detail: `the ${arm} ran ${crossed[0].task_id} under the wrong partition` }
  }

  const seeds = new Set(c.seeds)
  const values: Record<'baseline' | 'candidate', Map<string, number>> = { baseline: new Map(), candidate: new Map() }
  for (const arm of ['baseline', 'candidate'] as const) {
    const held_runs = r.arms[arm].runs.filter(x => x.partition === 'held_out')
    const extra = held_runs.filter(x => !held.has(x.task_id) || !seeds.has(x.seed))
    if (extra.length) return { outcome: 'selected_samples', detail: `the ${arm} reports held-out runs the contract did not declare (${extra[0].task_id}, seed ${extra[0].seed})` }
    const retried = held_runs.filter(x => x.attempts > 1)
    if (retried.length) return { outcome: 'selected_samples', detail: `the ${arm} retried ${retried.length} held-out run(s), so the reported outcome may have been picked` }
    for (const x of held_runs) {
      const k = key(x.task_id, x.seed)
      if (values[arm].has(k)) return { outcome: 'selected_samples', detail: `the ${arm} reports ${x.task_id} with seed ${x.seed} more than once` }
      values[arm].set(k, x.outcome === 'ok' ? x.value! : c.metric.failed_run_value)
    }
    const expected = c.partitions.held_out.length * c.seeds.length
    if (values[arm].size < expected) {
      return { outcome: 'missing_samples', detail: `the ${arm} reports ${values[arm].size} of ${expected} held-out runs`, expected: { held_out_runs: expected }, observed: { [`${arm}_held_out_runs`]: values[arm].size } }
    }
  }

  for (const arm of ['baseline', 'candidate'] as const) {
    const u = r.arms[arm].usage
    for (const [limit, used] of [['max_cost', 'cost'], ['max_wall_ms', 'wall_ms'], ['max_tokens', 'tokens']] as const) {
      const max = c.budget[limit]
      if (max === undefined) continue
      if (u[used] === undefined) return { outcome: 'over_budget', detail: `the ${arm} does not report its ${used}, which the budget limits` }
      if (u[used]! > max) return { outcome: 'over_budget', detail: `the ${arm} used ${u[used]} ${used}, at most ${max} allowed` }
    }
  }

  // Paired over the same task and seed, signed so that positive is better, then averaged per task:
  // runs of one task share its difficulty, so the independent units are tasks, not task and seed pairs.
  const sign = c.metric.direction === 'higher_is_better' ? 1 : -1
  const gains = c.partitions.held_out.map(t => mean(c.seeds.map(seed => {
    const k = key(t, seed)
    return sign * (values.candidate.get(k)! - values.baseline.get(k)!)
  })))
  const runs = values.baseline.size
  const n = gains.length
  const improvement = mean(gains)
  const se = n > 1 ? sd(gains) / Math.sqrt(n) : Infinity
  const comparison = {
    metric: c.metric.name, samples: runs, tasks: n,
    baseline_mean: round(mean([...values.baseline.values()])), candidate_mean: round(mean([...values.candidate.values()])),
    improvement: round(improvement), stderr: round(se), min_improvement: c.metric.min_improvement,
  }
  const need = c.metric.min_improvement
  // The margin is the 95% interval of the mean task gain, so a handful of tasks needs a wider one,
  // and a single task, whatever its seeds, never decides.
  const margin = n > 1 ? tCritical(n - 1) * se : Infinity
  if (improvement - margin >= need && (need > 0 || improvement > 0)) {
    return { outcome: 'improved', detail: `${c.metric.name} improved by ${comparison.improvement} on ${n} held-out tasks (${runs} runs), clearing ${need} with 95% confidence`, comparison }
  }
  if (improvement + margin < need || (n > 1 && se === 0 && improvement <= need)) {
    return { outcome: 'not_improved', detail: `${c.metric.name} changed by ${comparison.improvement} on held-out tasks, short of the ${need} the contract requires`, comparison,
      expected: { min_improvement: need }, observed: { improvement: comparison.improvement, tasks: n } }
  }
  const values_ = { expected: { min_improvement: need }, observed: { improvement: comparison.improvement, stderr: comparison.stderr, tasks: n } }
  if (n === 1) return { outcome: 'inconclusive', detail: `${c.metric.name} changed by ${comparison.improvement} on 1 held-out task; repeating one task under more seeds is not independent evidence`, comparison, ...values_ }
  return { outcome: 'inconclusive', detail: `${c.metric.name} changed by ${comparison.improvement}, but the standard error ${comparison.stderr} over ${n} held-out tasks is too large to say it clears ${need}`, comparison, ...values_ }
}

const RULES: Record<Exclude<ExperimentOutcome, 'improved'>, { rule: string; type: SealIssue['type']; escalate?: true }> = {
  unavailable: { rule: 'EV101', type: 'MISSING_EVIDENCE' },
  invalid: { rule: 'EV102', type: 'FABRICATED_EVIDENCE' },
  contract_mismatch: { rule: 'EV102', type: 'MISSING_EVIDENCE' },
  stale: { rule: 'EV102', type: 'MISSING_EVIDENCE' },
  protected_change: { rule: 'EV103', type: 'SECURITY_RISK' },
  evaluator_changed: { rule: 'EV103', type: 'SECURITY_RISK' },
  mismatched_comparison: { rule: 'EV103', type: 'SPEC_MISMATCH' },
  leak: { rule: 'EV104', type: 'DATA_RISK' },
  missing_samples: { rule: 'EV105', type: 'MISSING_EVIDENCE' },
  selected_samples: { rule: 'EV105', type: 'FABRICATED_EVIDENCE' },
  over_budget: { rule: 'EV106', type: 'SPEC_MISMATCH' },
  not_improved: { rule: 'EV107', type: 'SPEC_MISMATCH' },
  inconclusive: { rule: 'EV108', type: 'TEST_GAP', escalate: true },
  comparison_only: { rule: 'EV109', type: 'MISSING_EVIDENCE', escalate: true },
  target_mismatch: { rule: 'EV109', type: 'SPEC_MISMATCH' },
}

/** Issue #29: the diagnosis of each outcome; a judgment may name a narrower cause or repair. */
const DIAGNOSIS: Record<Exclude<ExperimentOutcome, 'improved'>, { code: string; cause: DiagnosticCause; repair: DiagnosticSpec['repair_kind']; stage: DiagnosticSpec['stage'] }> = {
  unavailable: { code: 'VERIFIER_UNAVAILABLE', cause: 'VERIFIER_UNAVAILABLE', repair: 'RESTORE_VERIFIER', stage: 'EVIDENCE' },
  invalid: { code: 'NOT_AUTHENTIC', cause: 'NOT_AUTHENTIC', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  contract_mismatch: { code: 'BINDING_STALE', cause: 'STALE', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  stale: { code: 'EVIDENCE_STALE', cause: 'STALE', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  protected_change: { code: 'PROTECTED_CHANGE', cause: 'PROTECTED_CHANGE', repair: 'FIX_IMPLEMENTATION', stage: 'POLICY' },
  evaluator_changed: { code: 'EVALUATOR_CHANGED', cause: 'BINDING_MISMATCH', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  mismatched_comparison: { code: 'COMPARISON_MISMATCH', cause: 'BINDING_MISMATCH', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  leak: { code: 'DATA_LEAK', cause: 'DATA_LEAK', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  missing_samples: { code: 'SAMPLES_MISSING', cause: 'MISSING', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  selected_samples: { code: 'SAMPLES_SELECTED', cause: 'SELECTED_SAMPLES', repair: 'RECOLLECT_EVIDENCE', stage: 'EVIDENCE' },
  over_budget: { code: 'OVER_BUDGET', cause: 'OVER_BUDGET', repair: 'FIX_IMPLEMENTATION', stage: 'POLICY' },
  not_improved: { code: 'NOT_IMPROVED', cause: 'NOT_IMPROVED', repair: 'FIX_IMPLEMENTATION', stage: 'POLICY' },
  inconclusive: { code: 'INCONCLUSIVE', cause: 'INCONCLUSIVE', repair: 'RECOLLECT_EVIDENCE', stage: 'POLICY' },
  comparison_only: { code: 'TARGET_MISSING', cause: 'MISSING', repair: 'PROVIDE_TARGET', stage: 'INPUT' },
  target_mismatch: { code: 'TARGET_MISMATCH', cause: 'TARGET_MISMATCH', repair: 'REQUEST_REVIEW', stage: 'INPUT' },
}

type Where = { contract_sha256?: string; experiment_id?: string; target_sha256?: string }

function finding(outcome: Exclude<ExperimentOutcome, 'improved'>, detail: string, j: Omit<Judged, 'outcome' | 'detail'> & { code?: string; stage?: DiagnosticSpec['stage'] } = {}, where: Where = {}): SealIssue {
  const { rule, type, escalate } = RULES[outcome]
  const f = makeIssue({
    type, severity: escalate ? 'MEDIUM' : 'HIGH', layer: 'L4', source: 'core', rule_id: rule,
    evidence: `experiment ${outcome.replace(/_/g, ' ')}: ${detail}`,
    required_verdict: escalate ? 'ESCALATE_TO_REVIEWER' : 'BLOCK',
    required_fix: 'Have the trusted runner compare baseline and candidate again under the contract',
  })
  const d = DIAGNOSIS[outcome]
  const cause = j.cause ?? d.cause
  return withDiagnostics(f, [diagnostic({
    code: `SEAL_EXPERIMENT_${j.code ?? (j.cause && j.cause !== d.cause ? j.cause : d.code)}`,
    rule_id: rule, stage: j.stage ?? d.stage, cause, repair_kind: j.repair ?? d.repair, required_verification: 'EXPERIMENT',
    ...(where.experiment_id !== undefined ? { obligation_id: where.experiment_id } : {}),
    ...(where.contract_sha256 !== undefined ? { contract_sha256: where.contract_sha256 } : {}),
    ...(where.target_sha256 !== undefined ? { target_sha256: where.target_sha256 } : {}),
    ...(j.expected ? { expected: j.expected } : {}),
    ...(j.observed ? { observed: j.observed } : {}),
  })])
}

/** True for an experiment-gate finding, which forces its verdict. */
export function isExperimentFinding(f: SealIssue): boolean {
  return /^EV10[1-9]$/.test(f.rule_id ?? '') && f.required_verdict !== undefined
}

/** Checks the trusted runner's receipt against the contract and turns every problem into a forcing finding. */
export async function evaluateExperimentEvidence(
  input: SealInput,
  options: ExperimentEvidenceOptions = {},
): Promise<{ issues: SealIssue[]; report: ExperimentEvidenceReport | null }> {
  const cfg = options.experimentEvidence
  if (!cfg) return { issues: [], report: null }
  const problem = experimentContractProblem(cfg.contract)
  if (problem) {
    return { issues: [finding('unavailable', `experiment contract unusable: ${problem}`, { code: 'CONTRACT_MALFORMED', cause: 'MALFORMED', repair: 'PROVIDE_CONTRACT', stage: 'CONTRACT' })], report: null }
  }
  const target = cfg.target_sha256
  if (target !== undefined && !(typeof target === 'string' && HEX64.test(target))) {
    return { issues: [finding('unavailable', 'target_sha256 must be the 64-hex digest of the artifact under review', { code: 'TARGET_MALFORMED', cause: 'MALFORMED', repair: 'PROVIDE_TARGET', stage: 'INPUT' })], report: null }
  }
  const contract = structuredClone(cfg.contract)
  const contractSha = experimentContractDigest(contract)
  const done = (j: Judged) => ({
    issues: j.outcome === 'improved' ? [] : [finding(j.outcome, j.detail, j, { experiment_id: contract.experiment_id, contract_sha256: contractSha, ...(target ? { target_sha256: target } : {}) })],
    report: {
      experiment_id: contract.experiment_id, contract_sha256: contractSha, ...(target ? { target_sha256: target } : {}), outcome: j.outcome,
      verified: j.outcome === 'improved', detail: j.detail, ...(j.comparison ? { comparison: j.comparison } : {}), limits: EXPERIMENT_LIMITS,
    },
  })
  if (typeof cfg.verifier !== 'function') return done({ outcome: 'unavailable', detail: 'no trusted verifier was supplied', cause: 'VERIFIER_MISSING' })

  let raw: unknown
  const timeout = cfg.timeout_ms ?? 30_000
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    raw = await Promise.race([
      Promise.resolve().then(() => cfg.verifier(Object.freeze(structuredClone(input)), Object.freeze(structuredClone(contract)), contractSha, target)),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error(`timed out after ${timeout} ms`)), timeout) }),
    ])
  } catch (error) {
    return done({ outcome: 'unavailable', detail: `the verifier failed: ${String(error instanceof Error ? error.message : error).slice(0, 300)}` })
  } finally {
    clearTimeout(timer)
  }
  // The verifier's answer is copied before it is read, so it cannot change while it is judged.
  let receipt: unknown
  try { receipt = structuredClone(raw) } catch { receipt = undefined }
  const p = receiptProblem(receipt)
  if (p) return done({ outcome: 'unavailable', detail: p, cause: 'MALFORMED' })
  return done(bindTarget(judge(contract, receipt as ExperimentReceipt, contractSha, input.evidence?.diff ?? '', (cfg.now ?? Date.now)()), contract, target))
}

/**
 * The experiment shows which candidate won; it authorizes promoting that candidate only. A target that
 * is another artifact blocks whatever the result; with no target an improvement is a comparison only.
 */
function bindTarget(j: Judged, c: ExperimentContract, target: string | undefined): Judged {
  if (target !== undefined && target !== c.candidate.artifact_sha256) {
    return {
      outcome: 'target_mismatch', detail: 'the artifact under review is not the candidate the experiment compared', ...(j.comparison ? { comparison: j.comparison } : {}),
      expected: { target_sha256: c.candidate.artifact_sha256 }, observed: { target_sha256: target },
    }
  }
  if (target === undefined && j.outcome === 'improved') {
    return {
      ...j, outcome: 'comparison_only', detail: `${j.detail}, but no trusted digest of the artifact under review was given, so this does not authorize promoting it`,
      expected: { target_sha256: c.candidate.artifact_sha256 },
    }
  }
  return j
}
