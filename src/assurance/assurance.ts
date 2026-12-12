import type { PropertyReview, PropertyResult } from '../property/policy.js'
import type { ExecutionEvidenceContract, ExecutionEvidenceReport, ObligationOutcome } from '../execution-evidence/contract.js'
import type { ExperimentEvidenceReport, ExperimentOutcome } from '../evolution/experiment.js'
import type { SemanticReport, ObligationCandidate } from '../semantic/obligations.js'
import type { SpecCriterionResult } from '../detectors/spec-coverage-validator.js'

/**
 * Issue #22: what a verdict rests on. Each check says whether it ran, how, who vouches for the
 * result and how strong that is, so a PASS backed only by text the producer wrote reads differently
 * from a PASS backed by trusted execution. The report is additive: it never changes the verdict,
 * the trust_score or whether the LLM reviewer runs.
 */
export const ASSURANCE_SCHEMA_VERSION = '1'

export const ASSURANCE_FAMILIES = [
  'PROPERTY', 'EXECUTION', 'EXPERIMENT', 'SEMANTIC_OBLIGATION', 'SEMANTIC_PROPOSAL', 'SPEC_CRITERION', 'LOG', 'LLM_REVIEW',
] as const
export type AssuranceFamily = typeof ASSURANCE_FAMILIES[number]

/** RAN: the check was carried out. UNRESOLVED: it is open and nothing has settled it yet. */
export type CheckStatus = 'RAN' | 'NOT_RUN' | 'SKIPPED' | 'UNAVAILABLE' | 'UNRESOLVED'
export type CheckMethod = 'HEURISTIC' | 'EXECUTION' | 'HUMAN' | 'LLM_ADVISORY'
/**
 * CLAIMED: only someone's word for it (a pasted log, a model, a receipt that failed its check).
 * OBSERVED: real evidence that does not hold for this review (stale, bound to something else).
 * VERIFIED: a trusted verifier or a named human checked it against the current contract.
 */
export type AssuranceLevel = 'NONE' | 'CLAIMED' | 'OBSERVED' | 'VERIFIED'
export type CheckOutcome = 'PASS' | 'FAIL' | 'UNKNOWN'
export type CheckAuthority = 'TRUSTED_VERIFIER' | 'PRODUCER' | 'MODEL' | 'HUMAN' | 'ATTESTOR'
/** Where the list of checks came from: the trusted caller's own contract, or the reviewed input. */
export type InventorySource = 'TRUSTED_CALLER' | 'REVIEWED_INPUT'

export interface AssuranceEntry {
  /** A stable name, such as execution:unit or property:p-cap. */
  check: string
  family: AssuranceFamily
  /** true: the policy requires it. false: optional. null: not part of the policy's inventory. */
  mandatory: boolean | null
  status: CheckStatus
  method: CheckMethod
  assurance: AssuranceLevel
  outcome: CheckOutcome
  /** Who vouches for the outcome; null when nothing ran. */
  authority: CheckAuthority | null
  /** Set on checks that count toward coverage. */
  inventory_source?: InventorySource
  contract_sha256?: string
  target_sha256?: string
  criterion_id?: string
  /** Whether the evidence is recent enough, when the policy has a freshness rule. */
  fresh?: boolean
}

export interface CoverageCounts {
  total: number
  verified_pass: number
  /** A FAIL outcome, at any assurance level. */
  failed: number
  /** Everything else: not run, unavailable, stale, unauthenticated or still open. */
  unresolved: number
}

export interface AssuranceReport {
  schema_version: string
  policy: { id: 'seal.review-gate'; version: string }
  /** The revision the trusted caller says is under review; null when it said none. */
  target_revision: string | null
  entries: AssuranceEntry[]
  coverage: {
    /** KNOWN only when every counted family has a complete list of checks. */
    inventory: 'KNOWN' | 'UNKNOWN'
    mandatory: CoverageCounts | null
    optional: CoverageCounts | null
    families: Array<{ family: AssuranceFamily; inventory: 'KNOWN' | 'UNKNOWN'; inventory_source: InventorySource | null; mandatory_total: number; optional_total: number }>
  }
  /**
   * true: every mandatory check is a verified pass. false: one is not, or a mandatory list is known
   * to be incomplete. null: there is no inventory of mandatory checks to judge.
   */
  mandatory_satisfied: boolean | null
  score_note: string
  limitations: string[]
}

export const ASSURANCE_SCORE_NOTE =
  'trust_score is a heuristic summary of rule findings and evidence fields. It is not a probability that the change is correct, and it does not measure the assurance listed here.'

export const ASSURANCE_LIMITATIONS = [
  'A verified check shows that a trusted verifier accepted the evidence for this contract; it does not prove the behaviour beyond what the check covers.',
  'Logs and model output are claims. Seal cannot tell whether they came from a real run.',
  'Coverage counts only the checks the trusted caller or the reviewed input declared; a check nobody declared is not counted.',
  'Spec criteria, semantic proposals and the LLM review are listed for context and are not counted.',
] as const

export type LlmReviewStatus = 'RAN' | 'NOT_RUN' | 'SKIPPED' | 'UNAVAILABLE'

export interface AssuranceInput {
  version: string
  reviewed_revision?: string
  logs?: { test_log: string; build_log: string }
  llm_review?: LlmReviewStatus
  property?: PropertyReview
  /** Set when the trusted caller configured execution evidence; report null means the contract was unusable. */
  execution?: { contract: ExecutionEvidenceContract; report: ExecutionEvidenceReport | null }
  experiment?: { report: ExperimentEvidenceReport | null }
  semantic?: SemanticReport | null
  /** The trusted caller's semantic policy requires a completed review (policy.require_review). */
  semantic_required?: boolean
  spec_criteria?: readonly SpecCriterionResult[]
}

type Shape = Pick<AssuranceEntry, 'status' | 'assurance' | 'outcome' | 'authority'> & { fresh?: boolean }
const NONE = (status: CheckStatus): Shape => ({ status, assurance: 'NONE', outcome: 'UNKNOWN', authority: null })
const ran = (assurance: AssuranceLevel, outcome: CheckOutcome, authority: CheckAuthority, fresh?: boolean): Shape =>
  ({ status: 'RAN', assurance, outcome, authority, ...(fresh === undefined ? {} : { fresh }) })

const PROPERTY: Record<PropertyResult['result'], Shape> = {
  satisfied: ran('VERIFIED', 'PASS', 'TRUSTED_VERIFIER', true),
  failed: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  stale: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER', false),
  not_authentic: ran('CLAIMED', 'UNKNOWN', 'PRODUCER'),
  unavailable: NONE('UNAVAILABLE'),
  not_run: NONE('NOT_RUN'),
  unchecked: NONE('SKIPPED'),
}

const EXECUTION: Record<ObligationOutcome, Shape> = {
  satisfied: ran('VERIFIED', 'PASS', 'TRUSTED_VERIFIER', true),
  failed: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  regression_invalid: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  benchmark_regression: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  benchmark_inconclusive: ran('VERIFIED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  stale: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER', false),
  mismatch: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  invalid: ran('CLAIMED', 'UNKNOWN', 'PRODUCER'),
  missing: NONE('NOT_RUN'),
  unavailable: NONE('UNAVAILABLE'),
}

const EXPERIMENT: Record<ExperimentOutcome, Shape> = {
  improved: ran('VERIFIED', 'PASS', 'TRUSTED_VERIFIER', true),
  not_improved: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  protected_change: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  leak: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  over_budget: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  target_mismatch: ran('VERIFIED', 'FAIL', 'TRUSTED_VERIFIER'),
  inconclusive: ran('VERIFIED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  comparison_only: ran('VERIFIED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  stale: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER', false),
  contract_mismatch: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  evaluator_changed: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  mismatched_comparison: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  missing_samples: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  selected_samples: ran('OBSERVED', 'UNKNOWN', 'TRUSTED_VERIFIER'),
  invalid: ran('CLAIMED', 'UNKNOWN', 'PRODUCER'),
  unavailable: NONE('UNAVAILABLE'),
}

const MAX_CHECK_NAME = 120
const COUNTED: readonly AssuranceFamily[] = ['PROPERTY', 'EXECUTION', 'EXPERIMENT', 'SEMANTIC_OBLIGATION']

function semanticEntry(c: ObligationCandidate): AssuranceEntry {
  const check = `semantic:${c.obligation_id}`
  if (!c.approved) {
    return { check, family: 'SEMANTIC_PROPOSAL', mandatory: null, status: 'UNRESOLVED', method: 'LLM_ADVISORY', assurance: 'CLAIMED', outcome: 'UNKNOWN', authority: 'MODEL' }
  }
  const base = { check, family: 'SEMANTIC_OBLIGATION' as const, mandatory: true, inventory_source: 'TRUSTED_CALLER' as const }
  if (c.status === 'unresolved' || !c.resolution) return { ...base, method: 'EXECUTION', ...NONE('UNRESOLVED') }
  const human = c.resolution.by === 'human'
  return {
    ...base, method: human ? 'HUMAN' : 'EXECUTION',
    ...ran('VERIFIED', c.status === 'cleared' ? 'PASS' : 'FAIL', human ? 'HUMAN' : 'TRUSTED_VERIFIER'),
  }
}

function specEntry(c: SpecCriterionResult, check: string): AssuranceEntry {
  const base = { check, family: 'SPEC_CRITERION' as const, mandatory: null }
  if (c.match_type === 'test_report') {
    // Level 1 from a report means an attestor vouched for it. At level 0 only a failed scenario is a
    // failing test; a skipped or unmapped one did not run, and one with no assertions checked nothing.
    if (c.level === 1) return { ...base, method: 'EXECUTION', ...ran('VERIFIED', 'PASS', 'ATTESTOR') }
    const statuses = (c.scenarios ?? []).map(s => s.status)
    if (statuses.includes('failed')) return { ...base, method: 'EXECUTION', ...ran('OBSERVED', 'FAIL', 'PRODUCER') }
    if (statuses.includes('no_assertions')) return { ...base, method: 'EXECUTION', ...ran('OBSERVED', 'UNKNOWN', 'PRODUCER') }
    return { ...base, method: 'EXECUTION', ...NONE('NOT_RUN') }
  }
  if (c.level === 1) return { ...base, method: 'HEURISTIC', ...ran('CLAIMED', 'PASS', 'PRODUCER') }
  return { ...base, method: 'HEURISTIC', ...NONE('NOT_RUN') }
}

const count = (es: AssuranceEntry[]): CoverageCounts => {
  const verified_pass = es.filter(e => e.assurance === 'VERIFIED' && e.outcome === 'PASS').length
  const failed = es.filter(e => e.outcome === 'FAIL').length
  return { total: es.length, verified_pass, failed, unresolved: es.length - verified_pass - failed }
}

/** Deterministic: the same review always yields the same report, in the same order. */
export function buildAssurance(i: AssuranceInput): AssuranceReport {
  const entries: AssuranceEntry[] = []
  /** Counted families whose inventory is known to be incomplete or unreadable. */
  const unknown = new Set<AssuranceFamily>()
  let incompleteMandatory = false

  if (i.llm_review) {
    const s = i.llm_review
    entries.push({ check: 'semantic-review', family: 'LLM_REVIEW', mandatory: null, method: 'LLM_ADVISORY',
      ...(s === 'RAN' ? ran('CLAIMED', 'UNKNOWN', 'MODEL') : NONE(s)) })
  }
  if (i.logs) {
    for (const k of ['test_log', 'build_log'] as const) {
      const filled = typeof i.logs[k] === 'string' && i.logs[k].trim() !== ''
      entries.push({ check: `log:${k}`, family: 'LOG', mandatory: null, method: 'HEURISTIC',
        ...(filled ? ran('CLAIMED', 'UNKNOWN', 'PRODUCER') : NONE('NOT_RUN')) })
    }
  }

  const p = i.property
  if (p) {
    if (p.results) {
      for (const r of p.results) {
        entries.push({ check: `property:${r.id}`, family: 'PROPERTY', mandatory: r.priority === 'MUST', method: 'EXECUTION',
          ...PROPERTY[r.result], inventory_source: 'REVIEWED_INPUT', contract_sha256: r.contract_sha256 })
      }
      if (p.results.filter(r => r.priority === 'MUST').length < p.spec_mandatory) { unknown.add('PROPERTY'); incompleteMandatory = true }
    } else if (p.spec_mandatory > 0) {
      unknown.add('PROPERTY'); incompleteMandatory = true
    }
  }

  const ex = i.execution
  if (ex) {
    if (ex.report?.mode === 'strict') {
      const contractSha = ex.report.contract_sha256
      for (const o of ex.report.obligations) {
        const declared = ex.contract.obligations.find(d => d.id === o.id)
        entries.push({
          check: `execution:${o.id}`, family: 'EXECUTION', mandatory: o.mandatory, method: 'EXECUTION', ...EXECUTION[o.outcome],
          inventory_source: 'TRUSTED_CALLER', contract_sha256: contractSha,
          ...(declared ? { target_sha256: declared.binding.source_sha256 } : {}),
          ...(o.criterion_id ? { criterion_id: o.criterion_id } : {}),
        })
      }
    } else {
      // The contract could not be used, so nobody knows which obligations it meant to require.
      unknown.add('EXECUTION'); incompleteMandatory = true
    }
  }

  const xp = i.experiment
  if (xp) {
    const r = xp.report
    entries.push({
      check: `experiment:${r?.experiment_id ?? 'contract'}`, family: 'EXPERIMENT', mandatory: true, method: 'EXECUTION',
      ...(r ? EXPERIMENT[r.outcome] : NONE('UNAVAILABLE')), inventory_source: 'TRUSTED_CALLER',
      ...(r ? { contract_sha256: r.contract_sha256 } : {}), ...(r?.target_sha256 ? { target_sha256: r.target_sha256 } : {}),
    })
  }

  const sem = i.semantic
  if (sem) {
    const ok = sem.reviewer_status === 'ok' || sem.reviewer_status === 'no_findings'
    // No completed review means nobody knows which obligations it would have raised. When the policy
    // requires the review, that leaves a mandatory list incomplete; the model's answer never counts as a pass.
    if (!ok && (i.semantic_required || sem.reviewer_status === 'unusable')) {
      unknown.add('SEMANTIC_OBLIGATION')
      if (i.semantic_required) incompleteMandatory = true
    }
    entries.push({ check: 'semantic-findings', family: 'LLM_REVIEW', mandatory: null, method: 'LLM_ADVISORY',
      ...(ok ? ran('CLAIMED', 'UNKNOWN', 'MODEL') : NONE('UNAVAILABLE')) })
    for (const c of sem.candidates) entries.push(semanticEntry(c))
  }

  const seen = new Map<string, number>()
  for (const c of i.spec_criteria ?? []) {
    const name = `spec:${String(c.criterion).replace(/\s+/g, ' ').trim().slice(0, MAX_CHECK_NAME)}`
    const n = (seen.get(name) ?? 0) + 1
    seen.set(name, n)
    entries.push(specEntry(c, n === 1 ? name : `${name}#${n}`))
  }

  const families = COUNTED.flatMap(f => {
    const es = entries.filter(e => e.family === f)
    if (!es.length && !unknown.has(f)) return []
    return [{
      family: f, inventory: unknown.has(f) ? 'UNKNOWN' as const : 'KNOWN' as const,
      inventory_source: es[0]?.inventory_source ?? null,
      mandatory_total: es.filter(e => e.mandatory === true).length, optional_total: es.filter(e => e.mandatory === false).length,
    }]
  })
  const known = families.length > 0 && families.every(f => f.inventory === 'KNOWN')
  const counted = entries.filter(e => COUNTED.includes(e.family))
  const mandatory = counted.filter(e => e.mandatory === true)
  const optional = counted.filter(e => e.mandatory === false)
  const allPass = mandatory.every(e => e.assurance === 'VERIFIED' && e.outcome === 'PASS')

  let mandatory_satisfied: boolean | null
  if (incompleteMandatory || !allPass) mandatory_satisfied = false
  else if (!known || mandatory.length === 0) mandatory_satisfied = null
  else mandatory_satisfied = true

  return {
    schema_version: ASSURANCE_SCHEMA_VERSION,
    policy: { id: 'seal.review-gate', version: i.version },
    target_revision: typeof i.reviewed_revision === 'string' && i.reviewed_revision.trim() !== '' ? i.reviewed_revision : null,
    entries,
    coverage: {
      inventory: known ? 'KNOWN' : 'UNKNOWN',
      mandatory: known ? count(mandatory) : null,
      optional: known ? count(optional) : null,
      families,
    },
    mandatory_satisfied,
    score_note: ASSURANCE_SCORE_NOTE,
    limitations: [...ASSURANCE_LIMITATIONS],
  }
}

/** One line for the CLI box, such as "Assurance: mandatory 3/5 verified · L2 not run". */
export function assuranceLine(a: AssuranceReport): string {
  const parts: string[] = []
  const m = a.coverage.mandatory
  if (a.coverage.inventory === 'KNOWN' && m) parts.push(`mandatory ${m.verified_pass}/${m.total} verified`)
  else parts.push(a.mandatory_satisfied === false ? 'mandatory checks incomplete' : 'no mandatory inventory')
  const l2 = a.entries.find(e => e.check === 'semantic-review')
  if (l2) parts.push(l2.status === 'RAN' ? 'L2 advisory only' : `L2 ${l2.status.toLowerCase().replace('_', ' ')}`)
  const claimed = a.entries.filter(e => e.family === 'LOG' && e.assurance === 'CLAIMED').length
  if (claimed) parts.push(`${claimed} log${claimed === 1 ? '' : 's'} claimed only`)
  return `Assurance: ${parts.join(' · ')}`
}
