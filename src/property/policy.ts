import { makeIssue, type SealInput, type SealIssue } from '../types.js'
import { diagnostic, withDiagnostics, type DiagnosticSpec } from '../diagnostics/diagnostics.js'

export interface PropertyContract {
  id: string
  priority: 'MUST' | 'SHOULD' | 'MAY'
  runs: number
  contract_sha256: string
}

/** Produced by trusted harness code after checking current executable receipts. */
export interface PropertyEvidenceReview {
  property_id: string
  contract_sha256: string
  status: 'verified' | 'invalid' | 'unavailable'
  fresh: boolean
  runs_actual: number
  seed: number
  /**
   * Issue #29: 'failed' when a sample falsified the Property. A failed run never satisfies the
   * contract, however many samples ran. Omitted means the runs that completed all passed.
   */
  result?: 'passed' | 'failed'
  /** A reference to the shrunk counterexample the harness stored, kept as data. */
  counterexample_ref?: string
  mutants: Array<{
    id: string
    outcome: 'killed' | 'survived' | 'equivalent' | 'invalid' | 'unavailable'
    /** The harness verified the independently pinned operator's signature. */
    equivalence_verified?: boolean
  }>
}

export interface PropertyReviewOptions {
  /**
   * Trusted application code, separate from raw JSON. It must check the actual
   * runner, source/test/generator/corpus bindings and equivalence signatures.
   * A verdict or "verified" flag supplied in input.context never substitutes.
   */
  propertyEvidenceVerifier?: (
    input: Readonly<SealInput>,
    contracts: readonly PropertyContract[],
  ) => Promise<readonly PropertyEvidenceReview[]>
}

function mandatoryPropertyCount(spec: string | null): number {
  if (!spec) return 0
  return spec.split(/^\s*###\s+Requirement:/im).slice(1).reduce((count, section) => {
    // Match Orca's description boundary, RFC2119 precedence and default SHALL.
    // The requirement title does not determine its strength.
    const description = section.split('\n').slice(1).join('\n')
      .split(/^####\s+(?:Scenario|Property):/m)[0]
    const strength = ['SHALL', 'MUST', 'SHOULD', 'MAY']
      .find(keyword => description.includes(keyword)) ?? 'SHALL'
    if (strength !== 'MUST' && strength !== 'SHALL') return count
    return count + (section.match(/^\s*####\s+Property:/gim)?.length ?? 0)
  }, 0)
}

type PropertyDiagnosis = Omit<DiagnosticSpec, 'rule_id' | 'code'> & { code: string }

function issue(rule: string, detail: string, ...diagnoses: PropertyDiagnosis[]): SealIssue {
  const base = makeIssue({
    type: 'SPEC_UNTESTED', severity: 'HIGH', layer: 'L4', source: 'core',
    rule_id: rule, required_verdict: 'BLOCK',
    evidence: detail,
    required_fix: 'Provide fresh executable Property evidence and meaningful isolated mutation kills through the trusted harness verifier',
  })
  return withDiagnostics(base, diagnoses.map(d => diagnostic({ ...d, code: `SEAL_PROPERTY_${d.code}`, rule_id: rule })))
}

/** Issue #29: why one Property's execution evidence did not hold, in the order the checks run. */
function executionDiagnosis(contract: PropertyContract, review: PropertyEvidenceReview | undefined): PropertyDiagnosis | null {
  const at = { obligation_id: contract.id, contract_sha256: contract.contract_sha256, stage: 'EVIDENCE' as const, required_verification: 'PROPERTY_EXECUTION' as const }
  if (!review) return { ...at, code: 'NOT_RUN', cause: 'NOT_RUN', repair_kind: 'RECOLLECT_EVIDENCE' }
  if (review.contract_sha256 !== contract.contract_sha256) {
    return { ...at, code: 'BINDING_STALE', cause: 'STALE', repair_kind: 'RECOLLECT_EVIDENCE',
      expected: { contract_sha256: contract.contract_sha256 }, observed: { contract_sha256: typeof review.contract_sha256 === 'string' ? review.contract_sha256 : '' } }
  }
  if (review.status === 'invalid') return { ...at, code: 'NOT_AUTHENTIC', cause: 'NOT_AUTHENTIC', repair_kind: 'RECOLLECT_EVIDENCE' }
  if (review.status === 'unavailable') return { ...at, code: 'EVIDENCE_UNAVAILABLE', cause: 'VERIFIER_UNAVAILABLE', repair_kind: 'RESTORE_VERIFIER' }
  if (review.status !== 'verified') return { ...at, code: 'REVIEW_MALFORMED', cause: 'MALFORMED', repair_kind: 'RESTORE_VERIFIER' }
  if (review.fresh !== true) return { ...at, code: 'EVIDENCE_STALE', cause: 'STALE', repair_kind: 'RECOLLECT_EVIDENCE' }
  if (!Number.isSafeInteger(review.runs_actual) || review.runs_actual < 0 ||
    !Number.isInteger(review.seed) || review.seed < -2147483648 || review.seed > 2147483647 ||
    (review.result !== undefined && review.result !== 'passed' && review.result !== 'failed')) {
    return { ...at, code: 'REVIEW_MALFORMED', cause: 'MALFORMED', repair_kind: 'RESTORE_VERIFIER' }
  }
  if (review.result === 'failed') {
    return { ...at, code: 'ASSERTION_FAILED', cause: 'ASSERTION_FAILED', repair_kind: 'FIX_IMPLEMENTATION',
      observed: { completed_runs: review.runs_actual, ...(typeof review.counterexample_ref === 'string' ? { counterexample_ref: review.counterexample_ref } : {}) } }
  }
  if (review.runs_actual < contract.runs) {
    return { ...at, code: 'RUNS_INSUFFICIENT', cause: 'INSUFFICIENT_RUNS', repair_kind: 'RECOLLECT_EVIDENCE',
      expected: { completed_runs_min: contract.runs }, observed: { completed_runs: review.runs_actual } }
  }
  return null
}

const MUTANT_DIAGNOSIS: Record<string, Pick<PropertyDiagnosis, 'code' | 'cause' | 'repair_kind'>> = {
  survived: { code: 'MUTANT_SURVIVED', cause: 'MUTANT_SURVIVED', repair_kind: 'STRENGTHEN_TESTS' },
  equivalent: { code: 'EQUIVALENCE_UNVERIFIED', cause: 'EQUIVALENCE_UNVERIFIED', repair_kind: 'REQUEST_REVIEW' },
  invalid: { code: 'MUTANT_INVALID', cause: 'MALFORMED', repair_kind: 'RECOLLECT_EVIDENCE' },
  unavailable: { code: 'MUTANT_UNAVAILABLE', cause: 'VERIFIER_UNAVAILABLE', repair_kind: 'RESTORE_VERIFIER' },
}

const digestPattern = /^[a-f0-9]{64}$/
function contractsFrom(value: unknown): PropertyContract[] | null {
  if (!Array.isArray(value)) return null
  const result: PropertyContract[] = []
  for (const item of value) {
    if (!item || typeof item !== 'object' || typeof item.id !== 'string' ||
      !/^[a-z0-9][a-z0-9-]*$/.test(item.id) ||
      !['MUST', 'SHOULD', 'MAY'].includes(item.priority) ||
      !Number.isSafeInteger(item.runs) || item.runs <= 0 ||
      typeof item.contract_sha256 !== 'string' || !digestPattern.test(item.contract_sha256)) return null
    result.push({ id: item.id, priority: item.priority, runs: item.runs, contract_sha256: item.contract_sha256 })
  }
  return new Set(result.map(p => p.id)).size === result.length ? result : null
}

/**
 * Issue #22: what happened to each Property contract. `unchecked` covers SHOULD and MAY contracts, which
 * this policy does not check, and MUST contracts when the review stopped before reaching them.
 */
export interface PropertyResult {
  id: string
  priority: PropertyContract['priority']
  contract_sha256: string
  result: 'satisfied' | 'failed' | 'stale' | 'not_authentic' | 'unavailable' | 'not_run' | 'unchecked'
}

export interface PropertyReview {
  issues: SealIssue[]
  /** null when there are no usable contracts to report on. */
  results: PropertyResult[] | null
  /** Mandatory Properties the spec declares, which the contracts must cover. */
  spec_mandatory: number
}

/** Policy only: the separately supplied harness proves where each fact came from. */
export async function evaluatePropertyEvidence(input: SealInput, options: PropertyReviewOptions = {}): Promise<SealIssue[]> {
  return (await reviewPropertyEvidence(input, options)).issues
}

const RESULT_OF_CAUSE: Partial<Record<string, PropertyResult['result']>> = {
  NOT_RUN: 'not_run', STALE: 'stale', NOT_AUTHENTIC: 'not_authentic', VERIFIER_UNAVAILABLE: 'unavailable', MALFORMED: 'unavailable',
}

/** evaluatePropertyEvidence, plus what happened to each contract (issue #22). */
export async function reviewPropertyEvidence(input: SealInput, options: PropertyReviewOptions = {}): Promise<PropertyReview> {
  const count = input.artifact_type === 'plan_review' ? 0 : mandatoryPropertyCount(input.spec)
  if (input.artifact_type === 'plan_review') return { issues: [], results: null, spec_mandatory: 0 }
  const raw = input.context?.property_contracts
  const contracts = raw === undefined && count === 0 ? null : contractsFrom(raw)
  const results = contracts?.map((c): PropertyResult => ({ id: c.id, priority: c.priority, contract_sha256: c.contract_sha256, result: 'unchecked' })) ?? null
  const set = (id: string, result: PropertyResult['result']) => { const r = results?.find(x => x.id === id); if (r) r.result = result }
  const issues = await propertyFindings(input, options, count, raw, contracts, set)
  return { issues, results, spec_mandatory: count }
}

async function propertyFindings(
  input: SealInput, options: PropertyReviewOptions, count: number, raw: unknown, contracts: PropertyContract[] | null,
  set: (id: string, result: PropertyResult['result']) => void,
): Promise<SealIssue[]> {
  if (raw === undefined && count === 0) return []
  const contractStage = { stage: 'CONTRACT' as const, repair_kind: 'PROVIDE_CONTRACT' as const }
  if (!contracts) {
    return [issue('PMUST-01', 'Missing or malformed Property contracts; raw certification is not executable evidence',
      raw === undefined ? { ...contractStage, code: 'CONTRACTS_MISSING', cause: 'MISSING' } : { ...contractStage, code: 'CONTRACTS_MALFORMED', cause: 'MALFORMED' })]
  }
  const required = contracts.filter(p => p.priority === 'MUST')
  const all = (result: PropertyResult['result']) => { for (const c of required) set(c.id, result) }
  if (required.length < count) {
    all('not_run')
    return [issue('PMUST-01', 'Mandatory Properties are missing from the harness contract set',
      { ...contractStage, code: 'CONTRACTS_INCOMPLETE', cause: 'MISSING', expected: { mandatory_properties: count }, observed: { mandatory_contracts: required.length } })]
  }
  if (!required.length) return []
  const verifierStage = { stage: 'EVIDENCE' as const, repair_kind: 'RESTORE_VERIFIER' as const, required_verification: 'PROPERTY_EXECUTION' as const }
  if (typeof options.propertyEvidenceVerifier !== 'function') {
    all('not_run')
    return [issue('PMUST-01', 'MUST Property evidence requires a trusted verifier, separately supplied from raw input',
      { ...verifierStage, code: 'VERIFIER_MISSING', cause: 'VERIFIER_MISSING' })]
  }

  let reviews: readonly PropertyEvidenceReview[]
  try {
    reviews = await options.propertyEvidenceVerifier(input, required)
  } catch (error) {
    all('unavailable')
    return [issue('PMUST-01', `Property evidence verifier unavailable: ${String(error).slice(0, 500)}`,
      { ...verifierStage, code: 'VERIFIER_UNAVAILABLE', cause: 'VERIFIER_UNAVAILABLE' })]
  }
  if (!Array.isArray(reviews) || reviews.length !== required.length ||
    new Set(reviews.map(r => r?.property_id)).size !== reviews.length) {
    all('unavailable')
    return [issue('PMUST-01', 'Verifier must cover every mandatory Property exactly once',
      { ...verifierStage, code: 'REVIEW_MALFORMED', cause: 'MALFORMED', expected: { reviews: required.length }, observed: { reviews: Array.isArray(reviews) ? reviews.length : 0 } })]
  }
  const findings: SealIssue[] = []
  for (const contract of required) {
    const review = reviews.find(r => r?.property_id === contract.id)
    const failed = executionDiagnosis(contract, review)
    set(contract.id, failed ? RESULT_OF_CAUSE[failed.cause] ?? 'failed' : 'satisfied')
    if (failed) {
      findings.push(issue('PMUST-02', `${contract.id}: fresh seeded execution matching the current contract and RUNS was not established`, failed))
      continue
    }
    const at = { obligation_id: contract.id, contract_sha256: contract.contract_sha256, stage: 'EVIDENCE' as const, required_verification: 'MUTATION' as const }
    const mutants = review!.mutants
    if (!Array.isArray(mutants) || !mutants.length ||
      mutants.some(m => !m || typeof m.id !== 'string' || !m.id.trim()) ||
      new Set(mutants.map(m => m.id)).size !== mutants.length) {
      set(contract.id, 'failed')
      findings.push(issue('PMUST-03', `${contract.id}: isolated mutation evidence is missing or malformed`,
        Array.isArray(mutants) && mutants.length
          ? { ...at, code: 'MUTANTS_MALFORMED', cause: 'MALFORMED', repair_kind: 'RESTORE_VERIFIER' }
          : { ...at, code: 'MUTANTS_MISSING', cause: 'MISSING', repair_kind: 'RECOLLECT_EVIDENCE' }))
      continue
    }
    const unresolved = mutants.filter(m => m.outcome !== 'killed' &&
      !(m.outcome === 'equivalent' && m.equivalence_verified === true))
    if (unresolved.length) {
      set(contract.id, 'failed')
      findings.push(issue('PMUST-03', `${contract.id}: unresolved mutations ${unresolved.map(m => `${m.id} (${m.outcome})`).join(', ')}`,
        ...unresolved.map(m => ({
          ...at, ...(MUTANT_DIAGNOSIS[m.outcome] ?? { code: 'MUTANT_MALFORMED', cause: 'MALFORMED' as const, repair_kind: 'RESTORE_VERIFIER' as const }),
          observed: { mutant_id: m.id, outcome: String(m.outcome) },
        }))))
    }
    if (!mutants.some(m => m.outcome === 'killed')) {
      set(contract.id, 'failed')
      findings.push(issue('PMUST-04', `${contract.id}: no meaningful mutant was killed; equivalent-only evidence remains untested`,
        { ...at, code: 'NO_MEANINGFUL_KILL', cause: 'NO_MEANINGFUL_KILL', repair_kind: 'STRENGTHEN_TESTS', observed: { killed: 0, mutants: mutants.length } }))
    }
  }
  return findings
}
