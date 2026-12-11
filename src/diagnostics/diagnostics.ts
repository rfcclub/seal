import type { SealIssue, Verdict } from '../types.js'

/**
 * Issue #29: typed verification diagnostics and bounded repair feedback.
 *
 * A diagnostic says, in a fixed vocabulary, why a check did not hold and what kind of repair can
 * resolve it, so a harness can choose its next step without parsing evidence text. Diagnostics are
 * descriptive only: the verdict, the findings and their rule ids are decided exactly as before, and
 * nothing here can lower or raise a verdict.
 *
 * Only Seal's own policy code creates typed diagnostics. Each one is frozen and recorded in a private
 * set when it is made; buildDiagnostics trusts no other object, so the reviewed input, an extension or
 * a verifier cannot supply one, mark one resolved, or choose its repair. Every finding without a
 * trusted diagnostic still appears, as an untyped SEAL_UNMAPPED_FINDING entry with no repair fields.
 */
export const DIAGNOSTICS_SCHEMA_VERSION = '1'

export const DIAGNOSTICS_COMPATIBILITY =
  'Additive: verdicts, findings and rule ids are unchanged. Findings without a typed diagnosis appear as SEAL_UNMAPPED_FINDING with no repair fields.'

/** Where in the review the problem was found. */
export const DIAGNOSTIC_STAGES = ['INPUT', 'CONTRACT', 'EVIDENCE', 'POLICY'] as const
export type DiagnosticStage = typeof DIAGNOSTIC_STAGES[number]

/** Why a check did not hold. The same cause means the same thing in every evidence family. */
export const DIAGNOSTIC_CAUSES = [
  'MISSING', 'MALFORMED', 'NOT_RUN', 'NOT_AUTHENTIC', 'VERIFIER_MISSING', 'VERIFIER_UNAVAILABLE',
  'STALE', 'BINDING_MISMATCH', 'TARGET_MISMATCH',
  'ASSERTION_FAILED', 'BUILD_FAILED', 'EXECUTION_FAILED', 'TIMEOUT', 'INFRASTRUCTURE_FAILURE',
  'INSUFFICIENT_RUNS', 'MUTANT_SURVIVED', 'EQUIVALENCE_UNVERIFIED', 'NO_MEANINGFUL_KILL',
  'REGRESSION_NOT_SHOWN', 'PERFORMANCE_REGRESSION', 'INCONCLUSIVE', 'NOT_IMPROVED',
  'PROTECTED_CHANGE', 'DATA_LEAK', 'SELECTED_SAMPLES', 'OVER_BUDGET', 'UNKNOWN',
] as const
export type DiagnosticCause = typeof DIAGNOSTIC_CAUSES[number]

/**
 * The kind of repair that can resolve the cause. A repair kind is a category, never an instruction
 * or a command: the harness decides how to act on it.
 */
export const REPAIR_KINDS = [
  'PROVIDE_CONTRACT', 'PROVIDE_MAPPING', 'PROVIDE_TARGET', 'RECOLLECT_EVIDENCE', 'FIX_IMPLEMENTATION',
  'STRENGTHEN_TESTS', 'REQUEST_REVIEW', 'RESTORE_VERIFIER',
] as const
export type RepairKind = typeof REPAIR_KINDS[number]

/** The trusted check that must pass again before the finding can go away. */
export const VERIFICATION_KINDS = ['PROPERTY_EXECUTION', 'MUTATION', 'EXECUTION', 'EXPERIMENT', 'REVIEW'] as const
export type VerificationKind = typeof VERIFICATION_KINDS[number]

/** Expected and observed values are flat records of short scalars, so they stay data. */
export type DiagnosticValues = Readonly<Record<string, string | number | boolean>>

export interface SealDiagnostic {
  readonly schema_version: typeof DIAGNOSTICS_SCHEMA_VERSION
  readonly typed: true
  /** Stable machine code, such as SEAL_PROPERTY_RUNS_INSUFFICIENT. */
  readonly code: string
  readonly rule_id: string
  readonly stage: DiagnosticStage
  readonly cause: DiagnosticCause
  /** The contract obligation, property or experiment the diagnosis is about. */
  readonly obligation_id?: string
  readonly contract_sha256?: string
  readonly target_sha256?: string
  readonly expected?: DiagnosticValues
  readonly observed?: DiagnosticValues
  readonly repair_kind: RepairKind
  readonly required_verification?: VerificationKind
  /** Copied from the finding when the verdict is assembled. */
  readonly blocking?: boolean
  readonly required_verdict?: Verdict
}

/** A finding Seal has no typed diagnosis for. It carries no repair fields. */
export interface UnmappedDiagnostic {
  readonly schema_version: typeof DIAGNOSTICS_SCHEMA_VERSION
  readonly typed: false
  readonly code: 'SEAL_UNMAPPED_FINDING'
  readonly rule_id: string | null
  readonly cause: 'UNKNOWN'
  readonly finding_type: string
  readonly blocking: boolean
  readonly required_verdict?: Verdict
}

export type DiagnosticItem = SealDiagnostic | UnmappedDiagnostic

export interface DiagnosticsReport {
  schema_version: typeof DIAGNOSTICS_SCHEMA_VERSION
  compatibility: string
  items: DiagnosticItem[]
}

/** Longest string kept in an expected or observed value. Longer verifier text is cut. */
export const MAX_DIAGNOSTIC_VALUE_LENGTH = 200
const MAX_VALUE_KEYS = 8

const trusted = new WeakSet<object>()
/** The frozen lists withDiagnostics attached; a copied or rebuilt list is not trusted. */
const trustedLists = new WeakSet<object>()

function values(v: Record<string, unknown> | undefined): DiagnosticValues | undefined {
  if (!v) return undefined
  const out: Record<string, string | number | boolean> = {}
  for (const [k, x] of Object.entries(v).slice(0, MAX_VALUE_KEYS)) {
    if (typeof x === 'string') out[k] = x.slice(0, MAX_DIAGNOSTIC_VALUE_LENGTH)
    else if ((typeof x === 'number' && Number.isFinite(x)) || typeof x === 'boolean') out[k] = x
  }
  return Object.keys(out).length ? Object.freeze(out) : undefined
}

export interface DiagnosticSpec {
  code: string
  rule_id: string
  stage: DiagnosticStage
  cause: DiagnosticCause
  repair_kind: RepairKind
  obligation_id?: string
  contract_sha256?: string
  target_sha256?: string
  expected?: Record<string, unknown>
  observed?: Record<string, unknown>
  required_verification?: VerificationKind
}

/** Makes a trusted diagnostic. Only Seal's policy modules call this. */
export function diagnostic(s: DiagnosticSpec): SealDiagnostic {
  const expected = values(s.expected)
  const observed = values(s.observed)
  const d: SealDiagnostic = Object.freeze({
    schema_version: DIAGNOSTICS_SCHEMA_VERSION, typed: true as const,
    code: s.code, rule_id: s.rule_id, stage: s.stage, cause: s.cause,
    ...(s.obligation_id !== undefined ? { obligation_id: s.obligation_id.slice(0, MAX_DIAGNOSTIC_VALUE_LENGTH) } : {}),
    ...(s.contract_sha256 !== undefined ? { contract_sha256: s.contract_sha256 } : {}),
    ...(s.target_sha256 !== undefined ? { target_sha256: s.target_sha256 } : {}),
    ...(expected ? { expected } : {}),
    ...(observed ? { observed } : {}),
    repair_kind: s.repair_kind,
    ...(s.required_verification ? { required_verification: s.required_verification } : {}),
  })
  trusted.add(d)
  return d
}

/** Attaches trusted diagnostics to a finding Seal made. */
export function withDiagnostics(issue: SealIssue, ds: readonly SealDiagnostic[]): SealIssue {
  const list = Object.freeze([...ds])
  trustedLists.add(list)
  return { ...issue, diagnostics: list }
}

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)
const sortKey = (d: DiagnosticItem) => [
  d.rule_id ?? '', d.typed ? d.obligation_id ?? '' : '', d.typed ? JSON.stringify(d.observed ?? {}) : '', d.code,
  d.typed ? '' : d.finding_type,
].join('\u0000')

/**
 * One entry per trusted diagnostic of a core finding, and one untyped entry for every other finding.
 * The output is copies, so no entry of a verdict can be passed back in as a trusted diagnostic.
 */
export function buildDiagnostics(findings: readonly SealIssue[]): DiagnosticsReport {
  const items: DiagnosticItem[] = []
  for (const f of findings) {
    const own = f.source === 'core' && Array.isArray(f.diagnostics) && trustedLists.has(f.diagnostics)
      ? f.diagnostics.filter(d => typeof d === 'object' && d !== null && trusted.has(d))
      : []
    const req = f.required_verdict !== undefined ? { required_verdict: f.required_verdict } : {}
    if (own.length) {
      for (const d of own) items.push({ ...d, blocking: f.is_blocking === true, ...req })
    } else {
      items.push({
        schema_version: DIAGNOSTICS_SCHEMA_VERSION, typed: false, code: 'SEAL_UNMAPPED_FINDING',
        rule_id: typeof f.rule_id === 'string' ? f.rule_id : null, cause: 'UNKNOWN',
        finding_type: String(f.type), blocking: f.is_blocking === true, ...req,
      })
    }
  }
  items.sort((a, b) => compare(sortKey(a), sortKey(b)))
  return { schema_version: DIAGNOSTICS_SCHEMA_VERSION, compatibility: DIAGNOSTICS_COMPATIBILITY, items }
}

/** Findings as callers see them: the internal diagnostics live only in the diagnostics report. */
export function stripDiagnostics(issues: SealIssue[]): SealIssue[] {
  return issues.map(i => {
    if (!('diagnostics' in i)) return i
    const { diagnostics: _omit, ...rest } = i
    return rest
  })
}
