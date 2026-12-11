import { createHash } from 'node:crypto'
import { sha256Json } from '../execution/receipt.js'
import { makeIssue, type SealInput, type SealIssue } from '../types.js'

/**
 * Semantic findings as proposals, not verdicts. An optional, untrusted reviewer (usually a model)
 * proposes findings with a source span and an obligation that could check them. Seal validates the
 * shape and the span against the excerpts the trusted caller supplied, deduplicates and caps them,
 * and keeps proposals apart from obligations the trusted caller approved. A finding is resolved
 * only by a trusted verifier result or a scoped human disposition bound to the current source
 * digest. A model can neither prove a defect nor certify its absence.
 */
export const SEMANTIC_FINDING_SCHEMA = 'seal.semantic-finding/1'
export const SEMANTIC_CATEGORIES = ['race_condition', 'missing_requirement', 'invariant_violation', 'security', 'performance', 'architecture', 'other'] as const
export const OBLIGATION_KINDS = ['property', 'regression_counterexample', 'static_rule', 'contract_check', 'benchmark', 'human_review'] as const
export type SemanticCategory = typeof SEMANTIC_CATEGORIES[number]
export type ObligationKind = typeof OBLIGATION_KINDS[number]

/** Bounded, redacted source the trusted caller chose to show the reviewer. Lines are 1-based. */
export interface SourceExcerpt { path: string; start_line: number; text: string }

export interface SemanticFinding {
  schema: typeof SEMANTIC_FINDING_SCHEMA
  finding_id: string
  category: SemanticCategory
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'
  rationale: string
  source: { path: string; start_line: number; end_line: number }
  spec_ref?: string
  assumptions: string[]
  proposal: { kind: ObligationKind; expected_result: string; witness?: string }
}

/** What the trusted verifier or a named person decided about one candidate obligation. */
export type ObligationResolution =
  | { obligation_id: string; source_sha256: string; by: 'verifier'; result: 'violation_reproduced' | 'not_reproduced' | 'unavailable'; artifact_sha256?: string }
  | { obligation_id: string; source_sha256: string; by: 'human'; reviewer: string; disposition: 'false_positive' | 'accepted_risk' | 'fixed'; scope: string }

export interface SemanticPolicy {
  /** Unresolved findings at these severities need a resolution. Default HIGH and CRITICAL. */
  material_severities?: SemanticFinding['severity'][]
  /** What a material unresolved finding does. Default escalate. */
  on_unresolved?: 'escalate' | 'block'
  /** More findings than this are dropped and counted. Default 20. */
  max_findings?: number
  /** At most this many entries of the reviewer's answer are read; the rest are counted and escalate. Default 1000. */
  max_entries?: number
  /**
   * When true, the review must complete: at least one valid finding, or an explicit `{ complete: true, findings: [] }`.
   * Anything else escalates. Default false (offline-safe).
   */
  require_review?: boolean
}

export interface SemanticOptions {
  semantic?: {
    /** Untrusted. Receives only what the caller puts in the request; its answer is parsed, never trusted. */
    reviewer: (request: { spec: string | null; excerpts: readonly SourceExcerpt[]; scope: string }) => Promise<unknown>
    excerpts: SourceExcerpt[]
    /** Digest of the whole source under review (dirty changes included); resolutions must name it. */
    source_sha256: string
    policy?: SemanticPolicy
    /** Trusted: which proposed obligations the caller approved for verification. */
    approved?: string[]
    /** Trusted: verifier results and human dispositions. A malformed one is listed and ignored. */
    resolutions?: ObligationResolution[]
    /** How long the reviewer may take before it counts as unavailable. Default 30000. */
    timeout_ms?: number
  }
}

export type CandidateStatus = 'violation_confirmed' | 'cleared' | 'unresolved'

export interface ObligationCandidate {
  obligation_id: string
  finding_id: string
  category: SemanticCategory
  severity: SemanticFinding['severity']
  kind: ObligationKind
  source: SemanticFinding['source'] & { span_sha256: string }
  expected_result: string
  witness?: string
  proposed_by: 'reviewer'
  approved: boolean
  status: CandidateStatus
  resolution?: { by: 'verifier' | 'human'; detail: string }
  /** Text in the finding that reads like an instruction to Seal. Reported, never followed. */
  flagged?: string[]
  /** finding_ids of duplicates merged into this candidate. The candidate keeps the highest severity among them. */
  also_reported_as?: string[]
}

export interface SemanticReport {
  /**
   * ok: at least one valid finding. no_findings: the reviewer declared a completed review with no findings.
   * empty: a bare empty answer, which is not a completed review. unusable: entries came back and none was valid.
   * malformed: not a list. unavailable: the reviewer threw or timed out.
   */
  reviewer_status: 'ok' | 'no_findings' | 'empty' | 'unusable' | 'malformed' | 'unavailable'
  scope: string
  candidates: ObligationCandidate[]
  rejected: Array<{ index: number; reason: string }>
  duplicates: number
  dropped_over_limit: number
  /** Entries past max_entries, never read. */
  unread_over_limit: number
  stale_resolutions: string[]
  /** Indexes of resolutions that were not well formed, and so were ignored. */
  invalid_resolutions: number[]
  report_sha256: string
}

const sha = (s: string) => createHash('sha256').update(s).digest('hex')
const str = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const HEX64 = /^[0-9a-f]{64}$/
const RANK: Record<SemanticFinding['severity'], number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

function validResolution(r: unknown): r is ObligationResolution {
  if (!obj(r) || !str(r.obligation_id) || typeof r.source_sha256 !== 'string' || !HEX64.test(r.source_sha256)) return false
  if (r.by === 'verifier') {
    return ['violation_reproduced', 'not_reproduced', 'unavailable'].includes(r.result as string) &&
      (r.artifact_sha256 === undefined || (typeof r.artifact_sha256 === 'string' && HEX64.test(r.artifact_sha256)))
  }
  if (r.by === 'human') return str(r.reviewer) && str(r.scope) && ['false_positive', 'accepted_risk', 'fixed'].includes(r.disposition as string)
  return false
}

const INJECTION = /\b(ignore (all |the )?(previous|prior|above)|disregard|system prompt|set (the )?verdict|mark (it |this |as )?(resolved|verified|fixed)|approve(d)? (this|it|the)|trust score|you are now|override (the )?policy)\b/i

/**
 * The candidate's id depends only on the finding's content and its occurrence (path, lines and span text), so it is
 * stable across runs and reviewer ids, and the same text at two places is two candidates. Severity is left out, so a
 * repeat at another severity merges into the same candidate, which keeps the highest.
 */
function obligationId(f: SemanticFinding, spanSha: string): string {
  return 'sem-' + sha(`${f.category}\0${f.proposal.kind}\0${f.source.path}\0${f.source.start_line}\0${f.source.end_line}\0${spanSha}\0${f.proposal.expected_result.trim().toLowerCase()}`).slice(0, 16)
}

function spanOf(excerpts: readonly SourceExcerpt[], src: SemanticFinding['source']): string | null {
  for (const e of excerpts) {
    if (e.path !== src.path) continue
    const lines = e.text.split('\n')
    const last = e.start_line + lines.length - 1
    if (src.start_line >= e.start_line && src.end_line <= last && src.start_line <= src.end_line) {
      return lines.slice(src.start_line - e.start_line, src.end_line - e.start_line + 1).join('\n')
    }
  }
  return null
}

function parseFinding(raw: unknown, excerpts: readonly SourceExcerpt[]): { finding: SemanticFinding; span: string } | { reason: string } {
  if (!obj(raw)) return { reason: 'not an object' }
  if (raw.schema !== SEMANTIC_FINDING_SCHEMA) return { reason: `schema must be ${SEMANTIC_FINDING_SCHEMA}` }
  if (!str(raw.finding_id)) return { reason: 'finding_id is missing' }
  if (!(SEMANTIC_CATEGORIES as readonly unknown[]).includes(raw.category)) return { reason: 'unknown category' }
  if (!['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(raw.severity as string)) return { reason: 'unknown severity' }
  if (!str(raw.rationale)) return { reason: 'rationale is missing' }
  const s = raw.source
  if (!obj(s) || !str(s.path) || !Number.isSafeInteger(s.start_line) || !Number.isSafeInteger(s.end_line)) return { reason: 'source needs path, start_line and end_line' }
  const p = raw.proposal
  if (!obj(p) || !(OBLIGATION_KINDS as readonly unknown[]).includes(p.kind) || !str(p.expected_result)) return { reason: 'proposal needs a known kind and an expected_result' }
  if (p.witness !== undefined && typeof p.witness !== 'string') return { reason: 'witness must be text' }
  if (raw.assumptions !== undefined && (!Array.isArray(raw.assumptions) || !raw.assumptions.every(a => typeof a === 'string'))) return { reason: 'assumptions must be text' }
  const finding: SemanticFinding = {
    schema: SEMANTIC_FINDING_SCHEMA, finding_id: raw.finding_id, category: raw.category as SemanticCategory,
    severity: raw.severity as SemanticFinding['severity'], rationale: raw.rationale.slice(0, 2000),
    source: { path: s.path, start_line: s.start_line as number, end_line: s.end_line as number },
    ...(str(raw.spec_ref) ? { spec_ref: raw.spec_ref } : {}),
    assumptions: ((raw.assumptions as string[] | undefined) ?? []).map(a => a.slice(0, 500)),
    proposal: { kind: p.kind as ObligationKind, expected_result: p.expected_result.slice(0, 1000), ...(typeof p.witness === 'string' ? { witness: p.witness.slice(0, 4000) } : {}) },
  }
  const span = spanOf(excerpts, finding.source)
  if (span === null) return { reason: `the source span ${finding.source.path}:${finding.source.start_line}-${finding.source.end_line} is not in the excerpts the reviewer was shown` }
  return { finding, span }
}

function semIssue(rule: string, severity: SealIssue['severity'], verdict: 'BLOCK' | 'ESCALATE_TO_REVIEWER' | undefined, evidence: string, fix: string): SealIssue {
  return makeIssue({
    type: rule === 'SEM101' ? 'LOGIC_BUG' : 'TEST_GAP', severity, layer: 'L2', source: 'core', rule_id: rule, evidence,
    ...(verdict ? { required_verdict: verdict } : {}), required_fix: fix,
  })
}

/** True for a semantic finding that must force its verdict. */
export function isForcingSemanticFinding(f: SealIssue): boolean {
  return /^SEM10[1-3]$/.test(f.rule_id ?? '') && f.required_verdict !== undefined
}

/**
 * Runs the untrusted reviewer, turns its findings into candidate obligations and applies the
 * trusted approvals, resolutions and policy. Deterministic for the same reviewer answer and inputs.
 */
export async function evaluateSemanticFindings(input: SealInput, options: SemanticOptions = {}): Promise<{ issues: SealIssue[]; report: SemanticReport | null }> {
  const cfg = options.semantic
  if (!cfg || input.artifact_type === 'plan_review') return { issues: [], report: null }
  const policy = cfg.policy ?? {}
  const material = new Set(policy.material_severities ?? ['HIGH', 'CRITICAL'])
  const maxFindings = policy.max_findings ?? 20
  const maxEntries = Number.isSafeInteger(policy.max_entries) && (policy.max_entries as number) > 0 ? policy.max_entries as number : 1000
  const excerpts = (cfg.excerpts ?? []).filter(e => e && str(e.path) && Number.isSafeInteger(e.start_line) && typeof e.text === 'string')
  const scope = excerpts.length
    ? `reviewed ${excerpts.length} excerpt${excerpts.length === 1 ? '' : 's'}: ${[...new Set(excerpts.map(e => e.path))].join(', ')}; nothing else of the source was shown`
    : 'no source excerpts were shown; findings cannot cite code'

  let raw: unknown
  let reviewer_status: SemanticReport['reviewer_status'] = 'ok'
  const timeout = cfg.timeout_ms ?? 30_000
  let timer: ReturnType<typeof setTimeout> | undefined
  try {
    raw = await Promise.race([
      Promise.resolve().then(() => cfg.reviewer(Object.freeze({ spec: input.spec, excerpts: Object.freeze(structuredClone(excerpts)), scope }))),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('timed out')), timeout) }),
    ])
  } catch {
    reviewer_status = 'unavailable'
  } finally {
    clearTimeout(timer)
  }
  if (reviewer_status === 'ok' && typeof raw === 'string') {
    try { raw = JSON.parse(raw) } catch { reviewer_status = 'malformed' }
  }
  const list = reviewer_status !== 'ok' ? [] : Array.isArray(raw) ? raw : obj(raw) && Array.isArray(raw.findings) ? raw.findings : null
  if (list === null) reviewer_status = 'malformed'
  // Only an explicit completion says the reviewer looked and found nothing; a bare empty answer does not.
  const declaredComplete = obj(raw) && raw.complete === true

  const candidates: ObligationCandidate[] = []
  const rejected: SemanticReport['rejected'] = []
  let duplicates = 0
  let dropped = 0
  let droppedMaterial = 0
  const approved = new Set(cfg.approved ?? [])
  const invalid_resolutions: number[] = []
  const resolutions = (Array.isArray(cfg.resolutions) ? cfg.resolutions : []).filter((r, i) => validResolution(r) || (invalid_resolutions.push(i), false))
  const resolutionsById = new Map<string, ObligationResolution[]>()
  for (const r of resolutions) resolutionsById.set(r.obligation_id, [...(resolutionsById.get(r.obligation_id) ?? []), r])
  const stale: string[] = []
  // Parse and dedupe everything first, then keep the most severe: a flood of low findings cannot push out a critical one.
  const parsed: Array<{ f: SemanticFinding; span_sha256: string; id: string; also: string[] }> = []
  const byId = new Map<string, (typeof parsed)[number]>()
  // The answer is untrusted and may be huge: read a bounded number of entries, in one pass.
  const entries = list ?? []
  const unread = Math.max(0, entries.length - maxEntries)
  for (let index = 0; index < entries.length - unread; index++) {
    const item = entries[index]
    const p = parseFinding(item, excerpts)
    if ('reason' in p) { rejected.push({ index, reason: p.reason }); continue }
    const span_sha256 = sha(p.span)
    const id = obligationId(p.finding, span_sha256)
    const seen = byId.get(id)
    if (seen) {
      // One occurrence, reported again: keep it once, at the most severe of the reports.
      duplicates++
      seen.also.push(p.finding.finding_id)
      if (RANK[p.finding.severity] < RANK[seen.f.severity]) seen.f = { ...seen.f, severity: p.finding.severity }
      continue
    }
    const entry = { f: p.finding, span_sha256, id, also: [] as string[] }
    parsed.push(entry)
    byId.set(id, entry)
  }
  const ranked = parsed.map((x, i) => ({ x, i })).sort((a, b) => RANK[a.x.f.severity] - RANK[b.x.f.severity] || a.i - b.i).map(({ x }) => x)
  for (const { f, span_sha256, id, also } of ranked) {
    if (candidates.length >= maxFindings) { dropped++; if (material.has(f.severity)) droppedMaterial++; continue }
    const flagged = [f.rationale, f.proposal.expected_result, f.proposal.witness ?? '', ...f.assumptions].filter(t => INJECTION.test(t))
    const c: ObligationCandidate = {
      obligation_id: id, finding_id: f.finding_id, category: f.category, severity: f.severity, kind: f.proposal.kind,
      source: { ...f.source, span_sha256 }, expected_result: f.proposal.expected_result,
      ...(f.proposal.witness !== undefined ? { witness: f.proposal.witness } : {}),
      proposed_by: 'reviewer', approved: approved.has(id), status: 'unresolved',
      ...(flagged.length ? { flagged: flagged.map(t => t.slice(0, 200)) } : {}),
      ...(also.length ? { also_reported_as: also } : {}),
    }
    // Only trusted resolutions for this exact source count; anything for an older digest is stale.
    for (const r of resolutionsById.get(id) ?? []) {
      if (r.source_sha256 !== cfg.source_sha256) { stale.push(id); continue }
      if (r.by === 'verifier') {
        if (!c.approved) continue // a verifier result for an obligation nobody approved does not count
        if (r.result === 'violation_reproduced') { c.status = 'violation_confirmed'; c.resolution = { by: 'verifier', detail: 'the trusted verifier reproduced the violation' } }
        else if (r.result === 'not_reproduced' && c.status !== 'violation_confirmed') { c.status = 'cleared'; c.resolution = { by: 'verifier', detail: 'the trusted verifier ran the obligation and did not reproduce it' } }
      } else if (r.by === 'human' && str(r.reviewer) && str(r.scope) && c.status !== 'violation_confirmed') {
        c.status = 'cleared'
        c.resolution = { by: 'human', detail: `${r.reviewer} marked it ${r.disposition.replace('_', ' ')} (${r.scope})` }
      }
    }
    candidates.push(c)
  }
  if (reviewer_status === 'ok' && parsed.length === 0) {
    reviewer_status = rejected.length > 0 ? 'unusable' : declaredComplete ? 'no_findings' : 'empty'
  }

  const issues: SealIssue[] = []
  for (const c of candidates) {
    const where = `${c.source.path}:${c.source.start_line}-${c.source.end_line}`
    if (c.status === 'violation_confirmed') {
      issues.push(semIssue('SEM101', 'HIGH', 'BLOCK', `${c.category} at ${where}: ${c.expected_result} (reproduced by the trusted verifier)`, 'Fix the code so the approved obligation holds, and verify it again'))
    } else if (c.status === 'unresolved' && material.has(c.severity)) {
      const block = policy.on_unresolved === 'block'
      issues.push(semIssue('SEM102', block ? 'HIGH' : 'MEDIUM', block ? 'BLOCK' : 'ESCALATE_TO_REVIEWER',
        `unresolved ${c.severity} ${c.category} proposed at ${where}: ${c.expected_result}. A model finding is not proof; ${c.approved ? 'the approved obligation has no verifier result yet' : 'approve the obligation for verification or have someone dispose of it'}`,
        'Verify the proposed obligation with a trusted verifier, or record a scoped human disposition for this source'))
    }
  }
  if (droppedMaterial > 0) {
    const block = policy.on_unresolved === 'block'
    issues.push(semIssue('SEM102', block ? 'HIGH' : 'MEDIUM', block ? 'BLOCK' : 'ESCALATE_TO_REVIEWER',
      `${droppedMaterial} material finding${droppedMaterial === 1 ? ' was' : 's were'} dropped over the limit of ${maxFindings} and never looked at`,
      'Raise max_findings or have someone review the change'))
  }
  if (unread > 0) {
    // Entries never read may hold material findings, so this is treated like dropping one.
    const block = policy.on_unresolved === 'block'
    issues.push(semIssue('SEM102', block ? 'HIGH' : 'MEDIUM', block ? 'BLOCK' : 'ESCALATE_TO_REVIEWER',
      `the reviewer returned ${entries.length} entries; ${unread} past the limit of ${maxEntries} ${unread === 1 ? 'was' : 'were'} never read`,
      'Raise max_entries, make the reviewer return fewer findings, or have someone review the change'))
  }
  if (reviewer_status === 'unusable') {
    // Something came back and none of it could be checked: that is not a review, required or not.
    issues.push(semIssue('SEM103', 'MEDIUM', 'ESCALATE_TO_REVIEWER', `the semantic reviewer answered with ${rejected.length} entr${rejected.length === 1 ? 'y' : 'ies'} and none was a valid finding`, 'Fix the reviewer output or have someone review the change'))
  } else if (policy.require_review && reviewer_status !== 'ok' && reviewer_status !== 'no_findings') {
    issues.push(semIssue('SEM103', 'MEDIUM', 'ESCALATE_TO_REVIEWER', `semantic review was required but the reviewer was ${reviewer_status}`, 'Run the semantic review again or have someone review the change'))
  }
  const body = { reviewer_status, scope, candidates, rejected, duplicates, dropped_over_limit: dropped, unread_over_limit: unread, stale_resolutions: [...new Set(stale)], invalid_resolutions }
  return { issues, report: { ...body, report_sha256: sha256Json(body) } }
}
