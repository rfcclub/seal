/**
 * Issue #23: the L2 (LLM reviewer) contract. The policy, set by trusted code or the operator's
 * command line, decides what the reviewer's findings mean:
 *
 * - off: the reviewer is never called.
 * - optional (default): findings are advisory. They keep their severity but never block, so a
 *   PASS never holds blocking issues. A failure keeps the deterministic verdict.
 * - required: the review must complete. MEDIUM or higher findings block and escalate to a
 *   reviewer. A missing adapter, a failure, invalid output, or a review the pipeline cannot run
 *   (plan mode) escalates with finding L2REQ. The heuristic score cannot skip it.
 *
 * Nothing here can lower a verdict: callers combine with worstOf, so a deterministic BLOCK stays.
 */
import type { LLMSignals, RiskLevel, SealIssue } from '../types.js'
import { makeIssue } from '../types.js'
import { HeuristicScorer } from './heuristic-scorer.js'
import { LLMReviewerError, LLM_REVIEWER_ERROR_CODES, llmReviewerErrorMessage, type LLMReviewerErrorCode } from '../errors.js'

export type L2Policy = 'off' | 'optional' | 'required'
export type L2Status = 'NOT_CONFIGURED' | 'OFF' | 'SKIPPED' | 'COMPLETED' | 'FAILED' | 'NOT_SUPPORTED'
export const L2_POLICIES: readonly L2Policy[] = ['off', 'optional', 'required']

export interface L2ReviewReport {
  status: L2Status
  policy: L2Policy
  mode: 'always' | 'auto'
  /** Name given to withLLM, or the built-in reviewer's "model at host". */
  adapter?: string
  skip_reason?: string
  /** Why the review failed, in Seal's own words: never the provider's or the model's text. */
  error?: string
  /** key_missing, timeout, network, http_error, no_content, invalid_json, invalid_response or reviewer_error. */
  error_code?: string
  /** The provider's HTTP status, for error_code http_error. */
  http_status?: number
  /** Findings the reviewer's signals became (after bounding). */
  findings: number
  /** True when lists or texts were cut to the bounds below. */
  truncated?: boolean
}

export const L2_MAX_ITEMS = 20
export const L2_MAX_TEXT = 500
const RISKS: readonly RiskLevel[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
const LISTS = ['suspected_issues', 'missing_requirements', 'possible_edge_cases', 'evidence_gaps'] as const

/** Signals after validation and bounding. */
export type BoundedSignals = LLMSignals

export type ValidationResult =
  | { ok: true; signals: BoundedSignals; truncated: boolean }
  | { ok: false; error: string }

/**
 * Checks the reviewer's output against the schema and cuts it to the bounds. Every field is
 * required (review on #90): an empty object is not an empty review, so a provider that sends
 * nothing usable cannot complete a required review. An empty review lists four empty lists.
 */
export function validateLLMSignals(raw: unknown): ValidationResult {
  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'invalid reviewer output: not an object' }
  }
  const r = raw as Record<string, unknown>
  let truncated = false
  const out = { suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [] } as Omit<BoundedSignals, 'confidence' | 'risk_guess'> & Partial<BoundedSignals>
  for (const field of LISTS) {
    const v = r[field]
    if (v === undefined || v === null) return { ok: false, error: `invalid reviewer output: ${field} is missing` }
    if (!Array.isArray(v)) return { ok: false, error: `invalid reviewer output: ${field} is not a list` }
    if (v.some(x => typeof x !== 'string')) return { ok: false, error: `invalid reviewer output: ${field} holds a non-text item` }
    const texts = (v as string[]).map(s => s.trim()).filter(Boolean)
    if (texts.length > L2_MAX_ITEMS) truncated = true
    out[field] = texts.slice(0, L2_MAX_ITEMS).map(s => {
      if (s.length <= L2_MAX_TEXT) return s
      truncated = true
      return s.slice(0, L2_MAX_TEXT) + '…'
    })
  }
  if (r.confidence === undefined || r.confidence === null) return { ok: false, error: 'invalid reviewer output: confidence is missing' }
  {
    if (typeof r.confidence !== 'number' || !Number.isFinite(r.confidence) || r.confidence < 0 || r.confidence > 1) {
      return { ok: false, error: 'invalid reviewer output: confidence is not a number from 0 to 1' }
    }
    out.confidence = r.confidence
  }
  if (r.risk_guess === undefined || r.risk_guess === null) return { ok: false, error: 'invalid reviewer output: risk_guess is missing' }
  {
    if (typeof r.risk_guess !== 'string' || !(RISKS as readonly string[]).includes(r.risk_guess)) {
      return { ok: false, error: 'invalid reviewer output: risk_guess is not LOW, MEDIUM, HIGH or CRITICAL' }
    }
    out.risk_guess = r.risk_guess as RiskLevel
  }
  return { ok: true, signals: out as BoundedSignals, truncated }
}

export interface L2Failure { error: string; error_code: string; http_status?: number }

/**
 * What a reviewer failure may say in the verdict (reviews on #90 and #91). No exception message
 * is ever kept, an LLMReviewerError's included: its message is mutable and an adapter or wrapper
 * may add provider text to it. The verdict gets a code from the fixed list, a status that is a
 * whole number from 100 to 599, and Seal's own wording built from those two. Anything else is
 * reviewer_error.
 */
export function reviewerFailure(e: unknown): L2Failure {
  if (e instanceof LLMReviewerError) {
    const code = (e as { code?: unknown }).code
    if (typeof code === 'string' && (LLM_REVIEWER_ERROR_CODES as readonly string[]).includes(code)) {
      const s = (e as { status?: unknown }).status
      const status = typeof s === 'number' && Number.isInteger(s) && s >= 100 && s <= 599 ? s : undefined
      return { error: llmReviewerErrorMessage(code as LLMReviewerErrorCode, status), error_code: code, ...(status !== undefined ? { http_status: status } : {}) }
    }
  }
  return { error: 'the LLM reviewer threw an error', error_code: 'reviewer_error' }
}

export type L2Decision = { run: true } | { run: false; status: L2Status; skip_reason?: string }

/** Whether to call the reviewer. Only an optional review may be skipped on the heuristic score. */
export function decideL2Run(p: { policy: L2Policy; mode: 'always' | 'auto'; score: number; hasAdapter: boolean }): L2Decision {
  if (p.policy === 'off') return { run: false, status: 'OFF' }
  if (!p.hasAdapter) return { run: false, status: 'NOT_CONFIGURED' }
  if (p.policy === 'optional' && p.mode === 'auto' && !HeuristicScorer.isAmbiguous(p.score)) {
    return { run: false, status: 'SKIPPED', skip_reason: `heuristic score confident enough (auto mode, score=${p.score})` }
  }
  return { run: true }
}

/**
 * Sets is_blocking on the reviewer's findings by policy: required makes MEDIUM or higher block,
 * optional makes none block. Severity is kept so consumers still see how serious it was.
 */
export function applyL2Policy(issues: SealIssue[], policy: L2Policy): SealIssue[] {
  return issues.map(i => ({
    ...i,
    is_blocking: policy === 'required' && (i.severity === 'MEDIUM' || i.severity === 'HIGH' || i.severity === 'CRITICAL'),
    ...(policy === 'required' && i.severity !== 'LOW' ? { required_verdict: 'ESCALATE_TO_REVIEWER' as const } : {}),
  }))
}

/** The finding a required review that did not complete adds. */
export function l2RequiredIssue(report: L2ReviewReport): SealIssue | null {
  if (report.policy !== 'required' || report.status === 'COMPLETED') return null
  const why: Record<L2Status, string> = {
    NOT_CONFIGURED: 'no LLM reviewer is registered',
    OFF: 'the reviewer is off',
    SKIPPED: 'the review was skipped',
    FAILED: `the reviewer failed${report.error ? ` (${report.error})` : ''}`,
    NOT_SUPPORTED: 'this review mode does not run an L2 review',
    COMPLETED: '',
  }
  return {
    ...makeIssue({
      type: 'MISSING_EVIDENCE', severity: 'HIGH', layer: 'L2', source: 'core', rule_id: 'L2REQ',
      evidence: `Required L2 review did not complete: ${why[report.status]}`,
      suggested_fix: 'Register a working reviewer, or have a person review the semantic correctness',
    }),
    required_verdict: 'ESCALATE_TO_REVIEWER',
  }
}
