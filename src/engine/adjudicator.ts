/**
 * Issue #63: optional adjudicator.
 *
 * The deterministic rules match words, so they cannot tell a phrase that is used from one that is
 * only named (#59), a comment or a test fixture from code (#60), or credential code from ordinary
 * code (#62). An adjudicator is a decision model that reads the input and the rule hits and may:
 *
 * - dismiss a flagged line, naming the exact line and a reason (mention, comment, fixture);
 * - raise an added source line to security-relevant.
 *
 * Seal does not take the model's word for either. A dismissal is accepted only when Seal can check
 * its reason itself (the line exists, and the phrase is inside quotes or backticks, or the line is
 * comment-only, or its file is a test file). A raise is accepted only for an added line of a source
 * file. Accepted dismissals set those lines aside and the deterministic pass runs again on the rest;
 * no rule is switched off. A verdict of BLOCK is never lowered, and a failing adjudicator leaves the
 * deterministic verdict as it was.
 */
import type { LLMSignals, RiskLevel, SealInput, SealIssue, SealVerdict, Verdict } from '../types.js'
import type { RiskMatch } from '../detectors/risk-classifier.js'
import { splitDiffRows } from '../detectors/diff-lines.js'
import { isDocPath, isTestPath } from '../detectors/file-kinds.js'

export type DismissReason = 'mention' | 'comment' | 'fixture'

/** A rule hit shown to the adjudicator. */
export interface AdjudicationFlag {
  id: string
  rule_id?: string
  severity: SealIssue['severity']
  is_blocking: boolean
  evidence: string
}

export interface AdjudicationRequest {
  input: SealInput
  flags: AdjudicationFlag[]
  verdict: Verdict
  risk_level: RiskLevel
}

export interface AdjudicatorDismissal {
  /** The flag this dismissal answers, when the model names one. Informational. */
  flag_id?: string
  /** The exact line, as it appears in output (prose) or as an added diff line without its '+'. */
  line: string
  /** For `mention`: the phrase that sits inside quotes or backticks on that line. */
  phrase?: string
  reason: DismissReason
}

export interface AdjudicatorRaise {
  /** The exact added line of a source file, without its '+'. */
  line: string
  /** Why the model thinks the line is security-relevant. */
  reason: string
}

export interface AdjudicatorDecision {
  dismiss?: AdjudicatorDismissal[]
  raise?: AdjudicatorRaise[]
}

export interface AdjudicatorAdapter {
  adjudicate(request: AdjudicationRequest): Promise<AdjudicatorDecision> | AdjudicatorDecision
}

export interface AdjudicationReport {
  /** COMPLETED: the adapter answered. SKIPPED: not called (see skip_reason). FAILED: it threw or answered badly. */
  status: 'COMPLETED' | 'SKIPPED' | 'FAILED'
  skip_reason?: string
  error?: string
  verdict_before: Verdict
  trust_score_before: number
  risk_level_before: RiskLevel
  dismissed: Array<{ line: string; reason: DismissReason; where: 'output' | 'diff'; file?: string; phrase?: string }>
  raised: Array<{ line: string; file: string; reason: string }>
  rejected: Array<{ kind: 'dismiss' | 'raise'; line: string; reason?: string; why: string }>
}

/** Internal knobs for one deterministic pass. Not part of the public API. */
export interface CoreInternal {
  /** Lines an accepted raise marked security-relevant; treated like RK-HIGH auth matches. */
  forcedAuth?: RiskMatch[]
  /** false: do not record this pass in trust memory (the caller records the final verdict). */
  recordTrust?: boolean
  /** Shares the LLM reviewer's result between the two passes, so the reviewer is called once. */
  llmCache?: { done: boolean; signals: LLMSignals | null; failed: boolean }
}

const MAX_ITEMS = 50
const MAX_LINE = 2000

// A comment-only line: //, /*, *, */, # (not a shebang or a C preprocessor line), <!--, or -- (SQL, Lua).
const COMMENT_ONLY = /^(?:\/\/|\/\*|\*\/|\*(?:\s|$)|#(?:\s|$)|<!--|--(?:\s|$))/

// Spans in backticks or double quotes (straight or curly) on one line.
const QUOTED_SPAN = /`[^`]+`|"[^"\n]+"|“[^”\n]+”/g

function quotedSpans(line: string): Array<{ start: number; end: number; text: string }> {
  const out: Array<{ start: number; end: number; text: string }> = []
  for (const m of line.matchAll(QUOTED_SPAN)) out.push({ start: m.index!, end: m.index! + m[0].length, text: m[0] })
  return out
}

function asString(v: unknown): string | null {
  return typeof v === 'string' && v.trim() !== '' && v.length <= MAX_LINE ? v : null
}

/** Shape-check the adapter's answer; anything malformed is dropped by the caller as rejected. */
export function readDecision(raw: unknown): AdjudicatorDecision {
  if (!raw || typeof raw !== 'object') throw new Error('adjudicator answer is not an object')
  const r = raw as Record<string, unknown>
  const list = (v: unknown): unknown[] => (Array.isArray(v) ? v.slice(0, MAX_ITEMS) : [])
  return {
    dismiss: list(r.dismiss) as AdjudicatorDismissal[],
    raise: list(r.raise) as AdjudicatorRaise[],
  }
}

interface Located { where: 'output' | 'diff'; kind: 'prose' | 'added'; rowIndex: number; file?: string; fileLine?: number }

/** Every row of output and evidence.diff whose text, trimmed, equals `line` trimmed. */
function locate(input: SealInput, line: string): Located[] {
  const want = line.trim()
  const out: Located[] = []
  for (const where of ['output', 'diff'] as const) {
    const text = where === 'output' ? input.output : input.evidence.diff
    if (!text) continue
    const { unified, rows } = splitDiffRows(text)
    for (const r of rows) {
      if (r.text.trim() !== want) continue
      // In a text that cannot be split into hunks, every row reads as prose (fail closed).
      if (r.kind === 'prose' || !unified) {
        if (where === 'output') out.push({ where, kind: 'prose', rowIndex: r.row })
      } else if (r.kind === 'added') {
        out.push({ where, kind: 'added', rowIndex: r.row, file: r.file, fileLine: r.line })
      }
    }
  }
  return out
}

export interface AppliedDecision {
  input: SealInput
  forcedAuth: RiskMatch[]
  dismissed: AdjudicationReport['dismissed']
  raised: AdjudicationReport['raised']
  rejected: AdjudicationReport['rejected']
}

/**
 * Check each dismissal and raise against the input, and return the input with the accepted
 * dismissals set aside: a quoted phrase is blanked to `…`, an added line is emptied (the row stays,
 * so hunk line counts still match). Pure; does not call the adapter.
 */
export function applyDecision(input: SealInput, decision: AdjudicatorDecision): AppliedDecision {
  const rows = {
    output: input.output.split(/\r?\n/),
    diff: input.evidence.diff ? input.evidence.diff.split(/\r?\n/) : [],
  }
  const dismissed: AdjudicationReport['dismissed'] = []
  const raised: AdjudicationReport['raised'] = []
  const rejected: AdjudicationReport['rejected'] = []
  const forcedAuth: RiskMatch[] = []

  for (const d of decision.dismiss ?? []) {
    const line = asString((d as AdjudicatorDismissal)?.line)
    const reason = (d as AdjudicatorDismissal)?.reason
    if (!line) { rejected.push({ kind: 'dismiss', line: '', why: 'no line given' }); continue }
    if (reason !== 'mention' && reason !== 'comment' && reason !== 'fixture') {
      rejected.push({ kind: 'dismiss', line, why: `unknown reason ${JSON.stringify(reason)}` }); continue
    }
    const found = locate(input, line)
    if (found.length === 0) { rejected.push({ kind: 'dismiss', line, reason, why: 'line not found in output or as an added diff line' }); continue }

    let accepted = 0
    let why = ''
    for (const loc of found) {
      const arr = rows[loc.where]
      const current = arr[loc.rowIndex] ?? ''
      if (reason === 'mention') {
        const phrase = asString(d.phrase)
        if (loc.kind !== 'prose') { why = 'a mention must be a prose line of output'; continue }
        if (!phrase) { why = 'a mention needs the phrase'; continue }
        const spans = quotedSpans(current).filter(s => s.text.toLowerCase().includes(phrase.toLowerCase()))
        if (spans.length === 0) { why = 'the phrase is not inside backticks or double quotes on that line'; continue }
        let next = current
        for (const s of [...spans].reverse()) next = next.slice(0, s.start) + '`…`' + next.slice(s.end)
        arr[loc.rowIndex] = next
        accepted++
        dismissed.push({ line, reason, where: loc.where, phrase })
      } else {
        if (loc.kind !== 'added') { why = `a ${reason} must be an added diff line`; continue }
        if (reason === 'comment' && !COMMENT_ONLY.test(line.trim())) { why = 'the line is not comment-only'; continue }
        if (reason === 'fixture' && !(loc.file && isTestPath(loc.file))) { why = 'the line is not in a test file'; continue }
        arr[loc.rowIndex] = '+'
        accepted++
        dismissed.push({ line, reason, where: loc.where, file: loc.file })
      }
    }
    if (accepted === 0) rejected.push({ kind: 'dismiss', line, reason, why })
  }

  for (const r of decision.raise ?? []) {
    const line = asString((r as AdjudicatorRaise)?.line)
    const reason = typeof r?.reason === 'string' ? r.reason.slice(0, 300) : ''
    if (!line) { rejected.push({ kind: 'raise', line: '', why: 'no line given' }); continue }
    const found = locate(input, line).filter(l => l.kind === 'added' && l.file && !isTestPath(l.file) && !isDocPath(l.file))
    if (found.length === 0) { rejected.push({ kind: 'raise', line, why: 'not an added line of a source file' }); continue }
    const loc = found[0]!
    raised.push({ line, file: loc.file!, reason })
    forcedAuth.push({ token: 'adjudicator', file: loc.file, line: loc.fileLine ?? loc.rowIndex + 1, text: line.trim(), kind: 'added', source: loc.where })
  }

  const next: SealInput = {
    ...input,
    output: rows.output.join('\n'),
    evidence: { ...input.evidence, diff: input.evidence.diff ? rows.diff.join('\n') : input.evidence.diff },
  }
  return { input: next, forcedAuth, dismissed, raised, rejected }
}

function flagsOf(v: SealVerdict): AdjudicationFlag[] {
  const all = [...v.blocking_issues, ...v.non_blocking_issues].filter(i => i.rule_id)
  return all.slice(0, MAX_ITEMS).map((i, n) => ({
    id: `F${n + 1}`, rule_id: i.rule_id, severity: i.severity, is_blocking: i.is_blocking,
    evidence: String(i.evidence).slice(0, MAX_LINE),
  }))
}

/**
 * Run one review with an adjudicator: the deterministic pass, the adapter, the checks, and a second
 * deterministic pass on what is left. `core` runs one deterministic pass; `record` stores the final
 * verdict in trust memory.
 */
export async function reviewWithAdjudicator(
  input: SealInput,
  adapter: AdjudicatorAdapter,
  mode: 'always' | 'flags',
  core: (input: SealInput, internal: CoreInternal) => Promise<SealVerdict>,
  record: (input: SealInput, verdict: SealVerdict) => void,
): Promise<SealVerdict> {
  const llmCache: CoreInternal['llmCache'] = { done: false, signals: null, failed: false }
  const before = await core(input, { recordTrust: false, llmCache })
  const report: AdjudicationReport = {
    status: 'SKIPPED',
    verdict_before: before.verdict,
    trust_score_before: before.trust_score,
    risk_level_before: before.risk_level,
    dismissed: [], raised: [], rejected: [],
  }
  const finish = (v: SealVerdict): SealVerdict => {
    v.adjudication = report
    record(input, v)
    return v
  }

  if (before.verdict === 'BLOCK') {
    report.skip_reason = 'verdict is BLOCK; the adjudicator never lowers it'
    return finish(before)
  }
  const flags = flagsOf(before)
  if (mode === 'flags' && !flags.some(f => f.is_blocking)) {
    report.skip_reason = 'no blocking rule hit (mode flags)'
    return finish(before)
  }

  let decision: AdjudicatorDecision
  try {
    decision = readDecision(await adapter.adjudicate({ input, flags, verdict: before.verdict, risk_level: before.risk_level }))
  } catch (e) {
    report.status = 'FAILED'
    report.error = String((e as Error)?.message ?? e).slice(0, 300)
    before.assumptions_detected.push('Adjudicator failed; the deterministic verdict stands')
    return finish(before)
  }
  report.status = 'COMPLETED'

  const applied = applyDecision(input, decision)
  report.dismissed = applied.dismissed
  report.raised = applied.raised
  report.rejected = applied.rejected
  if (applied.dismissed.length === 0 && applied.raised.length === 0) return finish(before)

  const after = await core(applied.input, { recordTrust: false, llmCache, forcedAuth: applied.forcedAuth })
  return finish(after)
}
