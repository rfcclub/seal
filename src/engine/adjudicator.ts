/**
 * Issue #63: optional adjudicator.
 *
 * The deterministic rules match words, so they cannot tell a phrase that is used from one that is
 * only named (#59), a comment or a test fixture from code (#60), or credential code from ordinary
 * code (#62). An adjudicator is a decision model that reads the input and the rule hits and may:
 *
 * - dismiss one rule hit, naming the rule, the exact line and a reason (mention, comment, fixture);
 * - raise an added source line to security-relevant.
 *
 * Seal does not take the model's word for either. Each dismissal is bound to one rule occurrence:
 * the rule must have fired in the deterministic pass, Seal must have an occurrence-level check for
 * that rule, and the check must hold (the phrase sits in quotes or backticks on that prose line; the
 * added line is comment-only; the added line is in a test file). An accepted dismissal sets aside
 * that one occurrence for that one rule; the input is not edited and every other rule still reads
 * the line. A raise is accepted only for an added line of a source file.
 *
 * The deterministic verdict is the floor by default: accepted dismissals are recorded as advice and
 * change nothing. Only an operator who passes `applyDismissals: true` (trusted code, never the
 * reviewed input) lets them lower a verdict, and even then BLOCK is never lowered. Raises only
 * tighten. A failing adjudicator leaves the deterministic verdict as it was.
 */
import type { LLMSignals, RiskLevel, SealInput, SealIssue, SealVerdict, Verdict } from '../types.js'
import { maxVerdict } from '../types.js'
import type { RiskLineExclusion, RiskMatch } from '../detectors/risk-classifier.js'
import { highRiskToken } from '../detectors/risk-classifier.js'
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
  /** The rule whose hit this dismissal answers. Required; it must be a rule that fired. */
  rule_id: string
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

export interface WithAdjudicatorOptions {
  /** 'always' (default): every code review that is not BLOCK. 'flags': only when a blocking rule fired. */
  mode?: 'always' | 'flags'
  /**
   * false (default): accepted dismissals are advice; the deterministic verdict is the floor.
   * true: accepted dismissals set their occurrences aside and the verdict may go down (never from
   * BLOCK). Set it only from trusted code, as with `operatorLowRisk`.
   */
  applyDismissals?: boolean
}

export interface AdjudicationReport {
  /** COMPLETED: the adapter answered. SKIPPED: not called (see skip_reason). FAILED: it threw or answered badly. */
  status: 'COMPLETED' | 'SKIPPED' | 'FAILED'
  skip_reason?: string
  error?: string
  /** Whether accepted dismissals changed the review (applyDismissals) or were kept as advice. */
  dismissals_applied: boolean
  verdict_before: Verdict
  trust_score_before: number
  risk_level_before: RiskLevel
  dismissed: Array<{ rule_id: string; line: string; reason: DismissReason; where: 'output' | 'diff'; file?: string; phrase?: string }>
  raised: Array<{ line: string; file: string; reason: string }>
  rejected: Array<{ kind: 'dismiss' | 'raise'; rule_id?: string; line: string; reason?: string; why: string }>
}

/** Rule occurrences set aside for one pass. The input itself is never edited. */
export interface Suppressions {
  /** Added lines whose RK-HIGH match is set aside (TW205 and the auth risk flag only). */
  riskLines: RiskLineExclusion[]
  /** Spans of output whose claim (E001-E004) or claim-wording (CL-B..E) hit is set aside, per rule. */
  spans: Array<{ rule_id: string; start: number; end: number }>
}

/** Internal knobs for one deterministic pass. Not part of the public API. */
export interface CoreInternal {
  /** Lines an accepted raise marked security-relevant; treated like RK-HIGH auth matches. */
  forcedAuth?: RiskMatch[]
  /** Rule occurrences accepted dismissals set aside (applyDismissals only). */
  suppress?: Suppressions
  /** false: do not record this pass in trust memory (the caller records the final verdict). */
  recordTrust?: boolean
  /** Shares the LLM reviewer's result between the two passes, so the reviewer is called once. */
  llmCache?: { done: boolean; signals: LLMSignals | null; failed: boolean }
  /** Shares trusted verifiers' answers between the two passes, so each verifier is asked once per review. */
  evidenceCache?: Map<string, Promise<unknown>>
}

/**
 * Rules with an occurrence-level check, and the reasons each accepts. E001-E004 are claims and
 * CL-B01..CL-E02 claim wording, each found at a span of output; TW205 is set by RK-HIGH matches on
 * added lines. Any other rule fires on the text as a whole (CL402, AX501, AX502, RK-CRITICAL) or on
 * no single line (TW201, TW203), so Seal cannot bind a dismissal to one occurrence of it.
 */
const MENTION_RULE = /^(?:E00[1-4]|CL-[BCDE]0[12])$/
const LINE_RULES = new Set(['TW205'])

const MAX_ITEMS = 50
const MAX_LINE = 2000

type CommentStyle = { line: string[]; block: boolean; html: boolean }

const C_LIKE: CommentStyle = { line: ['//'], block: true, html: false }
const HASH: CommentStyle = { line: ['#'], block: false, html: false }
const DASH: CommentStyle = { line: ['--'], block: false, html: false }
const MARKUP: CommentStyle = { line: [], block: false, html: true }

// Comment syntax by file extension. A file Seal does not know gets no comment dismissal (fail closed).
const STYLE_BY_EXT: Record<string, CommentStyle> = {
  ...Object.fromEntries(['ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs', 'c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'cs', 'java',
    'kt', 'kts', 'go', 'rs', 'swift', 'scala', 'dart', 'css', 'scss', 'less'].map(e => [e, C_LIKE])),
  php: { line: ['//', '#'], block: true, html: false },
  ...Object.fromEntries(['py', 'rb', 'sh', 'bash', 'zsh', 'yml', 'yaml', 'toml', 'pl', 'r'].map(e => [e, HASH])),
  ...Object.fromEntries(['sql', 'lua', 'hs'].map(e => [e, DASH])),
  ...Object.fromEntries(['html', 'htm', 'xml', 'svg', 'vue', 'svelte'].map(e => [e, MARKUP])),
}

function styleOf(file: string | undefined): CommentStyle | null {
  const m = file ? /\.([A-Za-z0-9]+)$/.exec(file) : null
  return m ? STYLE_BY_EXT[m[1]!.toLowerCase()] ?? null : null
}

// Nothing but whitespace after the first `close` in `rest` (or no `close` at all: the block goes on).
function closesAtEnd(rest: string, close: string): boolean {
  const i = rest.indexOf(close)
  return i === -1 || rest.slice(i + close.length).trim() === ''
}

// A row that starts a block comment and leaves it open: it begins with the opener, with no terminator after.
function opensBlock(row: string): boolean {
  const t = row.trim()
  return t.startsWith('/*') && !t.slice(2).includes('*/')
}

// Whether the whole added line is a comment in the language of `file`, so no code runs on it.
// The markers come from the file's extension; an unknown file has none. A line comment marker must
// start the line. A block opener or "<!--" counts only when nothing but whitespace follows its
// terminator on the line; a line that starts with a block terminator only when nothing follows it.
// A "*" continuation counts only inside a proven block: the rows above it in the new file are "*"
// continuations back to a row that starts with a block opener and leaves it open (a marker inside
// a line comment or after code does not count). `before` is those rows, nearest first.
export function isCommentOnly(line: string, before: string[], file: string | undefined): boolean {
  const style = styleOf(file)
  if (!style) return false
  const t = line.trim()
  if (style.line.some(m => t.startsWith(m))) return true
  if (style.html && t.startsWith('<!--')) return closesAtEnd(t.slice(4), '-->')
  if (!style.block) return false
  if (t.startsWith('/*')) return closesAtEnd(t.slice(2), '*/')
  if (t.startsWith('*/')) return t.slice(2).trim() === ''
  if (/^\*(?:\s|$)/.test(t)) {
    if (!closesAtEnd(t.slice(1), '*/')) return false
    for (const prev of before) {
      if (opensBlock(prev)) return true
      const p = prev.trim()
      if (!/^\*(?:\s|$)/.test(p) || p.includes('*/')) return false
    }
    return false
  }
  return false
}

/** The rows above `rowIndex` in the new file of its hunk (added and context), nearest first. */
function rowsAbove(text: string, rowIndex: number): string[] {
  const rows = splitDiffRows(text).rows
  const at = rows.findIndex(r => r.row === rowIndex)
  const out: string[] = []
  for (let i = at - 1; i >= 0; i--) {
    const r = rows[i]!
    if (r.kind === 'removed') continue
    if (r.kind !== 'added' && r.kind !== 'context') break
    out.push(r.text)
  }
  return out
}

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

/** Offset in `text` where each row (split on \r?\n) starts. */
function rowStarts(text: string): number[] {
  const starts = [0]
  for (const m of text.matchAll(/\r?\n/g)) starts.push(m.index! + m[0].length)
  return starts
}

/** The quoted text a flag's evidence names: the first "..." in it (E00x and CL-* evidence). */
function flaggedPhrase(flag: AdjudicationFlag): string | null {
  const m = /"([^"\n]+)"/.exec(flag.evidence)
  return m ? m[1]! : null
}

export interface CheckedDecision {
  forcedAuth: RiskMatch[]
  suppress: Suppressions
  dismissed: AdjudicationReport['dismissed']
  raised: AdjudicationReport['raised']
  rejected: AdjudicationReport['rejected']
}

/**
 * Check each dismissal and raise against the input and the rule hits of the deterministic pass.
 * An accepted dismissal becomes a suppression of one rule at one place; the input is not edited.
 * Pure; does not call the adapter.
 */
export function checkDecision(input: SealInput, decision: AdjudicatorDecision, flags: AdjudicationFlag[]): CheckedDecision {
  const rows = input.output.split(/\r?\n/)
  const starts = rowStarts(input.output)
  const dismissed: AdjudicationReport['dismissed'] = []
  const raised: AdjudicationReport['raised'] = []
  const rejected: AdjudicationReport['rejected'] = []
  const forcedAuth: RiskMatch[] = []
  const suppress: Suppressions = { riskLines: [], spans: [] }

  for (const d of decision.dismiss ?? []) {
    const line = asString((d as AdjudicatorDismissal)?.line)
    const reason = (d as AdjudicatorDismissal)?.reason
    const ruleId = asString((d as AdjudicatorDismissal)?.rule_id)
    const reject = (why: string): void => { rejected.push({ kind: 'dismiss', rule_id: ruleId ?? undefined, line: line ?? '', reason, why }) }
    if (!line) { reject('no line given'); continue }
    if (!ruleId) { reject('no rule_id given; a dismissal answers one rule'); continue }
    if (reason !== 'mention' && reason !== 'comment' && reason !== 'fixture') { reject(`unknown reason ${JSON.stringify(reason)}`); continue }
    const hits = flags.filter(f => f.rule_id === ruleId)
    if (hits.length === 0) { reject(`${ruleId} did not fire in this review`); continue }
    if (reason === 'mention' && !MENTION_RULE.test(ruleId)) {
      reject(`Seal cannot bind a mention to one occurrence of ${ruleId}; kept as advice only`); continue
    }
    if (reason !== 'mention' && !LINE_RULES.has(ruleId)) {
      reject(`Seal cannot bind a ${reason} to one occurrence of ${ruleId}; kept as advice only`); continue
    }
    const found = locate(input, line)
    if (found.length === 0) { reject('line not found in output or as an added diff line'); continue }

    let accepted = 0
    let why = ''
    for (const loc of found) {
      if (reason === 'mention') {
        const phrase = asString(d.phrase)
        if (loc.kind !== 'prose') { why = 'a mention must be a prose line of output'; continue }
        if (!phrase) { why = 'a mention needs the phrase'; continue }
        const current = rows[loc.rowIndex] ?? ''
        const spans = quotedSpans(current).filter(s => s.text.toLowerCase().includes(phrase.toLowerCase()))
        if (spans.length === 0) { why = 'the phrase is not inside backticks or double quotes on that line'; continue }
        // The span must hold the very text this rule flagged, so the dismissal answers that hit.
        const held = spans.filter(s => hits.some(h => {
          const p = flaggedPhrase(h)
          return p !== null && s.text.toLowerCase().includes(p.toLowerCase())
        }))
        if (held.length === 0) { why = `no ${ruleId} hit lies inside that quoted phrase`; continue }
        const base = starts[loc.rowIndex] ?? 0
        for (const s of held) suppress.spans.push({ rule_id: ruleId, start: base + s.start, end: base + s.end })
        accepted++
        dismissed.push({ rule_id: ruleId, line, reason, where: loc.where, phrase })
      } else {
        if (loc.kind !== 'added') { why = `a ${reason} must be an added diff line`; continue }
        if (!highRiskToken(line)) { why = 'the line does not set the auth risk flag'; continue }
        if (reason === 'comment') {
          const text = loc.where === 'output' ? input.output : input.evidence.diff
          if (!isCommentOnly(line, rowsAbove(text, loc.rowIndex), loc.file)) { why = 'the line is not comment-only'; continue }
        }
        if (reason === 'fixture' && !(loc.file && isTestPath(loc.file))) { why = 'the line is not in a test file'; continue }
        suppress.riskLines.push({ source: loc.where, file: loc.file, line: loc.fileLine ?? loc.rowIndex + 1 })
        accepted++
        dismissed.push({ rule_id: ruleId, line, reason, where: loc.where, file: loc.file })
      }
    }
    if (accepted === 0) reject(why)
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

  return { forcedAuth, suppress, dismissed, raised, rejected }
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
 * deterministic pass with accepted raises (and, under applyDismissals, accepted dismissals). `core`
 * runs one deterministic pass; `record` stores the final verdict in trust memory.
 */
export async function reviewWithAdjudicator(
  input: SealInput,
  adapter: AdjudicatorAdapter,
  opts: WithAdjudicatorOptions,
  core: (input: SealInput, internal: CoreInternal) => Promise<SealVerdict>,
  record: (input: SealInput, verdict: SealVerdict) => void,
): Promise<SealVerdict> {
  const mode = opts.mode ?? 'always'
  const applyDismissals = opts.applyDismissals === true
  const llmCache: CoreInternal['llmCache'] = { done: false, signals: null, failed: false }
  const evidenceCache: NonNullable<CoreInternal['evidenceCache']> = new Map()
  const before = await core(input, { recordTrust: false, llmCache, evidenceCache })
  const report: AdjudicationReport = {
    status: 'SKIPPED',
    dismissals_applied: false,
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

  const checked = checkDecision(input, decision, flags)
  report.dismissed = checked.dismissed
  report.raised = checked.raised
  report.rejected = checked.rejected
  const suppress = applyDismissals ? checked.suppress : undefined
  const anySuppressed = !!suppress && (suppress.riskLines.length > 0 || suppress.spans.length > 0)
  report.dismissals_applied = anySuppressed
  // The advice note goes on whichever verdict is returned, the first pass or the second.
  const advise = (v: SealVerdict): SealVerdict => {
    if (checked.dismissed.length > 0 && !applyDismissals) {
      v.advisory_notes.push(`Adjudicator advice: ${checked.dismissed.length} rule hit(s) checked as not applying; not applied (applyDismissals is off)`)
    }
    return finish(v)
  }
  if (!anySuppressed && checked.forcedAuth.length === 0) return advise(before)

  const after = await core(input, { recordTrust: false, llmCache, evidenceCache, forcedAuth: checked.forcedAuth, suppress })
  // Without applyDismissals the second pass only adds raises; keep the stricter of the two verdicts.
  if (!anySuppressed && maxVerdict(before.verdict, after.verdict) !== after.verdict) return advise(before)
  return advise(after)
}
