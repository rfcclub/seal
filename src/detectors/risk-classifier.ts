import { RiskLevel } from '../types.js'
import { parseUnifiedDiff, startsLikeDiff, fileInScope, splitDiffRows, ChangedLine } from './diff-lines.js'

const RISK_ORDER: RiskLevel[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b
}

const CRITICAL_PATTERN = /\b(DROP\s+TABLE|delete.{0,20}production|rm\s+-rf|irreversible|PII|personal\s+data|health\s+data|financial\s+record|legal\s+(?:liability|compliance)|payment|billing)\b/i
// HIGH: auth/security constructs that require elevated access or auth test evidence
// MEDIUM-risk operational terms (migration, rollback, session, token, password) moved to MEDIUM_PATTERN
const HIGH_PATTERN = /\b(auth(?:entication|orization)?|JWT|OAuth|sudo|admin|privilege|chmod)\b/i
const MEDIUM_PATTERN = /\b(migration|rollback|schema\s+change|token|session|password)\b/i
// A removed line that is only a comment is not removed auth code.
const COMMENT_LINE = /^\s*(?:\/\/|#|\/\*|\*|--|<!--|;)/
// Issue #19: in documentation, "authorization" right after one of these nouns means a governance
// approval (release authorization, budget authorization), not access control. Verb-like words
// (deploy, merge, change, publish) are left out on purpose: "deploy authorization" can be code.
const APPROVAL_QUALIFIER = /\b(?:release|deployment|budget|spending|purchase)\s+$/i
// ...unless a security noun follows, as in "release authorization token".
const SECURITY_NOUN_AFTER = /^\s+(?:header|token|check|checks|code|codes|logic|rule|rules|policy|policies|middleware|service|server|scope|scopes|flow|layer|provider|endpoint|role|roles|key|keys)\b/i
const DOC_FILE = /\.(?:md|mdx|markdown|rst|txt|adoc)$/i

export interface RiskMatch {
  /** The matched HIGH-risk token, as written in the line. */
  token: string
  /** File from the diff header; undefined for prose or a diff without file headers. */
  file?: string
  /** Line number in the new file (added) or old file (removed); in the text for prose. */
  line: number
  /** The matched line, trimmed. */
  text: string
  kind: 'added' | 'removed' | 'text'
  source: 'output' | 'diff'
}

export interface RiskResult {
  risk_level: RiskLevel
  trust_deduction: number
  matched_rules: string[]
  /** Added or changed lines (and prose, when no unified diff is available) that set RK-HIGH. */
  high_matches: RiskMatch[]
  /** Removed non-comment lines that set RK-HIGH-REMOVED. */
  removed_high_matches: RiskMatch[]
  /**
   * Changed documentation lines whose only HIGH-risk word is an approval-sense "authorization"
   * (issue #19). They set no rule; they are returned so the review can say what it skipped.
   */
  exempt_matches: RiskMatch[]
}

function firstToken(line: string): string | null {
  const m = HIGH_PATTERN.exec(line)
  return m ? m[0] : null
}

const HIGH_PATTERN_ALL = new RegExp(HIGH_PATTERN.source, 'gi')

/** True when this occurrence is "authorization" in the approval sense (see APPROVAL_QUALIFIER). */
function isApprovalSense(line: string, token: string, index: number): boolean {
  if (token.toLowerCase() !== 'authorization') return false
  return APPROVAL_QUALIFIER.test(line.slice(0, index)) && !SECURITY_NOUN_AFTER.test(line.slice(index + token.length))
}

/**
 * The HIGH-risk token of a changed line, or null. In a documentation file an approval-sense
 * "authorization" is skipped; any other HIGH word on the same line still counts. `exempt` is the
 * skipped token when nothing else on the line matched.
 */
function changedLineToken(line: string, file: string | undefined): { token: string | null; exempt: string | null } {
  if (file === undefined || !DOC_FILE.test(file)) return { token: firstToken(line), exempt: null }
  let exempt: string | null = null
  for (const m of line.matchAll(HIGH_PATTERN_ALL)) {
    if (isApprovalSense(line, m[0], m.index!)) { exempt ??= m[0]; continue }
    return { token: m[0], exempt: null }
  }
  return { token: null, exempt }
}

function scanProse(text: string, source: RiskMatch['source']): RiskMatch[] {
  const out: RiskMatch[] = []
  text.split(/\r?\n/).forEach((line, i) => {
    const token = firstToken(line)
    if (token) out.push({ token, line: i + 1, text: line.trim(), kind: 'text', source })
  })
  return out
}

/** HIGH-risk matches among the changed lines of a unified diff, restricted to scope files. */
function scanChanged(lines: ChangedLine[], source: RiskMatch['source'], scope: string[] | undefined): { added: RiskMatch[]; removed: RiskMatch[]; exempt: RiskMatch[] } {
  const added: RiskMatch[] = []
  const removed: RiskMatch[] = []
  const exempt: RiskMatch[] = []
  for (const cl of lines) {
    if (!fileInScope(cl.file, scope)) continue
    if (cl.kind === 'removed' && COMMENT_LINE.test(cl.text)) continue
    const { token, exempt: skipped } = changedLineToken(cl.text, cl.file)
    if (!token) {
      if (skipped) exempt.push({ token: skipped, file: cl.file, line: cl.line, text: cl.text.trim(), kind: cl.kind, source })
      continue
    }
    const m: RiskMatch = { token, file: cl.file, line: cl.line, text: cl.text.trim(), kind: cl.kind, source }
    if (cl.kind === 'added') added.push(m)
    else removed.push(m)
  }
  return { added, removed, exempt }
}

/**
 * HIGH-risk matches in one text. A unified diff contributes only its added or changed lines
 * (RK-HIGH) and its removed non-comment lines (RK-HIGH-REMOVED), restricted to scope files when
 * given. Text that is not a unified diff is scanned whole, so a prose diff cannot hide auth code.
 * Issue #30: output that carries a diff after a description (a commit message followed by its
 * diff) has its prose scanned as prose and its diff by changed lines, never by context lines.
 */
function scanHigh(text: string, source: RiskMatch['source'], scope: string[] | undefined, requireDiffStart: boolean): { added: RiskMatch[]; removed: RiskMatch[]; exempt: RiskMatch[] } {
  if (text.trim() === '') return { added: [], removed: [], exempt: [] }
  if (!requireDiffStart || startsLikeDiff(text)) {
    const parsed = parseUnifiedDiff(text)
    // Prose is scanned whole with no exemption, so a description cannot talk its way out of the flag.
    if (!parsed.unified) return { added: scanProse(text, source), removed: [], exempt: [] }
    return scanChanged(parsed.lines, source, scope)
  }
  const split = splitDiffRows(text)
  if (!split.unified) return { added: scanProse(text, source), removed: [], exempt: [] }
  const prose: RiskMatch[] = []
  const changed: ChangedLine[] = []
  for (const r of split.rows) {
    if (r.kind === 'prose') {
      const token = firstToken(r.text)
      if (token) prose.push({ token, line: r.row + 1, text: r.text.trim(), kind: 'text', source })
    } else if (r.kind === 'added' || r.kind === 'removed') {
      changed.push({ file: r.file, line: r.line!, text: r.text, kind: r.kind })
    }
  }
  const fromDiff = scanChanged(changed, source, scope)
  return { added: [...prose, ...fromDiff.added], removed: fromDiff.removed, exempt: fromDiff.exempt }
}

/**
 * The text the CRITICAL and MEDIUM patterns read (issue #30): prose outside any unified diff and
 * the diff's added and removed lines. Unchanged context and headers are dropped. Every removed
 * line is kept: a comment-prefix check cannot tell a removed comment from removed code such as a
 * generator method (`*billing()`) or a private field (`#session`). Text with no "@@" hunk header,
 * or with a hunk cut short, is read whole.
 */
function riskText(text: string): string {
  const { unified, rows } = splitDiffRows(text)
  if (!unified) return text
  return rows
    .filter(r => r.kind === 'prose' || r.kind === 'added' || r.kind === 'removed')
    .map(r => r.text)
    .join('\n')
}

/** The same line can reach the classifier twice (output and diff); report it once. */
function dedupe(matches: RiskMatch[]): RiskMatch[] {
  const seen = new Set<string>()
  return matches.filter(m => {
    const key = `${m.file ?? ''}:${m.kind}:${m.line}:${m.text}`
    if (seen.has(key)) return false
    seen.add(key)
    return true
  })
}

export class RiskClassifier {
  static classify(params: { output: string; diff: string; risk_hint: RiskLevel | null; scope_files?: string[] }): RiskResult {
    const { output, diff, risk_hint, scope_files } = params
    // Issue #30: unchanged context lines of a diff (in output or diff) do not set CRITICAL or MEDIUM.
    const text = riskText(output) + '\n' + riskText(diff)
    let risk_level: RiskLevel = 'MEDIUM'
    let trust_deduction = 0
    const matched_rules: string[] = []

    // HIGH looks only at added or changed lines of in-scope files (issue #12). The output is the
    // author's own description and is scanned as prose unless it is itself a unified diff.
    const fromOutput = scanHigh(output, 'output', scope_files, true)
    const fromDiff = scanHigh(diff, 'diff', scope_files, false)
    const high_matches = [...fromOutput.added, ...fromDiff.added]
    const removed_high_matches = [...fromOutput.removed, ...fromDiff.removed]
    const exempt_matches = dedupe([...fromOutput.exempt, ...fromDiff.exempt])

    if (CRITICAL_PATTERN.test(text)) {
      risk_level = maxRisk(risk_level, 'CRITICAL')
      trust_deduction += 20
      matched_rules.push('RK-CRITICAL')
    }
    if (high_matches.length > 0) {
      risk_level = maxRisk(risk_level, 'HIGH')
      trust_deduction += 10
      matched_rules.push('RK-HIGH')
    }
    if (removed_high_matches.length > 0) {
      risk_level = maxRisk(risk_level, 'HIGH')
      if (!matched_rules.includes('RK-HIGH')) trust_deduction += 10
      matched_rules.push('RK-HIGH-REMOVED')
    }
    if (!matched_rules.includes('RK-HIGH') && !matched_rules.includes('RK-HIGH-REMOVED') && !matched_rules.includes('RK-CRITICAL') && MEDIUM_PATTERN.test(text)) {
      trust_deduction += 5
      matched_rules.push('RK-MEDIUM')
    }

    if (risk_hint) {
      const prevLevel = risk_level
      risk_level = maxRisk(risk_level, risk_hint)
      if (risk_level !== prevLevel) {
        if (risk_level === 'CRITICAL') trust_deduction += 10
        else if (risk_level === 'HIGH') trust_deduction += 5
      }
    }

    return { risk_level, trust_deduction, matched_rules, high_matches, removed_high_matches, exempt_matches }
  }
}
