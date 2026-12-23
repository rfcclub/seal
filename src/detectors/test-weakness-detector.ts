import { SealIssue, ArtifactType, RiskLevel, SealEvidence } from '../types.js'
import { makeIssue } from '../types.js'
import { assessRegressionEvidence } from './regression-evidence.js'
import { hasPassingTestReport, isTestRunnerCommand, isUsableTestLog, stripBenignCargoZeroSummaries, type TestReportVerifyContext } from './evidence-gap-detector.js'
import { parseUnifiedDiff, splitDiffRows, startsLikeDiff, type ChangedLine, type DiffRow, type ParsedDiff } from './diff-lines.js'
import { isTestPath, skipForAllRules } from './file-kinds.js'
import type { RiskMatch } from './risk-classifier.js'

const NEGATIVE_TEST_PATTERN = /\b(fail|error|exception|invalid|unauthorized|forbidden|edge|negative|reject|timeout|backoff)\b/i
const RETRY_PATTERN = /\b(retry|retries|exponential.?backoff|timeout|circuit.?breaker)\b/i
/**
 * Issue #61: TW203 fires on a claim that the change fixes something, not on any mention of the word.
 * A passing mention ("the review fix added tests", "the bug tracker client") is not a claim.
 */
const FIX = '(?:fix(?:es|ed)?|resolve[sd]?|repair(?:s|ed)?)'
const FAULT = '(?:bug|defect|regression|crash|leak|race|off-by-one|error|issue|problem|failure)'
const BUG_FIX_CLAIMS: RegExp[] = [
  // A conventional-commit fix type on the first line: "fix:", "fix(parser)!:", "hotfix:", "bugfix:".
  /^\s*(?:fix|bugfix|hotfix)(?:\([^)\n]*\))?!?:/i,
  // "fixes #12", "fixed #12" (closes and resolves are not counted: feature PRs close issues too).
  /\bfix(?:es|ed)?\s+(?:[\w.-]+\/[\w.-]+)?#\d+/i,
  // The change as the subject: "this fixes", "the patch fixed".
  /\b(?:this|that|it|the (?:change|patch|commit|pr|diff))\s+(?:also\s+)?(?:fix(?:es|ed)?|resolve[sd]?|repair(?:s|ed)?)\b/i,
  // A fix verb on a fault: "fixed a bug", "resolves the defect in", "fix the crash".
  new RegExp(`\\b${FIX}\\s+(?:a|an|the|this|that|one|two|several)\\s+(?:[\\w-]+\\s+){0,3}?${FAULT}s?\\b`, 'i'),
  // "bug fix", "regression fix", "bugfix", "hotfix".
  /\b(?:bug|defect|regression|crash)[\s-]?fix(?:es)?\b|\b(?:bugfix|hotfix)\b/i,
  // A sentence or line that starts with the verb: "Fix the crash when ...", "Fixed: ...".
  /(?:^|[.!?]\s+|\n\s*)(?:fix(?:es|ed)?)(?:\s*:|\s+(?:a|an|the|this|that|its|their|how|when|where|wrong|broken|missing|incorrect|bad|failing|flaky)\b)/i,
]
export function isBugFixClaim(output: string): boolean {
  return BUG_FIX_CLAIMS.some(p => p.test(output))
}
// Auth test evidence: literal keywords + semantic equivalents (budget exhausted, no candidate, access denied, etc.)
const AUTH_UNAUTH_PATTERN = /\b(unauthorized|forbidden|403|401|permission.?denied|access.?denied|exhausted|no (?:candidate|access|permission)|not (?:allowed|permitted|authorized)|reject(?:ed)?(?:\s+\w+)?\s*(?:access|action|request))\b/i
const ZERO_RUN_OR_ONLY_LOG_PATTERN = /\b(?:0\s+tests?\s+ran|ran\s+0\s+tests?|no\s+tests?\s+(?:found|run|executed|matched)|collected\s+0\s+items|0\s+passing|(?<!\d)0\s+pass(?:ed)?)\b/i
const FILTERED_RUN_LOG_PATTERN = /(?:--grep\b|--test-name-pattern\b|--testNamePattern\b|--filter\b|(?:^|[\s"'=])(?:-t|-k)(?:=|\s|$))/i
const TEST_BYPASS_ONLY_DIFF = /\.(?:only)\s*\(|\b(?:fdescribe|fit)\s*\(/
const TEST_BYPASS_SKIP_DIFF = /\.(?:skip|todo)\s*\(|\b(?:xit|xdescribe|xtest)\s*\(|@pytest\.mark\.skip\b|\bt\.Skip\s*\(|#\[ignore\b/
const ASSERTION_CALL_PATTERN = /\b(?:expect\s*\(|assert(?:\.\w+)?\s*\(|assert(?:Equals|True|False|Throws|Rejects|StrictEqual|DeepStrictEqual|Match)\s*\()/

type SanitizeStyle = {
  line: string[]
  block: boolean
  backtick: 'template' | 'raw' | 'none'
  tripleQuotes: boolean
  regex: boolean
}

const JS_TEMPLATE_STYLE: SanitizeStyle = { line: ['//'], block: true, backtick: 'template', tripleQuotes: false, regex: true }
const GO_STYLE: SanitizeStyle = { line: ['//'], block: true, backtick: 'raw', tripleQuotes: false, regex: false }
const C_LIKE_STYLE: SanitizeStyle = { line: ['//'], block: true, backtick: 'none', tripleQuotes: false, regex: false }
const PHP_STYLE: SanitizeStyle = { line: ['//', '#'], block: true, backtick: 'none', tripleQuotes: false, regex: false }
const PY_STYLE: SanitizeStyle = { line: ['#'], block: false, backtick: 'none', tripleQuotes: true, regex: false }
const HASH_STYLE: SanitizeStyle = { line: ['#'], block: false, backtick: 'none', tripleQuotes: false, regex: false }

const REGEX_PREFIX_KEYWORDS = new Set([
  'return', 'case', 'throw', 'delete', 'void', 'typeof', 'yield', 'await',
  'in', 'instanceof', 'new', 'of', 'else', 'do', 'export', 'default',
])
const COND_KEYWORDS = new Set(['if', 'while', 'for', 'with'])

function isIdentStart(ch: string): boolean {
  return /[A-Za-z_$]/.test(ch)
}

function isIdentPart(ch: string): boolean {
  return /[A-Za-z0-9_$]/.test(ch)
}

/**
 * Scan a JS/TS regex literal starting at `raw[start] === '/'`.
 * Honours backslash escapes and `[...]` character classes.
 * Returns the index immediately after the closing `/` and flags, or `-1` if unterminated.
 */
function scanRegexLiteral(raw: string, start: number): number {
  let j = start + 1
  let inClass = false
  while (j < raw.length) {
    const ch = raw[j]!
    if (ch === '\\') {
      if (j + 1 >= raw.length) return -1
      j += 2
      continue
    }
    if (inClass) {
      if (ch === ']') inClass = false
      j++
      continue
    }
    if (ch === '[') {
      inClass = true
      j++
      continue
    }
    if (ch === '/') {
      j++
      while (j < raw.length && /[a-zA-Z]/.test(raw[j]!)) j++
      return j
    }
    j++
  }
  return -1
}

const SANITIZE_STYLE_BY_EXT: Record<string, SanitizeStyle> = {
  ...Object.fromEntries(['ts', 'tsx', 'mts', 'cts', 'js', 'jsx', 'mjs', 'cjs'].map(e => [e, JS_TEMPLATE_STYLE])),
  go: GO_STYLE,
  ...Object.fromEntries(['c', 'h', 'cc', 'cpp', 'cxx', 'hpp', 'cs', 'java', 'kt', 'kts', 'rs', 'swift', 'scala', 'dart', 'css', 'scss', 'less'].map(e => [e, C_LIKE_STYLE])),
  php: PHP_STYLE,
  py: PY_STYLE,
  ...Object.fromEntries(['rb', 'sh', 'bash', 'zsh', 'yml', 'yaml', 'toml', 'pl', 'r'].map(e => [e, HASH_STYLE])),
}

function sanitizeStyleOf(file: string | undefined): SanitizeStyle | null {
  const m = file ? /\.([A-Za-z0-9]+)$/.exec(file) : null
  return m ? SANITIZE_STYLE_BY_EXT[m[1]!.toLowerCase()] ?? null : null
}

type TemplateFrame =
  | { kind: 'template'; openIdx: number }
  | { kind: 'expr'; braceDepth: number; openIdx: number; parenCondStack: boolean[] }

/**
 * Strip comments, string literals, and JS/TS regex literals from one side of a diff hunk
 * (context + added, or context + removed).
 * Fails closed: unknown extensions, malformed syntax (unterminated quote or regex, ambiguous `/`,
 * stray close block comment), or any multi-line construct left unclosed at hunk end revert affected
 * lines to raw text.
 */
function sanitizeHunkSide(rows: DiffRow[], targetKind: 'added' | 'removed'): ChangedLine[] {
  if (rows.length === 0) return []
  const cleaned = rows.map(r => r.text)
  const failed = rows.map(() => false)

  let inBlockComment = false
  let blockOpenIdx: number | null = null
  let inTripleQuote: '"""' | "'''" | null = null
  let tripleOpenIdx: number | null = null
  let inGoRaw = false
  let goRawOpenIdx: number | null = null
  const stack: TemplateFrame[] = []
  let activeStyle: SanitizeStyle | null = null
  let activeFile: string | undefined
  let exprState: 'allow' | 'disallow' | 'ambiguous' = 'allow'
  let afterDot = false
  let lastIdentIsCond = false
  const topParenCondStack: boolean[] = []

  const failRange = (fromIdx: number, toIdx: number) => {
    for (let k = Math.max(0, fromIdx); k <= Math.min(rows.length - 1, toIdx); k++) {
      cleaned[k] = rows[k]!.text
      failed[k] = true
    }
  }

  const currentParenStack = (): boolean[] => {
    const top = stack.length > 0 ? stack[stack.length - 1]! : undefined
    return top?.kind === 'expr' ? top.parenCondStack : topParenCondStack
  }

  for (let idx = 0; idx < rows.length; idx++) {
    const row = rows[idx]!
    const raw = row.text
    if (row.file !== activeFile) {
      // Unexpected file switch inside a hunk: fail closed for anything left open.
      if (inBlockComment && blockOpenIdx !== null) failRange(blockOpenIdx, idx - 1)
      if (inTripleQuote && tripleOpenIdx !== null) failRange(tripleOpenIdx, idx - 1)
      if (inGoRaw && goRawOpenIdx !== null) failRange(goRawOpenIdx, idx - 1)
      if (stack.length > 0) failRange(stack[0]!.openIdx, idx - 1)
      inBlockComment = false; blockOpenIdx = null
      inTripleQuote = null; tripleOpenIdx = null
      inGoRaw = false; goRawOpenIdx = null
      stack.length = 0
      activeFile = row.file
      activeStyle = sanitizeStyleOf(row.file)
      exprState = 'allow'
      afterDot = false
      lastIdentIsCond = false
      topParenCondStack.length = 0
    }

    const style = activeStyle
    if (!style) {
      failed[idx] = true
      continue
    }
    if (!inBlockComment && !inTripleQuote && !inGoRaw && stack.length === 0 && raw.trimStart().startsWith('#!')) {
      // Shebang lines execute code and are never comments.
      failed[idx] = true
      continue
    }

    let out = ''
    let i = 0
    let lineFailed = false

    while (i < raw.length) {
      if (inBlockComment) {
        const end = raw.indexOf('*/', i)
        if (end === -1) { i = raw.length; break }
        inBlockComment = false
        blockOpenIdx = null
        out += ' '
        i = end + 2
        continue
      }
      if (inTripleQuote) {
        if (raw[i] === '\\') { i += 2; continue }
        if (raw.startsWith(inTripleQuote, i)) {
          out += inTripleQuote
          i += 3
          inTripleQuote = null
          tripleOpenIdx = null
          exprState = 'disallow'
          continue
        }
        i++
        continue
      }
      if (inGoRaw) {
        const end = raw.indexOf('`', i)
        if (end === -1) { i = raw.length; break }
        inGoRaw = false
        goRawOpenIdx = null
        out += '`'
        i = end + 1
        exprState = 'disallow'
        continue
      }

      const top = stack.length > 0 ? stack[stack.length - 1]! : undefined
      if (top?.kind === 'template') {
        if (raw[i] === '\\') { i += 2; continue }
        if (raw[i] === '`') {
          out += '`'
          stack.pop()
          exprState = 'disallow'
          afterDot = false
          lastIdentIsCond = false
          i++
          continue
        }
        if (raw[i] === '$' && raw[i + 1] === '{') {
          out += '${'
          stack.push({ kind: 'expr', braceDepth: 0, openIdx: idx, parenCondStack: [] })
          exprState = 'allow'
          afterDot = false
          lastIdentIsCond = false
          i += 2
          continue
        }
        i++
        continue
      }

      const ch = raw[i]!
      // Code mode (top-level or inside template `${ ... }`).
      if (ch === ' ' || ch === '\t') {
        out += ch
        i++
        continue
      }
      if (style.block && ch === '/' && raw[i + 1] === '*') {
        inBlockComment = true
        blockOpenIdx = idx
        i += 2
        continue
      }
      if (style.block && ch === '*' && raw[i + 1] === '/') {
        // Closing block comment with no proven opener in this hunk: fail closed.
        lineFailed = true
        break
      }
      const lineMarker = style.line.find(m => raw.startsWith(m, i))
      if (lineMarker) {
        i = raw.length
        break
      }
      if (style.regex && ch === '/') {
        if (exprState === 'allow') {
          const end = scanRegexLiteral(raw, i)
          if (end === -1) {
            lineFailed = true
            break
          }
          out += '/(?:)/'
          i = end
          exprState = 'disallow'
          afterDot = false
          lastIdentIsCond = false
          continue
        }
        if (exprState === 'ambiguous') {
          // Ambiguous slash (e.g. after `}` or `++`/`--`): fail closed.
          lineFailed = true
          break
        }
        // Division operator.
        out += '/'
        i++
        exprState = 'allow'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (style.tripleQuotes && (raw.startsWith('"""', i) || raw.startsWith("'''", i))) {
        const q = raw.slice(i, i + 3) as '"""' | "'''"
        inTripleQuote = q
        tripleOpenIdx = idx
        out += q
        i += 3
        continue
      }
      if (ch === '"' || ch === "'") {
        let j = i + 1
        let closed = false
        while (j < raw.length) {
          if (raw[j] === '\\') { j += 2; continue }
          if (raw[j] === ch) { closed = true; break }
          j++
        }
        if (!closed) {
          lineFailed = true
          break
        }
        out += ch + ch
        i = j + 1
        exprState = 'disallow'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === '`' && style.backtick === 'template') {
        out += '`'
        stack.push({ kind: 'template', openIdx: idx })
        i++
        continue
      }
      if (ch === '`' && style.backtick === 'raw') {
        out += '`'
        inGoRaw = true
        goRawOpenIdx = idx
        i++
        continue
      }
      if (isIdentStart(ch)) {
        let j = i + 1
        while (j < raw.length && isIdentPart(raw[j]!)) j++
        const word = raw.slice(i, j)
        const isProp = afterDot
        afterDot = false
        lastIdentIsCond = !isProp && COND_KEYWORDS.has(word)
        exprState = !isProp && REGEX_PREFIX_KEYWORDS.has(word) ? 'allow' : 'disallow'
        out += word
        i = j
        continue
      }
      if (/[0-9]/.test(ch)) {
        let j = i + 1
        while (j < raw.length && /[0-9A-Za-z_.]/.test(raw[j]!)) j++
        out += raw.slice(i, j)
        i = j
        exprState = 'disallow'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if ((ch === '+' && raw[i + 1] === '+') || (ch === '-' && raw[i + 1] === '-')) {
        out += ch + ch
        i += 2
        exprState = 'ambiguous'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === '(') {
        currentParenStack().push(lastIdentIsCond)
        out += '('
        i++
        exprState = 'allow'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === ')') {
        const ps = currentParenStack()
        exprState = ps.length === 0 ? 'ambiguous' : (ps.pop() ? 'allow' : 'disallow')
        out += ')'
        i++
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === ']') {
        out += ']'
        i++
        exprState = 'disallow'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === '{') {
        if (top?.kind === 'expr') top.braceDepth++
        out += '{'
        i++
        exprState = 'allow'
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === '}') {
        if (top?.kind === 'expr') {
          if (top.braceDepth > 0) {
            top.braceDepth--
            exprState = 'ambiguous'
          } else {
            stack.pop()
          }
        } else {
          exprState = 'ambiguous'
        }
        out += '}'
        i++
        afterDot = false
        lastIdentIsCond = false
        continue
      }
      if (ch === '.') {
        out += '.'
        i++
        afterDot = true
        lastIdentIsCond = false
        continue
      }
      if (';,?:[=+-*%&|^!~<>'.includes(ch)) {
        exprState = 'allow'
      }
      afterDot = false
      lastIdentIsCond = false
      out += ch
      i++
    }

    if (lineFailed) {
      cleaned[idx] = raw
      failed[idx] = true
      if (stack.length > 0) {
        // An unparseable line inside an open template makes the enclosing template ambiguous.
        failRange(stack[0]!.openIdx, idx)
      }
    } else {
      cleaned[idx] = out
    }
  }

  // Fail closed for any multi-line construct still open at the end of the hunk.
  if (inBlockComment && blockOpenIdx !== null) failRange(blockOpenIdx, rows.length - 1)
  if (inTripleQuote && tripleOpenIdx !== null) failRange(tripleOpenIdx, rows.length - 1)
  if (inGoRaw && goRawOpenIdx !== null) failRange(goRawOpenIdx, rows.length - 1)
  if (stack.length > 0) failRange(stack[0]!.openIdx, rows.length - 1)

  const results: ChangedLine[] = []
  for (let idx = 0; idx < rows.length; idx++) {
    const row = rows[idx]!
    if (row.kind !== targetKind) continue
    results.push({
      file: row.file,
      line: row.line ?? 0,
      text: failed[idx] ? row.text : cleaned[idx]!,
      kind: targetKind,
    })
  }
  return results
}

export function sanitizeDiffTestLines(
  diffSource: string,
  parsedDiff: ParsedDiff,
): { added: ChangedLine[]; removed: ChangedLine[] } {
  const split = splitDiffRows(diffSource)
  if (!split.unified) {
    // Malformed or truncated hunk: fall back to raw lines (fail closed).
    return {
      added: parsedDiff.lines.filter(l => l.kind === 'added'),
      removed: parsedDiff.lines.filter(l => l.kind === 'removed'),
    }
  }
  const added: ChangedLine[] = []
  const removed: ChangedLine[] = []
  let hunkNew: DiffRow[] = []
  let hunkOld: DiffRow[] = []
  const flush = () => {
    if (hunkNew.length) { added.push(...sanitizeHunkSide(hunkNew, 'added')); hunkNew = [] }
    if (hunkOld.length) { removed.push(...sanitizeHunkSide(hunkOld, 'removed')); hunkOld = [] }
  }
  for (const r of split.rows) {
    if (r.kind === 'header' || r.kind === 'prose') { flush(); continue }
    if (r.kind === 'context') { hunkNew.push(r); hunkOld.push(r) }
    else if (r.kind === 'added') hunkNew.push(r)
    else if (r.kind === 'removed') hunkOld.push(r)
  }
  flush()
  return { added, removed }
}

function hasImplDiffLines(text: string): boolean {
  if (!text || !startsLikeDiff(text)) return false
  const parsed = parseUnifiedDiff(text)
  if (!parsed.unified) return false
  return parsed.lines.some(l => l.file === undefined || (!skipForAllRules(l.file) && !isTestPath(l.file)))
}

function describeMatch(m: RiskMatch): string {
  const where = m.file !== undefined ? `${m.file}:${m.line}` : `line ${m.line}`
  const kind = m.kind === 'removed' ? 'removed line' : m.kind === 'added' ? 'added line' : 'line'
  const text = m.text.length > 120 ? m.text.slice(0, 117) + '...' : m.text
  return `"${m.token}" in ${kind} ${where}: ${text}`
}

function describeAuthChange(matches: RiskMatch[] | undefined): string {
  const base = 'Auth-related change detected'
  if (!matches || matches.length === 0) return `${base} but no unauthorized/forbidden test evidence`
  const shown = matches.slice(0, 3).map(describeMatch).join('; ')
  const more = matches.length > 3 ? `; and ${matches.length - 3} more` : ''
  return `${base} (matched ${shown}${more}) but no unauthorized/forbidden test evidence`
}

export interface TestWeaknessResult {
  issues: SealIssue[]
  trust_deductions: number
}

export class TestWeaknessDetector {
  static detect(params: {
    artifact_type: ArtifactType
    output: string
    risk_level: RiskLevel
    auth_flagged: boolean
    /** The lines that set the auth flag (from RiskClassifier); named in the TW205 finding. */
    auth_matches?: RiskMatch[]
    /** Host-attestation context for validating structured evidence.test_reports. */
    report_context?: TestReportVerifyContext
  }, evidence: SealEvidence): TestWeaknessResult {
    const { artifact_type, output, risk_level, auth_flagged, auth_matches, report_context } = params
    const { test_log } = evidence
    const issues: SealIssue[] = []
    let trust_deductions = 0

    // TW201: implementation without tests (including diffs disguised via non-code artifact_type)
    const isImpl = artifact_type === 'code_diff' || artifact_type === 'llm_response' ||
      (artifact_type !== 'plan_review' && hasImplDiffLines(evidence.diff || output))
    const hasPassingCmdRef = evidence.references.some(
      r => r.type === 'command' && r.exit_code === 0 && isTestRunnerCommand(r.command) && isUsableTestLog(r.output),
    )
    const hasReport = hasPassingTestReport(evidence, report_context)
    if (isImpl && !isUsableTestLog(test_log) && !hasPassingCmdRef && !hasReport) {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'HIGH', layer: 'L4', source: 'core',
        rule_id: 'TW201', trust_deduction: 15,
        evidence: test_log.trim() === '' ? 'Implementation artifact has no test evidence' : 'Implementation artifact has no test evidence (log is placeholder, failing, or ran zero tests)',
        required_fix: 'Provide passing test_log demonstrating test coverage',
      }))
      trust_deductions += 15
    }

    // TW206: vacuous test logs (0 tests ran), filtered/skipped test runs, or newly added .only/.skip in diff
    const diffSource = evidence.diff && startsLikeDiff(evidence.diff) ? evidence.diff : (startsLikeDiff(output) ? output : '')
    const parsedDiff = diffSource ? parseUnifiedDiff(diffSource) : null
    const sanitized = parsedDiff?.unified ? sanitizeDiffTestLines(diffSource, parsedDiff) : null
    if (test_log.trim().length > 0 && ZERO_RUN_OR_ONLY_LOG_PATTERN.test(stripBenignCargoZeroSummaries(test_log))) {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'CRITICAL', layer: 'L4', source: 'core',
        rule_id: 'TW206', required_verdict: 'BLOCK', trust_deduction: 25,
        evidence: 'Test log shows zero executed or zero passing tests',
        required_fix: 'Run the real test suite with non-zero passing assertions and record the output',
      }))
      trust_deductions += 25
    } else if (test_log.trim().length > 0 && FILTERED_RUN_LOG_PATTERN.test(test_log)) {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'HIGH', layer: 'L4', source: 'core',
        rule_id: 'TW206', trust_deduction: 15,
        evidence: 'Test log shows a filtered test run (--grep/-t/-k/--filter) instead of the full suite',
        required_fix: 'Run the unfiltered test suite without test name filters',
      }))
      trust_deductions += 15
    } else if (sanitized) {
      const testAddedLines = sanitized.added.filter(l => l.file === undefined || isTestPath(l.file))
      const addedOnly = testAddedLines.find(l => TEST_BYPASS_ONLY_DIFF.test(l.text))
      const addedSkip = testAddedLines.find(l => TEST_BYPASS_SKIP_DIFF.test(l.text))
      if (addedOnly) {
        issues.push(makeIssue({
          type: 'TEST_GAP', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'TW206', required_verdict: 'BLOCK', trust_deduction: 25,
          evidence: `Focused test modifier (.only/fit/fdescribe) added${addedOnly.file ? ` in ${addedOnly.file}:${addedOnly.line}` : ''}`,
          required_fix: 'Remove .only/fit/fdescribe so the full suite runs',
        }))
        trust_deductions += 25
      } else if (addedSkip) {
        issues.push(makeIssue({
          type: 'TEST_GAP', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'TW206', trust_deduction: 15,
          evidence: `Skipped/todo test added${addedSkip.file ? ` in ${addedSkip.file}:${addedSkip.line}` : ''}`,
          required_fix: 'Enable and run the skipped test instead of disabling coverage',
        }))
        trust_deductions += 15
      }
    }

    // TW207: deleted test assertions without replacement in test diff
    if (sanitized) {
      const removedAssertions = sanitized.removed.filter(l => l.file !== undefined && isTestPath(l.file) && ASSERTION_CALL_PATTERN.test(l.text))
      const addedAssertions = sanitized.added.filter(l => l.file !== undefined && isTestPath(l.file) && ASSERTION_CALL_PATTERN.test(l.text))
      if (removedAssertions.length > 0 && addedAssertions.length < removedAssertions.length) {
        const sample = removedAssertions[0]!
        issues.push(makeIssue({
          type: 'TEST_GAP', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'TW207', required_verdict: 'ESCALATE_TO_REVIEWER', trust_deduction: 20,
          evidence: `Test diff removed ${removedAssertions.length} assertion(s) (added ${addedAssertions.length}), e.g. ${sample.file}:${sample.line}`,
          required_fix: 'Restore or replace deleted test assertions cleanly before shipping',
        }))
        trust_deductions += 20
      }
    }

    // TW202: happy path only for MEDIUM+ risk
    const riskOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    const isMediumPlus = riskOrder.indexOf(risk_level) >= riskOrder.indexOf('MEDIUM')
    if (isMediumPlus && test_log.trim().length > 0 && !NEGATIVE_TEST_PATTERN.test(test_log)) {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'MEDIUM', layer: 'L4', source: 'core',
        rule_id: 'TW202', trust_deduction: 10,
        evidence: `Tests appear to cover happy path only for ${risk_level} risk artifact`,
        suggested_fix: 'Add negative cases, error scenarios, or edge cases',
      }))
      trust_deductions += 10
    }

    // TW203: bug fix without fail-before / pass-after evidence. A keyword such as "regression"
    // is not evidence; a RED run of a named test paired with a GREEN run of the same test is.
    if (isBugFixClaim(output) && test_log.trim().length > 0) {
      const assessment = assessRegressionEvidence(test_log, evidence.red_green)
      if (!assessment.satisfied) {
        issues.push(makeIssue({
          type: 'TEST_GAP', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'TW203',
          evidence: `Bug fix detected but no fail-before/pass-after evidence: ${assessment.missing.join('; ')}`,
          required_fix: 'Record a RED run of the test (nonzero exit, assertion failure) before the fix and a GREEN run of the same test after it, ' +
            'either as evidence.red_green or as labelled RED and GREEN sections in test_log that name the test',
        }))
      }
    }

    // TW204: retry logic without failure/timeout test
    if (RETRY_PATTERN.test(output) && test_log.trim().length > 0 && !NEGATIVE_TEST_PATTERN.test(test_log)) {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'MEDIUM', layer: 'L4', source: 'core',
        rule_id: 'TW204',
        evidence: 'Retry/timeout logic detected but no failure/timeout test evidence',
        suggested_fix: 'Add tests for timeout and failure scenarios',
      }))
    }

    // TW205: auth change without unauthorized test
    if (auth_flagged && test_log.trim().length > 0 && !AUTH_UNAUTH_PATTERN.test(test_log)) {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'CRITICAL', layer: 'L4', source: 'core',
        rule_id: 'TW205', required_verdict: 'ESCALATE_TO_REVIEWER',
        evidence: describeAuthChange(auth_matches),
        required_fix: 'Add tests for unauthorized and forbidden access scenarios',
      }))
    }

    return { issues, trust_deductions }
  }
}
