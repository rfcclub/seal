import { RiskLevel } from '../types.js'
import { parseUnifiedDiff, startsLikeDiff, fileInScope, splitDiffRows, ChangedLine, type DiffRow } from './diff-lines.js'
import { skipForAllRules } from './file-kinds.js'
import { commentOnlyAddedLines } from './comment-lines.js'

const RISK_ORDER: RiskLevel[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

function maxRisk(a: RiskLevel, b: RiskLevel): RiskLevel {
  return RISK_ORDER.indexOf(a) >= RISK_ORDER.indexOf(b) ? a : b
}

const CRITICAL_PATTERN = /\b(DROP\s+TABLE|delete.{0,20}production|rm\s+-rf|irreversible|PII|personal\s+data|health\s+data|financial\s+record|legal\s+(?:liability|compliance)|payment|billing)\b/i
// HIGH: auth/security constructs that require elevated access or auth test evidence
// MEDIUM-risk operational terms (migration, rollback, session, token, password) moved to MEDIUM_PATTERN
const HIGH_PATTERN = /\b(auth(?:entication|orization)?|JWT|OAuth|sudo|admin|privilege|chmod)\b/i
/**
 * Issue #62: credential, secret and permission-grant code is HIGH risk too. These words are
 * matched as whole words and as parts of an identifier: `canUseCredential`, `secretRef`,
 * `API_KEY`, `refresh_token`, `getSecrets`. A part starts at a non-alphanumeric character or at a
 * lower-to-upper case change, and ends before a lowercase letter, so `secretary`, `migrant` and
 * `authority` do not match. Bare `token` is left out (it stays MEDIUM): lexers use it everywhere.
 */
const CREDENTIAL_WORDS: string[][] = [
  ...['credential', 'credentials', 'secret', 'secrets', 'bearer',
    'authorize', 'authorized', 'authorizes', 'authorizer', 'authorizing',
    'authorise', 'authorised', 'authorises', 'authorising'].map(w => [w]),
  ['access', 'token'], ['access', 'tokens'], ['refresh', 'token'], ['refresh', 'tokens'],
  ['auth', 'token'], ['auth', 'tokens'], ['bearer', 'token'], ['id', 'token'],
  ['api', 'key'], ['api', 'keys'], ['private', 'key'], ['private', 'keys'], ['client', 'secret'],
]
/**
 * Grant, revoke and permission words also name ordinary things (a research grant, a revoked
 * offer, a photo permission), so they count only with access-control context on the same line:
 * another of these words or a credential word (`revokeGrant`, `grantPermission`), an
 * access-control word (`grantRole(user)`, `if (!grant) return deny()`), or a check verb joined to
 * the word (`hasPermission`, `require_permission`, `canGrant`).
 */
const CONTEXTUAL_WORDS: string[][] = [
  'grant', 'grants', 'granted', 'granting', 'revoke', 'revoked', 'revokes', 'revoking', 'revocation',
  'permission', 'permissions',
].map(w => [w])
const ACCESS_CONTEXT_WORDS: string[][] = [
  'access', 'role', 'roles', 'user', 'users', 'scope', 'scopes', 'acl', 'acls', 'policy', 'policies',
  'token', 'tokens', 'key', 'keys', 'login', 'session', 'sessions', 'vault', 'owner', 'owners',
  'member', 'members', 'allow', 'allowed', 'deny', 'denied', 'forbidden', 'unauthorized',
  'unauthorised', 'iam', 'rbac', 'principal', 'principals',
  // The HIGH_PATTERN words again, as identifier parts (`grantAdmin`, `oauthGrant`): HIGH_PATTERN
  // itself is \b-anchored and does not see them inside an identifier.
  'admin', 'admins', 'auth', 'oauth', 'authentication', 'authorization', 'jwt', 'sudo',
  'privilege', 'privileges', 'chmod',
].map(w => [w])
/** Check verbs joined to a grant, revoke or permission word: `hasPermission`, `checkRevocation`. */
const CHECK_VERBS = ['has', 'check', 'require', 'ensure', 'verify', 'assert', 'can']
const CHECKED_WORDS = ['permission', 'permissions', 'grant', 'grants', 'granted', 'revoke', 'revoked',
  'revoking', 'revocation']

function casings(part: string): string {
  const cap = part[0]!.toUpperCase() + part.slice(1)
  return `(?:${part}|${cap}|${part.toUpperCase()})`
}

function partsPattern(words: string[][], flags = ''): RegExp {
  return new RegExp(
    [...words]
      .sort((a, b) => b.join('').length - a.join('').length)
      .map(parts => `(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))${parts.map(casings).join('[_\\s-]?')}(?![a-z])`)
      .join('|'),
    flags,
  )
}

const CREDENTIAL_PATTERN = partsPattern(CREDENTIAL_WORDS)
const CONTEXTUAL_PATTERN = partsPattern(CONTEXTUAL_WORDS, 'g')
const ACCESS_CONTEXT_PATTERN = partsPattern(ACCESS_CONTEXT_WORDS)
const CHECK_VERB_PATTERN = partsPattern(CHECK_VERBS.flatMap(v => CHECKED_WORDS.map(w => [v, w])))

/**
 * A grant, revoke or permission word on the line with access-control context in `around`, or
 * null. `around` is the line and its neighbours in the same statement area (review on #84: a
 * multiline statement must not lose its context to line breaks); it defaults to the line.
 */
function contextualToken(line: string, around: string = line): string | null {
  const hit = CONTEXTUAL_PATTERN.exec(line)
  CONTEXTUAL_PATTERN.lastIndex = 0
  if (!hit) return null
  // Two of them count only when they differ in kind (revokeGrant), not grantTotal = grants.sum().
  const kinds = new Set([...around.matchAll(CONTEXTUAL_PATTERN)].map(h => h[0].toLowerCase().slice(0, 4)))
  if (kinds.size > 1 || ACCESS_CONTEXT_PATTERN.test(around) || CHECK_VERB_PATTERN.test(around)
    || HIGH_PATTERN.test(around) || CREDENTIAL_PATTERN.test(around)) return hit[0]
  return null
}

/** Rows on each side of a line that lend it context: enough for a wrapped call or condition. */
const CONTEXT_WINDOW = 3

/** The line and its neighbours in the same text block: same hunk side, or the same prose run. */
type Around = (row: { file?: string; kind: string; line: number }) => string | undefined

function aroundFromRows(rows: DiffRow[]): Around {
  const byKey = new Map<string, string>()
  rows.forEach((r, i) => {
    if (r.kind === 'header') return
    const near: string[] = []
    for (let j = Math.max(0, i - CONTEXT_WINDOW); j <= Math.min(rows.length - 1, i + CONTEXT_WINDOW); j++) {
      const o = rows[j]!
      if (o.kind === 'header' || o.file !== r.file) continue
      if (j !== i && (r.kind === 'prose' ? o.kind !== 'prose' : o.kind !== r.kind && o.kind !== 'context')) continue
      // A header between them ends the window: a different hunk or file.
      const lo = Math.min(i, j), hi = Math.max(i, j)
      if (rows.slice(lo, hi).some(x => x.kind === 'header')) continue
      near.push(o.text)
    }
    byKey.set(`${r.kind}|${r.file ?? ''}|${r.kind === 'prose' ? r.row + 1 : r.line}`, near.join('\n'))
  })
  return row => byKey.get(`${row.kind}|${row.file ?? ''}|${row.line}`)
}
const MEDIUM_PATTERN = /\b(migration|rollback|schema\s+change|token|session|password)\b/i
// A removed line that is only a comment is not removed auth code. (Added lines are checked by
// their file's comment syntax instead: see comment-lines.ts, issue #60.)
const COMMENT_LINE = /^\s*(?:\/\/|#|\/\*|\*|--|<!--|;)/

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
}

function firstToken(line: string, around?: string): string | null {
  const m = HIGH_PATTERN.exec(line) ?? CREDENTIAL_PATTERN.exec(line)
  return m ? m[0] : contextualToken(line, around ?? line)
}

/** The HIGH-risk token a line would match (RK-HIGH), or null. Used to check an adjudicator's answer (#63). */
export function highRiskToken(line: string): string | null {
  return firstToken(line)
}

/** One line whose RK-HIGH match is set aside: an added diff line an adjudicator showed is a comment or a test fixture (#63). */
export interface RiskLineExclusion {
  source: RiskMatch['source']
  file?: string
  line: number
}

function scanProse(text: string, source: RiskMatch['source']): RiskMatch[] {
  const out: RiskMatch[] = []
  const lines = text.split(/\r?\n/)
  lines.forEach((line, i) => {
    const token = firstToken(line, lines.slice(Math.max(0, i - CONTEXT_WINDOW), i + CONTEXT_WINDOW + 1).join('\n'))
    if (token) out.push({ token, line: i + 1, text: line.trim(), kind: 'text', source })
  })
  return out
}

type Scan = { added: RiskMatch[]; removed: RiskMatch[] }

/**
 * HIGH-risk matches among the changed lines of a unified diff, restricted to scope files.
 * Issue #32: lines of documentation files are not read.
 * Issue #60: an added line that is only a comment in its file's language is not auth code, the
 * same as a removed comment-only line. `addedComment` says which added lines are comments.
 */
function scanChanged(lines: ChangedLine[], source: RiskMatch['source'], scope: string[] | undefined, addedComment: (file: string | undefined, line: number) => boolean, around: Around): Scan {
  const added: RiskMatch[] = []
  const removed: RiskMatch[] = []
  for (const cl of lines) {
    if (!fileInScope(cl.file, scope)) continue
    if (skipForAllRules(cl.file)) continue
    if (cl.kind === 'removed' && COMMENT_LINE.test(cl.text)) continue
    const token = firstToken(cl.text, around(cl))
    if (!token) continue
    if (cl.kind === 'added' && addedComment(cl.file, cl.line)) continue
    const m: RiskMatch = { token, file: cl.file, line: cl.line, text: cl.text.trim(), kind: cl.kind, source }
    if (cl.kind === 'added') added.push(m)
    else removed.push(m)
  }
  return { added, removed }
}

/**
 * HIGH-risk matches in one text. A unified diff contributes only its added or changed lines
 * (RK-HIGH) and its removed non-comment lines (RK-HIGH-REMOVED), restricted to scope files when
 * given. Text that is not a unified diff is scanned whole, so a prose diff cannot hide auth code.
 * Issue #30: output that carries a diff after a description (a commit message followed by its
 * diff) has its prose scanned as prose and its diff by changed lines, never by context lines.
 */
function scanHigh(text: string, source: RiskMatch['source'], scope: string[] | undefined, requireDiffStart: boolean): Scan {
  if (text.trim() === '') return { added: [], removed: [] }
  if (!requireDiffStart || startsLikeDiff(text)) {
    const parsed = parseUnifiedDiff(text)
    // Prose is scanned whole with no exemption, so a description cannot talk its way out of the flag.
    if (!parsed.unified) return { added: scanProse(text, source), removed: [] }
    const rows = splitDiffRows(text).rows
    return scanChanged(parsed.lines, source, scope, commentOnlyAddedLines(rows), aroundFromRows(rows))
  }
  const split = splitDiffRows(text)
  if (!split.unified) return { added: scanProse(text, source), removed: [] }
  const prose: RiskMatch[] = []
  const changed: ChangedLine[] = []
  const around = aroundFromRows(split.rows)
  for (const r of split.rows) {
    if (r.kind === 'prose') {
      const token = firstToken(r.text, around({ kind: 'prose', line: r.row + 1 }))
      if (token) prose.push({ token, line: r.row + 1, text: r.text.trim(), kind: 'text', source })
    } else if (r.kind === 'added' || r.kind === 'removed') {
      changed.push({ file: r.file, line: r.line!, text: r.text, kind: r.kind })
    }
  }
  const fromDiff = scanChanged(changed, source, scope, commentOnlyAddedLines(split.rows), around)
  return { added: [...prose, ...fromDiff.added], removed: fromDiff.removed }
}

/**
 * The text the CRITICAL and MEDIUM patterns read (issue #30): prose outside any unified diff and
 * the diff's added and removed lines. Unchanged context and headers are dropped. Every removed
 * line is kept: a comment-prefix check cannot tell a removed comment from removed code such as a
 * generator method (`*billing()`) or a private field (`#session`). Text with no "@@" hunk header,
 * or with a hunk cut short, is read whole. Issue #32: lines of documentation files are dropped;
 * lines of test files are kept, since test code runs.
 */
function riskText(text: string): string {
  const { unified, rows } = splitDiffRows(text)
  if (!unified) return text
  return rows
    .filter(r => r.kind === 'prose' || ((r.kind === 'added' || r.kind === 'removed') && !skipForAllRules(r.file)))
    .map(r => r.text)
    .join('\n')
}

export class RiskClassifier {
  static classify(params: { output: string; diff: string; risk_hint: RiskLevel | null; scope_files?: string[]; operator_low_risk?: boolean; exclude?: RiskLineExclusion[] }): RiskResult {
    const { output, diff, risk_hint, scope_files, operator_low_risk = false, exclude = [] } = params
    // Issue #30: unchanged context lines of a diff (in output or diff) do not set CRITICAL or MEDIUM.
    const text = riskText(output) + '\n' + riskText(diff)
    let risk_level: RiskLevel = 'MEDIUM'
    let trust_deduction = 0
    const matched_rules: string[] = []

    // HIGH looks only at added or changed lines of in-scope files (issue #12). The output is the
    // author's own description and is scanned as prose unless it is itself a unified diff.
    const fromOutput = scanHigh(output, 'output', scope_files, true)
    const fromDiff = scanHigh(diff, 'diff', scope_files, false)
    // Issue #63: an excluded line drops out of RK-HIGH only; every other rule still reads it.
    const excluded = (m: RiskMatch): boolean =>
      m.kind === 'added' && exclude.some(e => e.source === m.source && e.file === m.file && e.line === m.line)
    const high_matches = [...fromOutput.added, ...fromDiff.added].filter(m => !excluded(m))
    const removed_high_matches = [...fromOutput.removed, ...fromDiff.removed]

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

    // Issue #47: only the operator (a trusted review option, e.g. `seal --risk low`) can lower the
    // MEDIUM default to LOW, and only when no risk pattern matched. A LOW risk_hint in the input,
    // which the reviewed agent may fill, cannot: LOW turns off MEDIUM+ rules (CL403, TW202, ...).
    if (operator_low_risk && matched_rules.length === 0 && risk_level === 'MEDIUM') risk_level = 'LOW'

    return { risk_level, trust_deduction, matched_rules, high_matches, removed_high_matches }
  }
}
