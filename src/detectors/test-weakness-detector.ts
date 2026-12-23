import { SealIssue, ArtifactType, RiskLevel, SealEvidence } from '../types.js'
import { makeIssue } from '../types.js'
import { assessRegressionEvidence } from './regression-evidence.js'
import { hasPassingTestReport, isTestRunnerCommand, isUsableTestLog, stripBenignCargoZeroSummaries, type TestReportVerifyContext } from './evidence-gap-detector.js'
import { parseUnifiedDiff, startsLikeDiff } from './diff-lines.js'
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
    } else if (parsedDiff?.unified) {
      const testAddedLines = parsedDiff.lines.filter(l => l.kind === 'added' && (l.file === undefined || isTestPath(l.file)))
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
    if (parsedDiff?.unified) {
      const testLines = parsedDiff.lines.filter(l => l.file !== undefined && isTestPath(l.file))
      const removedAssertions = testLines.filter(l => l.kind === 'removed' && ASSERTION_CALL_PATTERN.test(l.text))
      const addedAssertions = testLines.filter(l => l.kind === 'added' && ASSERTION_CALL_PATTERN.test(l.text))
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
