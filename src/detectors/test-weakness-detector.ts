import { SealIssue, ArtifactType, RiskLevel, SealEvidence } from '../types.js'
import { makeIssue } from '../types.js'
import { assessRegressionEvidence } from './regression-evidence.js'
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
  }, evidence: SealEvidence): TestWeaknessResult {
    const { artifact_type, output, risk_level, auth_flagged, auth_matches } = params
    const { test_log } = evidence
    const issues: SealIssue[] = []
    let trust_deductions = 0

    // TW201: implementation without tests
    const isImpl = artifact_type === 'code_diff' || artifact_type === 'llm_response'
    if (isImpl && test_log.trim() === '') {
      issues.push(makeIssue({
        type: 'TEST_GAP', severity: 'HIGH', layer: 'L4', source: 'core',
        rule_id: 'TW201', trust_deduction: 15,
        evidence: 'Implementation artifact has no test evidence',
        required_fix: 'Provide test_log demonstrating test coverage',
      }))
      trust_deductions += 15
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
