import { createHash } from 'node:crypto'
import { Claim, SealEvidence, SealIssue, EvidenceEnvelope } from '../types.js'
import { makeIssue } from '../types.js'
import { isAttested, readTestReport, type TestReportAttestor } from '../reports/test-reports.js'

export interface TestReportVerifyContext {
  spec?: string | null
  attestTestReport?: TestReportAttestor
  reviewedRevision?: string
}

export function hasPassingTestReport(evidence: SealEvidence, ctx?: TestReportVerifyContext): boolean {
  if (!Array.isArray(evidence.test_reports) || evidence.test_reports.length === 0) return false
  const hasRevision = typeof ctx?.reviewedRevision === 'string' && ctx.reviewedRevision.trim() !== ''
  const binding = {
    revision: hasRevision ? ctx!.reviewedRevision! : '',
    spec_sha256: createHash('sha256').update(ctx?.spec ?? '').digest('hex'),
  }
  let validPassingAttested = false
  for (const raw of evidence.test_reports) {
    const parsed = readTestReport(raw)
    if (!('report' in parsed)) return false
    const rep = parsed.report
    if (rep.totals.failed > 0 || rep.totals.error > 0) return false
    if (rep.totals.passed <= 0) continue
    if (hasRevision && isAttested(ctx?.attestTestReport, rep, binding)) {
      validPassingAttested = true
    }
  }
  return validPassingAttested
}

function hasMemoryEnvelope(references: EvidenceEnvelope[]): boolean {
  return references.some(r => r.type === 'memory' || (r.type === 'text' && ('label' in r) && /memory|retrieved/i.test(r.label)))
}

export interface EvidenceGapResult {
  issues: SealIssue[]
  missing_evidence: string[]
  trust_deductions: number
}

const RISK_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']

const PLACEHOLDER_LOG_PATTERN = /^(?:n\/a|na|none|null|nil|todo|tbd|placeholder|pending|skipped|-+|\.+)$/i
const ZERO_TEST_EXECUTION_PATTERN = /\b(?:0\s+tests?\s+ran|ran\s+0\s+tests?|no\s+tests?\s+(?:found|run|executed|matched)|collected\s+0\s+items|0\s+passing|(?<!\d)0\s+pass(?:ed)?|0\s+(?:tests?|specs?|examples?|assertions?|scenarios?|cases?)\s+pass(?:ed)?|pass(?:ed)?\s*[:=]\s*0)\b|^\s*1\.\.0(?:\s|#|$)|^\s*#\s*pass\s+0\b/im
const TEST_LOG_FAILURE_PATTERN = /\b(?:command\s+not\s+found|exit\s+(?:code\s+)?[1-9]\d*|ERR!|[1-9]\d*\s+(?:fail(?:ed|ures?|ing)?|errors?)|(?:fail(?:ed|ures?)?|errors?)\s*[:=]\s*[1-9]\d*|Tests?:\s+[^\n]*[1-9]\d*\s+failed)\b|^\s*(?:not\s+ok\b|(?:#\s*)?fail(?:ed)?\s+[1-9]\d*\b|\(fail\)|---\s*FAIL\b|FAIL[:\s]|✗\s|×\s|FAILED\b|=+\s*ERRORS\s*=+)/im
const PASSING_TEST_CASE_TITLE_LINE = /^\s*(?:✓|✔|\(pass\)|PASS\s+(?=\S)|ok\s+[1-9]\d*\s+-(?![^\n]*#\s*(?:SKIP|TODO)\b)).*$/gm
const TAP_LINE_MARKER = /^\s*(?:1\.\.\d+|(?:not\s+)?ok\s+[1-9]\d*\b)/m
const MAVEN_SUMMARY_RE = /\bTests\s+run:\s*(\d+),\s*Failures:\s*(\d+),\s*Errors:\s*(\d+)(?:,\s*Skipped:\s*(\d+))?\b/gi
const CARGO_ANY_FAILURE_LINE = /^\s*test result:\s*(?:FAILED\b|ok\.\s*\d+\s+passed;\s*[1-9]\d*\s+failed\b)/im
const CARGO_TEST_SUMMARY_LINE = /^\s*test result:\s*ok\.\s*(\d+)\s+passed;\s*(\d+)\s+failed(?:\s*;\s*(\d+)\s+ignored;\s*(\d+)\s+measured;\s*(\d+)\s+filtered out(?:\s*;\s*finished in\s+\d+(?:\.\d+)?s)?)?\s*$/i
const CARGO_BENIGN_ZERO_SUMMARY_LINE = /^\s*test result:\s*ok\.\s*0\s+passed;\s*0\s+failed(?:\s*;\s*0\s+ignored;\s*0\s+measured;\s*0\s+filtered out(?:\s*;\s*finished in\s+\d+(?:\.\d+)?s)?)?\s*$/i
const POSITIVE_TEST_EXECUTION_PATTERN = /\b(?:[1-9]\d*\s+pass(?:ed|ing)?|[1-9]\d*\s+(?:tests?|samples?|specs?|assertions?|examples?|checks?|cases?|scenarios?|suites?|files?)\s+(?:pass(?:ed|ing)?|ran|succeeded|complete(?:d)?|ok)|[1-9]\d*\s+examples?,\s*0\s+failures?|Passed!\s*-\s*Failed:\s*0,\s*Passed:\s*[1-9]\d*|(?:pass(?:ed)?|succeeded|ran)\s+[1-9]\d*\s+(?:tests?|samples?|cases?|examples?)|Tests:\s+[1-9]\d*\s+passed|Test\s+Files\s+[1-9]\d*\s+passed|all\s+(?:\d+\s+)?tests?\s+pass(?:ed)?|tests?\s+pass(?:ed)?)\b|^\s*(?:✓|✔|PASS\b|\(pass\)|#\s*pass\s+[1-9]\d*\b|ok\s+\S+(?:\s+[\d.]+m?s|\s+\(cached\))|ok\s+[1-9]\d*\b(?![^\n]*#\s*(?:SKIP|TODO)\b))/im
const ZERO_FAIL_OK_PATTERN = /\b(?:0\s+(?:fail(?:ed|ures?|ing)?|errors?)|(?:fail(?:ed|ures?)?|errors?)\s*[:=]\s*0)\b/gi
const NONZERO_BUILD_ERROR_PATTERN = /\b(?:command\s+not\s+found|exit\s+(?:code\s+)?[1-9]\d*|ERR!|build\s+failed|compilation\s+failed|failed\s+to\s+compile|error\s+TS\d+|[1-9]\d*\s+errors?|errors?\s*[:=]\s*[1-9]\d*)\b/i
const POSITIVE_BUILD_LOG_PATTERN = /\b(?:build\s+(?:succeeded|successful|complete(?:d)?|ok|clean|passed?)|compiled\s+(?:successfully|cleanly|with\s+0\s+errors?)|0\s+errors?|done\s+in\s+\d|built\s+in\s+\d|finished\s+(?:`?[\w-]+`?\s+(?:profile\s+)?)?[^\n]*\bin\s+[\d.]+m?s|bundled\s+[1-9]\d*\s+modules?|\S+\.(?:js|mjs|cjs|ts)\s+[\d.]+\s*(?:B|kB|KB|MB)|tsc\b[^\n]*(?:clean|ok|pass|0\s+errors?)|exit\s+(?:code\s+)?0|up\s+to\s+date|no\s+errors?)\b|^\s*(?:✓|✔|PASS|OK)\b/im

export function isTestRunnerCommand(command: string): boolean {
  return /(?:^|[;&|]\s*|\b)(?:bun\s+test|bun\s+run\s+test|vitest|jest|pytest|py\.test|python\d*\s+-m\s+(?:pytest|unittest)|go\s+test|cargo\s+test|(?:npm|pnpm|yarn)\s+(?:run\s+)?test|node\s+--test|mocha|ava|tap|ctest|rspec|mvn\s+test|gradle\s+test|dotnet\s+test|\.\/[\w./-]*test[\w.-]*)\b/i.test(command)
}

export function isBuildRunnerCommand(command: string): boolean {
  return /(?:^|[;&|]\s*|\b)(?:tsc|esbuild|vite\s+build|webpack|rollup|tsup|cargo\s+build|go\s+build|make|cmake|gradle|mvn|bun\s+build|(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:build|compile|typecheck))\b/i.test(command)
}

export function stripBenignCargoZeroSummaries(log: string): string {
  if (CARGO_ANY_FAILURE_LINE.test(log)) return log
  let hasCargo = false
  let hasPositive = false
  let hasFiltered = false
  const lines = log.split('\n')
  for (const line of lines) {
    const match = CARGO_TEST_SUMMARY_LINE.exec(line)
    if (!match) continue
    hasCargo = true
    const passed = Number(match[1])
    const filtered = Number(match[5] ?? 0)
    if (filtered > 0) {
      hasFiltered = true
    } else if (passed > 0) {
      hasPositive = true
    }
  }
  if (!hasCargo || !hasPositive || hasFiltered) return log
  return lines.map(line => CARGO_BENIGN_ZERO_SUMMARY_LINE.test(line) ? '' : line).join('\n')
}

export function isUsableTestLog(log: string): boolean {
  const trimmed = log.trim()
  if (!trimmed || PLACEHOLDER_LOG_PATTERN.test(trimmed)) return false
  if (CARGO_ANY_FAILURE_LINE.test(trimmed)) return false
  if (ZERO_TEST_EXECUTION_PATTERN.test(stripBenignCargoZeroSummaries(trimmed))) return false
  // For TAP logs, require at least one concrete non-skipped, non-TODO pass or explicit # pass N > 0.
  if (TAP_LINE_MARKER.test(trimmed)) {
    const lines = trimmed.split('\n')
    if (lines.some(l => /^\s*not\s+ok\b/.test(l))) return false
    const hasPositiveTapOk = lines.some(l => /^\s*ok\s+[1-9]\d*\b/.test(l) && !/#\s*(?:SKIP|TODO)\b/i.test(l))
    const hasPositiveHashPass = /^\s*#\s*pass\s+[1-9]\d*\b/im.test(trimmed)
    if (!hasPositiveTapOk && !hasPositiveHashPass) return false
  }
  // Maven summary: reject any Failures/Errors > 0; require at least one summary line with Tests run - Skipped >= 1
  let hasMavenSummary = false
  let mavenPositive = false
  let mavenMatch: RegExpExecArray | null
  const mavenRe = new RegExp(MAVEN_SUMMARY_RE.source, MAVEN_SUMMARY_RE.flags)
  while ((mavenMatch = mavenRe.exec(trimmed)) !== null) {
    hasMavenSummary = true
    const runCount = Number(mavenMatch[1])
    const failCount = Number(mavenMatch[2])
    const errCount = Number(mavenMatch[3])
    const skipCount = mavenMatch[4] !== undefined ? Number(mavenMatch[4]) : 0
    if (failCount > 0 || errCount > 0) return false
    if (runCount - skipCount > 0) mavenPositive = true
  }
  if (hasMavenSummary && !mavenPositive) return false
  const withoutPassingTitles = trimmed.replace(PASSING_TEST_CASE_TITLE_LINE, '')
  const withoutZeroFail = withoutPassingTitles.replace(ZERO_FAIL_OK_PATTERN, '')
  if (TEST_LOG_FAILURE_PATTERN.test(withoutZeroFail)) return false
  if (!mavenPositive && !POSITIVE_TEST_EXECUTION_PATTERN.test(trimmed)) return false
  return true
}

export function isUsableBuildLog(log: string): boolean {
  const trimmed = log.trim()
  if (!trimmed || PLACEHOLDER_LOG_PATTERN.test(trimmed)) return false
  const withoutZeroErrors = trimmed.replace(/\b0\s+errors?\b/gi, '')
  if (NONZERO_BUILD_ERROR_PATTERN.test(withoutZeroErrors)) return false
  if (!POSITIVE_BUILD_LOG_PATTERN.test(trimmed)) return false
  return true
}

export class EvidenceGapDetector {
  static detect(claims: Claim[], evidence: SealEvidence, risk_level = 'MEDIUM', reportContext?: TestReportVerifyContext): EvidenceGapResult {
    const issues: SealIssue[] = []
    const missing_evidence: string[] = []
    let trust_deductions = 0

    for (const claim of claims) {
      if (claim.type === 'test_result_claim') {
        const hasLog = isUsableTestLog(evidence.test_log)
        const hasCommandEvidence = evidence.references.some(r =>
          r.type === 'command' && r.exit_code === 0 && isTestRunnerCommand(r.command) && isUsableTestLog(r.output)
        )
        const hasTestReport = hasPassingTestReport(evidence, reportContext)
        if (!hasLog && !hasCommandEvidence && !hasTestReport) {
          issues.push(makeIssue({
            type: 'MISSING_EVIDENCE', severity: 'HIGH', layer: 'L3', source: 'core',
            rule_id: 'E001', trust_deduction: 20,
            evidence: `No passing test log for claim: "${claim.text}"`,
            required_fix: 'Provide passing test_log (non-zero tests executed) or exit-0 command evidence envelope',
          }))
          missing_evidence.push(`test_log required for: ${claim.text}`)
          trust_deductions += 20
        }
      }

      if (claim.type === 'build_claim') {
        const hasLog = isUsableBuildLog(evidence.build_log)
        const hasCommandEvidence = evidence.references.some(r =>
          r.type === 'command' && r.exit_code === 0 && isBuildRunnerCommand(r.command) && isUsableBuildLog(r.output)
        )
        if (!hasLog && !hasCommandEvidence) {
          issues.push(makeIssue({
            type: 'MISSING_EVIDENCE', severity: 'MEDIUM', layer: 'L3', source: 'core',
            rule_id: 'E002', trust_deduction: 15,
            evidence: `No passing build log for claim: "${claim.text}"`,
            suggested_fix: 'Provide passing build_log or exit-0 command evidence envelope with build output',
          }))
          trust_deductions += 15
        }
      }

      if (claim.type === 'risk_claim') {
        const hasSecurityEvidence = isUsableTestLog(evidence.test_log) &&
          /security|auth|unauthorized|pentest|vuln/i.test(evidence.test_log)
        const hasRefEvidence = evidence.references.some(r =>
          r.type === 'text' && /security/i.test('label' in r ? r.label : '')
        )
        if (!hasSecurityEvidence && !hasRefEvidence) {
          issues.push(makeIssue({
            type: 'MISSING_EVIDENCE', severity: 'HIGH', layer: 'L3', source: 'core',
            rule_id: 'E003', trust_deduction: 20,
            evidence: `No security reasoning for claim: "${claim.text}"`,
            required_fix: 'Provide security test log or security-reasoning text envelope',
          }))
          trust_deductions += 20
        }
      }

      if (claim.type === 'production_claim' && RISK_ORDER.indexOf(risk_level) >= RISK_ORDER.indexOf('MEDIUM')) {
        const hasValidCommandRef = evidence.references.some(r => r.type !== 'command' || r.exit_code === 0)
        const hasAnyEvidence = (evidence.references.length > 0 && hasValidCommandRef) || isUsableTestLog(evidence.test_log)
        if (!hasAnyEvidence) {
          issues.push(makeIssue({
            type: 'MISSING_EVIDENCE', severity: 'CRITICAL', layer: 'L3', source: 'core',
            rule_id: 'E004', trust_deduction: 20,
            evidence: `No evidence for production-readiness claim: "${claim.text}"`,
            required_fix: 'Provide evidence envelopes demonstrating production readiness',
          }))
          missing_evidence.push(`production evidence required for: ${claim.text}`)
          trust_deductions += 20
        }
      }
    }

    return { issues, missing_evidence, trust_deductions }
  }
}
