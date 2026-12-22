import { Claim, SealEvidence, SealIssue, EvidenceEnvelope } from '../types.js'
import { makeIssue } from '../types.js'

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
const ZERO_TEST_EXECUTION_PATTERN = /\b(?:0\s+tests?\s+ran|ran\s+0\s+tests?|no\s+tests?\s+(?:found|run|executed|matched)|collected\s+0\s+items|0\s+passing|(?<!\d)0\s+pass(?:ed)?)\b/i
const LOG_FAILURE_PATTERN = /\b(?:command\s+not\s+found|exit\s+code\s+[1-9]\d*|ERR!|FAILED|FAILURE)\b|(?:^|[\s:✓✗×-])FAIL\b/i
const ZERO_FAIL_OK_PATTERN = /\b0\s+fail(?:ed|ures?)?\b/i

export function isUsableTestLog(log: string): boolean {
  const trimmed = log.trim()
  if (!trimmed || PLACEHOLDER_LOG_PATTERN.test(trimmed)) return false
  if (ZERO_TEST_EXECUTION_PATTERN.test(trimmed)) return false
  // Allow lines like "12 pass, 0 fail" or "0 failed", but reject failing test logs unless
  // only "0 fail(ed)" matched.
  const withoutZeroFail = trimmed.replace(new RegExp(ZERO_FAIL_OK_PATTERN.source, 'gi'), '')
  if (LOG_FAILURE_PATTERN.test(withoutZeroFail)) return false
  return true
}

export function isUsableBuildLog(log: string): boolean {
  const trimmed = log.trim()
  if (!trimmed || PLACEHOLDER_LOG_PATTERN.test(trimmed)) return false
  const withoutZeroErrors = trimmed.replace(/\b0\s+errors?\b/gi, '')
  if (/\b(?:command\s+not\s+found|exit\s+code\s+[1-9]\d*|ERR!|build\s+failed|compilation\s+failed|error\s+TS\d+)\b/i.test(withoutZeroErrors)) {
    return false
  }
  return true
}

export class EvidenceGapDetector {
  static detect(claims: Claim[], evidence: SealEvidence, risk_level = 'MEDIUM'): EvidenceGapResult {
    const issues: SealIssue[] = []
    const missing_evidence: string[] = []
    let trust_deductions = 0

    for (const claim of claims) {
      if (claim.type === 'test_result_claim') {
        const hasLog = isUsableTestLog(evidence.test_log)
        const hasCommandEvidence = evidence.references.some(r =>
          r.type === 'command' && r.exit_code === 0 && /test|spec|jest|vitest|pytest|bun/i.test(r.command) && isUsableTestLog(r.output)
        )
        const hasTestReport = Array.isArray(evidence.test_reports) && evidence.test_reports.length > 0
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
          r.type === 'command' && r.exit_code === 0 && /build|compile|make|gradle|maven|tsc/i.test(r.command) && isUsableBuildLog(r.output)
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
