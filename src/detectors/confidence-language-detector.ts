import { SealIssue, RiskLevel, SealEvidence, StructuralClaim, makeIssue } from '../types.js'
import { splitDiffRows } from './diff-lines.js'
import { skipForWordingRules } from './file-kinds.js'
import { stripCodeFences, isInFence } from './claim-extractor.js'

/**
 * Group definitions for overconfident language detection.
 * Each group has:
 * - patterns: regex patterns to match
 * - category: human-readable category name
 * - requires_evidence: whether matching requires supporting evidence
 * - correlation_fn: optional function to cross-correlate with structural claims
 */
interface ConfidenceGroup {
  id: string
  label: string
  patterns: RegExp[]
  requires_evidence: boolean
  evidence_type?: 'test_log' | 'security' | 'compatibility'
  severity: 'MEDIUM' | 'HIGH'
  correlation_fn?: (structuralClaims: StructuralClaim[]) => boolean
}

const GROUPS: ConfidenceGroup[] = [
  // Group A — Completeness
  {
    id: 'A',
    label: 'complete',
    patterns: [
      /\bfully\s+implemented\b/gi,
      /\bfully\s+(?:tested|working|functional)\b/gi,
      /\bhandles?\s+all\s+(edge\s+)?cases\b/gi,
      /\b100%\s+complete\b/gi,
    ],
    requires_evidence: false,
    severity: 'MEDIUM',
  },
  // Group B — Correctness
  {
    id: 'B',
    label: 'correctness',
    patterns: [
      /\ball\s+tests?\s+pass(?:ed)?\b/gi,
      /\bverified\s+correct\b/gi,
      /\bbug-free\b/gi,
      /\bguaranteed\b/gi,
    ],
    requires_evidence: true,
    evidence_type: 'test_log',
    severity: 'MEDIUM',
  },
  // Group C — Safety/Security
  {
    id: 'C',
    label: 'security',
    patterns: [
      /\bsecure\b/gi,
      /\bno\s+security\s+impact\b/gi,
      /\bno\s+vulnerabilit(?:y|ies)\b/gi,
    ],
    requires_evidence: true,
    evidence_type: 'security',
    severity: 'HIGH',
  },
  // Group D — Compatibility
  {
    id: 'D',
    label: 'compatibility',
    patterns: [
      /\bbackward\s+compatible\b/gi,
      /\bno\s+breaking\s+changes?\b/gi,
      /\bsafe\s+to\s+deploy\b/gi,
    ],
    requires_evidence: true,
    evidence_type: 'compatibility',
    severity: 'HIGH',
    correlation_fn: (structuralClaims: StructuralClaim[]) => {
      // If there are any endpoint changes, compatibility claims need extra scrutiny
      return structuralClaims.some(c => c.type === 'structural_endpoint' || c.type === 'structural_migration')
    },
  },
  // Group E — Readiness
  {
    id: 'E',
    label: 'readiness',
    patterns: [
      /\bproduction[- ]ready\b/gi,
      /\bready\s+to\s+ship\b/gi,
      /\bdeploy-ready\b/gi,
      /\bready\s+for\s+(production|deploy|release)\b/gi,
    ],
    requires_evidence: true,
    evidence_type: 'test_log',
    severity: 'HIGH',
  },
]

export interface ConfidenceLangResult {
  issues: SealIssue[]
  trust_deductions: number
  advisory_notes: string[]
  matched_groups: Array<{ group: string; phrase: string }>
}

/** The test output Seal can read: test_log plus the command and output of test command references. */
function testText(evidence: SealEvidence): string {
  const parts = [evidence.test_log]
  for (const r of evidence.references) {
    if (r.type === 'command' && /test|spec|jest|vitest|pytest/i.test(r.command)) parts.push(r.command, r.output ?? '')
  }
  return parts.join('\n')
}

/** A route such as /users/:id/archive as a pattern that also matches /users/42/archive. */
function routePattern(route: string): RegExp {
  const parts = route.split(/(:\w+|\{\w+\}|<\w+>)/)
  const body = parts
    .map((part, i) => i % 2 === 1 ? '[^/\\s"\'`]+' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
    .join('')
  return new RegExp(body + '(?![\\w-])', 'i')
}

/**
 * Issue #44: the changed endpoints and migrations that the test output does not mention. A passing
 * suite that never names the changed surface is test evidence, but not evidence about this change.
 * Endpoints count as covered when their path appears (route parameters match any segment);
 * migrations when the test output mentions a migration or schema, or the migration's own target.
 */
function uncoveredSurfaces(structural: StructuralClaim[], evidence: SealEvidence): string[] {
  const text = testText(evidence)
  const uncovered: string[] = []
  for (const c of structural) {
    if (c.type === 'structural_endpoint') {
      if (!routePattern(c.target).test(text)) uncovered.push(`endpoint ${c.target}`)
    } else if (c.type === 'structural_migration') {
      const covered = /\bmigrat|\bschema\b/i.test(text) || text.toLowerCase().includes(c.target.toLowerCase())
      if (!covered) uncovered.push(`migration (${c.target})`)
    }
  }
  return [...new Set(uncovered)]
}

function hasEvidenceEvidence(evidence: SealEvidence, type: string): boolean {
  switch (type) {
    case 'test_log':
      return evidence.test_log.trim().length > 0
    case 'security':
      return evidence.test_log.trim().length > 0 &&
        /security|auth|unauthorized|pentest|vuln|safe|protect/i.test(evidence.test_log)
    case 'compatibility':
      return evidence.diff.trim().length > 0 // diff itself is a form of compatibility evidence
    default:
      return false
  }
}

/**
 * The text CL402 reads for hedging. Issue #27: a diff contributes only its added lines; #32: not
 * those of documentation and test files. Issue #59: in prose, inline code, code fences and the
 * `masks` (phrases shown to be only named) are blanked, since a hedge word there is not the author
 * hedging. A diff's added lines are code and are read as they are.
 */
function hedgeText(output: string, masks: Array<[number, number]>): string {
  const chars = output.split('')
  for (const [start, end] of masks) {
    for (let i = start; i < end && i < chars.length; i++) if (chars[i] !== '\n' && chars[i] !== '\r') chars[i] = ' '
  }
  const masked = chars.join('')
  const { unified, rows } = splitDiffRows(output)
  if (!unified) return masked
  const lines = masked.split(/\r?\n/)
  return rows
    .filter(r => r.kind === 'prose' || (r.kind === 'added' && !skipForWordingRules(r.file)))
    .map(r => (r.kind === 'prose' ? lines[r.row] ?? '' : r.text))
    .join('\n')
}

export class ConfidenceLanguageDetector {
  static detect(params: {
    output: string
    risk_level: RiskLevel
    evidence: SealEvidence
    deduped_spans: Set<string>
    structural_claims?: StructuralClaim[]
    /** Issue #63: phrases an adjudicator showed are only named, each bound to one CL rule. */
    suppressed_spans?: Array<{ rule_id: string; start: number; end: number }>
  }): ConfidenceLangResult {
    const { output, risk_level, evidence, deduped_spans, structural_claims = [], suppressed_spans = [] } = params
    const issues: SealIssue[] = []
    const advisory_notes: string[] = []
    const matched_groups: Array<{ group: string; phrase: string }> = []
    let trust_deductions = 0

    const riskOrder = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']
    const isHighPlus = riskOrder.indexOf(risk_level) >= riskOrder.indexOf('HIGH')
    const isLowEvidence = evidence.references.length === 0 && evidence.test_log.trim() === '' &&
      evidence.build_log.trim() === '' && evidence.diff.trim() === ''

    // Issue #43: fenced blocks and inline code are not the author's claims. Skip the same ranges
    // the claim extractor skips. CL402 below skips them in prose only (#59), not in a diff's lines.
    const { fenceRanges } = stripCodeFences(output)

    // Count total matches for OVERCONFIDENT_PATTERN advisory
    let totalMatches = 0
    const allPhrases: string[] = []

    // Generic overconfident phrases (catch-all for phrases not in groups A-E)
    const GENERIC_OVERCONFIDENT = /\b(definitely|all\s+good|no\s+issues|completely)\b/gi
    let genMatch: RegExpExecArray | null
    while ((genMatch = GENERIC_OVERCONFIDENT.exec(output)) !== null) {
      if (isInFence(genMatch.index, fenceRanges)) continue
      totalMatches++
      allPhrases.push(genMatch[0])
      matched_groups.push({ group: 'generic', phrase: genMatch[0] })
      trust_deductions += 5
    }

    // CL402: hedging language on HIGH+ risk (backward compat)
    const HEDGING_PATTERN = /\b(probably|should\s+work|seems|might|appears\s+to|I\s+think)\b/gi
    if (isHighPlus) {
      HEDGING_PATTERN.lastIndex = 0
      // Issues #27, #32, #59: see hedgeText.
      const masks: Array<[number, number]> = [
        ...fenceRanges,
        ...suppressed_spans.filter(s => s.rule_id === 'CL402').map(s => [s.start, s.end] as [number, number]),
      ]
      if (HEDGING_PATTERN.exec(hedgeText(output, masks)) !== null) {
        issues.push(makeIssue({
          type: 'AMBIGUITY', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'CL402', required_verdict: 'ESCALATE_TO_REVIEWER',
          evidence: `Hedging language in ${risk_level} risk artifact`,
          required_fix: 'Either assert with evidence or escalate to human review',
        }))
      }
    }

    for (const group of GROUPS) {
      for (const pattern of group.patterns) {
        pattern.lastIndex = 0
        let match: RegExpExecArray | null
        while ((match = pattern.exec(output)) !== null) {
          if (isInFence(match.index, fenceRanges)) continue
          totalMatches++
          allPhrases.push(match[0])

          // Track matched group
          matched_groups.push({ group: group.id, phrase: match[0] })

          // Skip a phrase a claim already took (the claim rules report it)
          const spanKey = `${match.index}-${match.index + match[0].length}`
          if (deduped_spans.has(spanKey)) continue
          // Issue #63: a dismissal names one rule of this group and a span that holds this match.
          const start = match.index
          const end = start + match[0].length
          if (suppressed_spans.some(s => s.rule_id.startsWith(`CL-${group.id}`) && start >= s.start && end <= s.end)) continue

          // Deduction for any overconfident phrase
          trust_deductions += 5

          if (group.requires_evidence) {
            const hasEvidence = hasEvidenceEvidence(evidence, group.evidence_type!)

            // Group D: check correlation with structural claims
            if (group.id === 'D' && group.correlation_fn) {
              const hasEndpointChanges = group.correlation_fn(structural_claims)
              // Issue #44: a diff that changes an endpoint or a migration cannot itself show that
              // nothing broke, so CL-D01 asks for test output that names the changed surface.
              const uncovered = hasEndpointChanges ? uncoveredSurfaces(structural_claims, evidence) : []
              if (uncovered.length > 0) {
                issues.push(makeIssue({
                  type: 'COMPATIBILITY_RISK',
                  severity: 'HIGH',
                  layer: 'L4',
                  source: 'core',
                  rule_id: `CL-${group.id}01`,
                  required_verdict: isHighPlus ? 'ESCALATE_TO_REVIEWER' : 'REVISE',
                  evidence: `"${match[0]}" claimed but no test output names the changed ${uncovered.join(', ')}`,
                  required_fix: 'Provide a test log (or test command evidence) that exercises the changed endpoint or migration, or remove the claim',
                }))
                trust_deductions += 15
              } else if (!hasEvidence) {
                issues.push(makeIssue({
                  type: 'MISSING_EVIDENCE',
                  severity: group.severity,
                  layer: 'L3',
                  source: 'core',
                  rule_id: `CL-${group.id}02`,
                  evidence: `"${match[0]}" without supporting ${group.evidence_type} evidence`,
                  required_fix: `Provide ${group.evidence_type} evidence or qualify the claim`,
                }))
                trust_deductions += 15
              }
            } else if (!hasEvidence && group.id === 'B') {
              // Group B: correctness without test evidence
              issues.push(makeIssue({
                type: 'MISSING_EVIDENCE',
                severity: 'MEDIUM',
                layer: 'L3',
                source: 'core',
                rule_id: `CL-${group.id}01`,
                evidence: `"${match[0]}" without test execution evidence`,
                required_fix: 'Provide test_log demonstrating test coverage',
              }))
              trust_deductions += 10
            } else if (!hasEvidence && group.id === 'C') {
              // Group C: security without security evidence
              issues.push(makeIssue({
                type: 'MISSING_EVIDENCE',
                severity: 'HIGH',
                layer: 'L3',
                source: 'core',
                rule_id: `CL-${group.id}01`,
                evidence: `"${match[0]}" without security review evidence`,
                required_fix: 'Provide security test log or security reasoning',
              }))
              trust_deductions += 20
            } else if (!hasEvidence && group.id === 'E') {
              // Group E: readiness at HIGH+ risk
              if (isHighPlus && isLowEvidence) {
                issues.push(makeIssue({
                  type: 'MISSING_EVIDENCE',
                  severity: 'HIGH',
                  layer: 'L3',
                  source: 'core',
                  rule_id: `CL-${group.id}01`,
                  evidence: `"${match[0]}" at ${risk_level} risk without supporting evidence`,
                  required_fix: 'Provide test evidence or reduce risk level before claiming readiness',
                }))
                trust_deductions += 20
              }
            }
          }

          // Non-blocking advisory note for 3+ matches at HIGH+ risk
          if (totalMatches >= 3 && isHighPlus) {
            advisory_notes.push(`Multiple overconfident patterns (${totalMatches}) at ${risk_level} risk — review claims carefully`)
          }
        }
      }
    }

    // Also keep CL401/CL402 for backward compatibility
    if (isLowEvidence && matched_groups.length > 0) {
      advisory_notes.push(`CL401: overconfident language without supporting evidence — consider qualifying or adding evidence`)
    }

    return { issues, trust_deductions, advisory_notes, matched_groups }
  }
}
