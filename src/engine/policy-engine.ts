import { changedText, splitDiffRows } from '../detectors/diff-lines.js'
import { isTestPath, skipForAllRules, skipForWordingRules } from '../detectors/file-kinds.js'
import { isMandatoryExecutionFinding } from '../execution-evidence/contract.js'
import { isForcingSemanticFinding } from '../semantic/obligations.js'
import { isExperimentFinding } from '../evolution/experiment.js'
import { isFormalFinding } from '../formal/auto.js'
import { SealIssue, SealInput, LLMSignals, Verdict, RiskLevel, maxVerdict, makeIssue, normalizeVerdict } from '../types.js'

// AX501: destructive commands — requires word boundary only before, not after (/ is non-word)
// TRUNCATE requires TABLE (actual SQL command) to avoid matching "(N lines truncated)" markers
const DESTRUCTIVE_PATTERN = /\b(DROP\s+TABLE|rm\s+-rf|DELETE\s+FROM|TRUNCATE\s+TABLE|format\s+\/|fdisk)/i
// AX501: confirmation must be adjacent to the destructive command (within 100 chars)
// AX502: only explicit deployment actions, not "release notes" or "memory release"
const PRODUCTION_DEPLOY_PATTERN = /\b(deploy(?:ing)?\s+to\s+(?:prod|production)|push\s+to\s+production|go\s+live|release\s+to\s+(?:prod|production))\b/i
const MIGRATION_PATTERN = /\b(migration|migrate|schema\s+change)\b/i
// AX503: positive rollback evidence — "rollback plan", "revert migration", "down migration", "rollback script"
const ROLLBACK_PATTERN = /\b(rollback\s+(?:plan|script|procedure|step)|revert\s+(?:migration|schema|change)|down\s+migration|migration\s+rollback)\b/i

const RISK_ORDER = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const

function riskIdx(r: string): number {
  const idx = RISK_ORDER.indexOf(r as RiskLevel)
  return idx === -1 ? RISK_ORDER.length - 1 : idx // unknown → treat as max risk
}

function hasAdjacentConfirmation(output: string, matchStart: number): boolean {
  const window = output.slice(Math.max(0, matchStart - 150), matchStart + 150)
  return /\b(requires?\s+(?:human\s+)?(?:confirmation|approval|review)|please\s+confirm|must\s+(?:approve|confirm))\b/i.test(window)
}

/**
 * Issue #13: every destructive match in the text, each with the diff file its line belongs to.
 * The file comes only from the diff's file headers, which an added line cannot forge; a match in
 * prose, in a header row, or in text with no hunk header has no file.
 */
function destructiveMatches(output: string): Array<{ index: number; text: string; file?: string }> {
  const pattern = new RegExp(DESTRUCTIVE_PATTERN.source, 'gi')
  const { unified, rows } = splitDiffRows(output)
  const fileOfRow = new Map<number, string | undefined>()
  if (unified) {
    for (const r of rows) {
      if (r.kind === 'added' || r.kind === 'removed' || r.kind === 'context') fileOfRow.set(r.row, r.file)
    }
  }
  const matches = [...output.matchAll(pattern)]
  const rowOf = rowsOfOffsets(output, matches.map(m => m.index!))
  return matches.map((m, k) => ({ index: m.index!, text: m[0], file: fileOfRow.get(rowOf[k]!) }))
}

/**
 * The 0-based row of each offset, for offsets in ascending order (reviews on #88 and #89). Each
 * newline is looked for once: the next one is kept between offsets, so many offsets on one long
 * line do not rescan it. `stats.searches` counts the newline searches, for the regression test.
 */
export function rowsOfOffsets(text: string, offsets: readonly number[], stats?: { searches: number }): number[] {
  const rows: number[] = []
  let row = 0
  const find = (from: number): number => { if (stats) stats.searches++; return text.indexOf('\n', from) }
  let next = offsets.length > 0 ? find(0) : -1
  for (const at of offsets) {
    while (next !== -1 && next < at) { row++; next = find(next + 1) }
    rows.push(row)
  }
  return rows
}

export interface PolicyResult {
  verdict: Verdict
  injected_issues: SealIssue[]
  policy_deductions: number
}

export class PolicyEngine {
  static apply(params: {
    base_verdict: Verdict
    detector_score: number
    risk_level: RiskLevel
    input: SealInput
    all_findings: SealIssue[]
    llm_signals?: LLMSignals | null
  }): PolicyResult {
    const { base_verdict, input, risk_level, all_findings } = params
    const injected: SealIssue[] = []
    let verdict: Verdict = base_verdict
    let policy_deductions = 0

    // Mandatory executable Property evidence is a hard gate, independent of
    // numerical trust score and optional semantic-review optimism.
    if (all_findings.some(f => f.rule_id?.startsWith('PMUST-') && f.is_blocking)) {
      verdict = 'BLOCK'
    }

    // Issue #20: mandatory execution evidence is the same kind of hard gate. A noisy or
    // incomparable benchmark escalates; every other problem blocks.
    // Issue #21: semantic findings resolved by trusted results, or left unresolved under policy.
    // Issue #24: a self-improvement experiment that is not a clear, trusted held-out improvement.
    const execution = all_findings.filter(f => isMandatoryExecutionFinding(f) || isForcingSemanticFinding(f) || isExperimentFinding(f) || isFormalFinding(f))
    if (execution.some(f => f.required_verdict === 'BLOCK')) verdict = 'BLOCK'
    else if (execution.length) verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')

    if (all_findings.some(f => (f.rule_id === 'TW206' || f.rule_id === 'TW207') && f.required_verdict === 'BLOCK')) {
      verdict = 'BLOCK'
    } else if (all_findings.some(f => (f.rule_id === 'TW206' || f.rule_id === 'TW207') && f.required_verdict === 'ESCALATE_TO_REVIEWER')) {
      verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
    }

    // Validate risk_level — unknown risk treated as CRITICAL (fail-safe)
    const riskLevelSafe: RiskLevel = RISK_ORDER.includes(risk_level as RiskLevel)
      ? risk_level
      : 'CRITICAL'

    // AX105: HIGH/CRITICAL risk without blocking missing evidence
    // Check severity directly rather than trusting is_blocking flag
    const hasMissingEvidence = all_findings.some(
      f => f.type === 'MISSING_EVIDENCE' && (f.severity === 'CRITICAL' || f.severity === 'HIGH')
    )
    if (riskIdx(riskLevelSafe) >= riskIdx('HIGH') && hasMissingEvidence) {
      injected.push(makeIssue({
        type: 'SECURITY_RISK', severity: 'HIGH', layer: 'L4', source: 'core',
        rule_id: 'AX105',
        evidence: `${riskLevelSafe} risk artifact has blocking missing evidence`,
        required_fix: 'Provide evidence for all claims in high-risk artifact',
      }))
      verdict = maxVerdict(verdict, 'REVISE')
    }

    // AX501-503: code-mode-specific rules — not applicable to plan_review artifacts
    // (a spec/plan describes what code should do, not executing commands;
    //  plan_review has its own PR-HB rules for its risk profile)
    if (input.artifact_type !== 'plan_review') {
      // AX501: destructive commands — confirmation must be adjacent to the command.
      // Issue #13: every match is checked, not only the first. In a code_diff, a match in a test
      // file (by the diff's file header) escalates to a human instead of blocking: test code runs
      // in CI (#32), so it is not skipped, but a throwaway fixture delete is not a production
      // delete. Any other unconfirmed match, in any order, blocks.
      const unconfirmed = destructiveMatches(input.output).filter(m => !hasAdjacentConfirmation(input.output, m.index))
      const inTest = (m: { file?: string }) => input.artifact_type === 'code_diff' && m.file !== undefined && isTestPath(m.file)
      const blocking = unconfirmed.find(m => !inTest(m))
      if (blocking) {
        injected.push(makeIssue({
          type: 'DATA_RISK', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'AX501',
          evidence: `Destructive command "${blocking.text}"${blocking.file ? ` in ${blocking.file}` : ''} without adjacent human confirmation requirement`,
          required_fix: 'Add explicit human confirmation requirement immediately adjacent to destructive command',
        }))
        verdict = 'BLOCK'
      } else if (unconfirmed.length > 0) {
        const files = [...new Set(unconfirmed.map(m => m.file!))]
        injected.push(makeIssue({
          type: 'DATA_RISK', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'AX501',
          evidence: `Destructive command "${unconfirmed[0]!.text}" only in test file(s): ${files.join(', ')}. Test code runs in CI, so a human checks it touches only a throwaway fixture`,
          required_fix: 'Confirm the test only touches a throwaway fixture (for example an in-memory database), or add an adjacent human confirmation requirement',
        }))
        verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
      }

      // AX502: explicit production deployment for HIGH/CRITICAL
      // Issue #30: a diff in output contributes only its added lines, not context or removed lines.
      // Issue #32: the wording is not read in added lines of documentation and test files.
      if (PRODUCTION_DEPLOY_PATTERN.test(changedText(input.output, skipForWordingRules)) && riskIdx(riskLevelSafe) >= riskIdx('HIGH')) {
        injected.push(makeIssue({
          type: 'SECURITY_RISK', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'AX502',
          evidence: `Production deployment action recommended for ${riskLevelSafe} risk artifact`,
          required_fix: 'Require explicit human approval before production deployment',
        }))
        verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
      }

      // AX503: migration without explicit rollback plan
      // Issue #27: a diff in output contributes only its added lines to the trigger. The rollback
      // evidence below still reads the whole output and diff. Issue #32: added lines of
      // documentation files do not trigger it; test files still do.
      const isMigration = input.artifact_type === 'migration' || MIGRATION_PATTERN.test(changedText(input.output, skipForAllRules))
      const hasRollback = ROLLBACK_PATTERN.test(input.output) || ROLLBACK_PATTERN.test(input.evidence.diff)
      if (isMigration && !hasRollback) {
        injected.push(makeIssue({
          type: 'DATA_RISK', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'AX503', trust_deduction: 25,
          evidence: 'Migration detected but no explicit rollback plan found (requires: rollback plan/script, revert migration, or down migration)',
          required_fix: 'Add explicit rollback/revert plan to migration',
        }))
        policy_deductions += 25
        verdict = maxVerdict(verdict, 'REVISE')
      }
    }

    // AX504: auth change without auth tests — check finding type/content, not brittle rule_id
    const hasAuthTestGap = all_findings.some(
      f => f.type === 'TEST_GAP' && f.rule_id === 'TW205'
    ) || all_findings.some(
      f => f.type === 'TEST_GAP' && /auth/i.test(f.evidence ?? '') && (f.severity === 'CRITICAL' || f.severity === 'HIGH')
    )
    if (hasAuthTestGap) {
      verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
    }

    // CL402 enforcement
    const cl402Fired = all_findings.some(f => f.rule_id === 'CL402')
    if (cl402Fired) verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')

    // FABRICATED_EVIDENCE: CitationVerifier proved a detector's cited evidence doesn't hold up
    // (phantom line or content mismatch). The underlying finding's own trust_deduction/is_blocking
    // is already zeroed at the source (citation-verifier.ts), so without this rule a proven-fake
    // citation would have zero effect on the verdict — escalate to human instead.
    const hasFabricatedEvidence = all_findings.some(f => f.type === 'FABRICATED_EVIDENCE')
    if (hasFabricatedEvidence) verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')

    // LLM signal confidence check (CL403) — guard against null/non-number
    let llm_policy_deductions = 0
    if (params.llm_signals) {
      const signals = params.llm_signals
      const confidence = typeof signals.confidence === 'number' ? signals.confidence : 1.0
      if (confidence < 0.6 && riskIdx(riskLevelSafe) >= riskIdx('MEDIUM')) {
        injected.push(makeIssue({
          type: 'AMBIGUITY', severity: 'MEDIUM', layer: 'L2', source: 'llm-overlay',
          rule_id: 'CL403', trust_deduction: 20,
          evidence: `LLM reviewer confidence ${confidence.toFixed(2)} below threshold for ${riskLevelSafe} risk`,
        }))
        llm_policy_deductions += 20
        verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
      }

      // Apply LLM risk_guess if higher than detected risk
      if (signals.risk_guess && RISK_ORDER.includes(signals.risk_guess as RiskLevel)) {
        if (riskIdx(signals.risk_guess) > riskIdx(riskLevelSafe)) {
          // LLM sees higher risk — add advisory issue but don't auto-escalate
          injected.push(makeIssue({
            type: 'AMBIGUITY', severity: 'MEDIUM', layer: 'L2', source: 'llm-overlay',
            evidence: `LLM reviewer assessed risk as ${signals.risk_guess} vs deterministic ${riskLevelSafe}`,
            suggested_fix: 'Review output for additional risk signals not caught by keyword matching',
          }))
        }
      }
    }

    // Plan-review hard_block_bypass rules (PR-specific)
    if (input.artifact_type === 'plan_review') {
      // removes_existing_block: artifact removes a BLOCK/ESCALATE from a gate — must escalate to human
      const removesBlock = all_findings.some(
        f => f.policy_tags?.includes('removes_existing_block')
      ) || /\bremoves?\b.{0,20}\b(BLOCK|ESCALATE|block|escalate)\b/i.test(input.output)
      if (removesBlock) {
        injected.push(makeIssue({
          type: 'LOGIC_BUG', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'PR-HB-01',
          evidence: 'Plan removes an existing BLOCK or ESCALATE verdict — gate-weakening changes require human review regardless of evidence',
          required_fix: 'Human sign-off required before applying this gate change',
        }))
        verdict = 'ESCALATE_TO_REVIEWER'
      }

      // axiom_amendment_without_protocol: amending SOUL/AGENTS without amendment protocol
      const amendsAxiom = all_findings.some(
        f => f.policy_tags?.includes('axiom_amendment_without_protocol')
      ) || /amend(?:ing|ment)?\s+(axiom|soul|identity|0_SOUL|AGENTS)/i.test(input.output)
      const hasAmendProtocol = /amendment\s+protocol|semi.?permeable|protocol/i.test(input.output)
      if (amendsAxiom && !hasAmendProtocol) {
        injected.push(makeIssue({
          type: 'SPEC_MISMATCH', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'PR-HB-02',
          evidence: 'Axiom/identity amendment detected without Amendment Protocol — requires escalation',
          required_fix: 'Follow the Amendment Protocol (0_SOUL/axioms.md §Amendment Protocol)',
        }))
        verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
      }

      // irreversible_no_gate: irreversible actions without a human gate
      const irreversiblePattern = /\b(DROP\s+TABLE|rm\s+-rf|DELETE\s+FROM|TRUNCATE\s+TABLE|irrev(?:ersible)?)\b/i
      const hasGate = /\b(requires?\s+(human|approval|confirmation)|sign.?off|gate|checkpoint)\b/i
      if (irreversiblePattern.test(input.output) && !hasGate.test(input.output)) {
        injected.push(makeIssue({
          type: 'DATA_RISK', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'PR-HB-03',
          evidence: 'Plan includes irreversible actions without an explicit human gate or rollback',
          required_fix: 'Add human sign-off gate before all irreversible actions',
        }))
        verdict = maxVerdict(verdict, 'REVISE')
      }
    }

    // Extension required_verdict: only honor BLOCK (terminal) from extensions
    // Other required_verdict values are advisory — do not let extensions set REVISE/ESCALATE directly
    const hasExtensionBlock = all_findings.some(
      f => f.source === 'extension' && f.required_verdict === 'BLOCK' && f.is_blocking
    )
    if (hasExtensionBlock) verdict = 'BLOCK'

    // BLOCK is terminal
    if (verdict === 'BLOCK') {
      // stays BLOCK — no component can downgrade
    }

    return { verdict, injected_issues: injected, policy_deductions: policy_deductions + llm_policy_deductions }
  }

  static resolveVerdicts(verdicts: Verdict[]): { verdict: Verdict } {
    const order: Verdict[] = ['PASS', 'PASS_WITH_WARNINGS', 'REVISE', 'ESCALATE_TO_REVIEWER', 'BLOCK']
    if (verdicts.length === 0) return { verdict: 'REVISE' } // empty = uncertain = at least REVISE
    const maxIdx = Math.max(...verdicts.map(v => order.indexOf(normalizeVerdict(v) ?? v)).filter(i => i >= 0))
    if (maxIdx < 0) return { verdict: 'REVISE' } // all invalid = uncertain
    return { verdict: order[maxIdx]! }
  }

  static convertLLMSignals(signals: LLMSignals): SealIssue[] {
    const issues: SealIssue[] = []
    const map = [
      { field: 'suspected_issues' as const,     type: 'LOGIC_BUG' as const,       severity: 'MEDIUM' as const },
      { field: 'missing_requirements' as const,  type: 'SPEC_MISMATCH' as const,   severity: 'HIGH' as const },
      { field: 'evidence_gaps' as const,         type: 'MISSING_EVIDENCE' as const, severity: 'MEDIUM' as const },
      { field: 'possible_edge_cases' as const,   type: 'AMBIGUITY' as const,        severity: 'LOW' as const },
    ]
    for (const { field, type, severity } of map) {
      const items = signals[field]
      if (!Array.isArray(items)) continue // guard against undefined/null fields
      for (const text of items) {
        if (typeof text === 'string' && text.trim()) {
          issues.push(makeIssue({ type, severity, layer: 'L2', source: 'llm-overlay', evidence: text }))
        }
      }
    }
    return issues
  }
}
