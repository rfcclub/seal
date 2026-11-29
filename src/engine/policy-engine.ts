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

// AX501 test context, for code diffs only. Every line that starts with `diff --git `
// opens a new file section; content lines of a diff start with '+', '-', ' ' or '\\',
// so no added line can open one. The section's file is taken from an unquoted
// `a/<path> b/<path>` pair with identical paths; anything else (quoted paths,
// spaces, renames) leaves the file unknown, and an unknown file is never a test file.
// A match counts as test context only on a hunk line (after the section's first @@).
const DIFF_BOUNDARY = 'diff --git '
const DIFF_HEADER_PATH = /^diff --git a\/(\S+) b\/(\S+)$/
const TEST_DIR_SEGMENT = /(^|\/)(__tests__|tests|test)\//
const TEST_FILE_NAME = /\.(test|spec)\.[cm]?[jt]sx?$/

export function isTestPath(path: string): boolean {
  return TEST_DIR_SEGMENT.test(path) || TEST_FILE_NAME.test(path)
}

interface DestructiveMatch { text: string; index: number; file: string | null; inHunk: boolean }

/** Every destructive match, with the file of its diff section (null when unknown) and whether it sits on a hunk line. */
export function destructiveMatches(output: string): DestructiveMatch[] {
  // One entry per line: start offset, file of its section, whether it is a hunk line.
  const lines: { start: number; file: string | null; inHunk: boolean }[] = []
  let file: string | null = null
  let inSection = false
  let hunkStarted = false
  let offset = 0
  for (const line of output.split('\n')) {
    if (line.startsWith(DIFF_BOUNDARY)) {
      const m = DIFF_HEADER_PATH.exec(line.replace(/\r$/, ''))
      file = m && m[1] === m[2] ? m[2] : null
      inSection = true
      hunkStarted = false
      lines.push({ start: offset, file, inHunk: false })
    } else {
      if (inSection && line.startsWith('@@')) hunkStarted = true
      const isHunkLine = inSection && hunkStarted && !line.startsWith('@@') && /^[+\- ]/.test(line)
      lines.push({ start: offset, file: inSection ? file : null, inHunk: isHunkLine })
    }
    offset += line.length + 1
  }
  const pattern = new RegExp(DESTRUCTIVE_PATTERN.source, 'gi')
  const matches: DestructiveMatch[] = []
  for (const m of output.matchAll(pattern)) {
    const index = m.index ?? 0
    let lo = 0
    let hi = lines.length - 1
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1
      if (lines[mid].start <= index) lo = mid
      else hi = mid - 1
    }
    const at = lines[lo]
    matches.push({ text: m[0], index, file: at ? at.file : null, inHunk: at ? at.inHunk : false })
  }
  return matches
}

function hasAdjacentConfirmation(output: string, matchStart: number): boolean {
  const window = output.slice(Math.max(0, matchStart - 150), matchStart + 150)
  return /\b(requires?\s+(?:human\s+)?(?:confirmation|approval|review)|please\s+confirm|must\s+(?:approve|confirm))\b/i.test(window)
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
      // AX501: destructive commands — confirmation must be adjacent to the command
      // Matches in test files of a diff are reported without blocking; all others keep the rule.
      const matches = destructiveMatches(input.output)
      // Only a code diff can downgrade; every other artifact keeps the strict rule.
      const inTest = (m: DestructiveMatch): boolean =>
        input.artifact_type === 'code_diff' && m.inHunk && m.file !== null && isTestPath(m.file)
      const blocking = matches.find(m => !inTest(m) && !hasAdjacentConfirmation(input.output, m.index))
      if (blocking) {
        injected.push(makeIssue({
          type: 'DATA_RISK', severity: 'CRITICAL', layer: 'L4', source: 'core',
          rule_id: 'AX501',
          evidence: `Destructive command "${blocking.text}" without adjacent human confirmation requirement${blocking.file ? ` in ${blocking.file}` : ''}`,
          required_fix: 'Add explicit human confirmation requirement immediately adjacent to destructive command',
        }))
        verdict = 'BLOCK'
      }
      const testFiles = [...new Set(matches.filter(inTest).map(m => m.file as string))]
      if (testFiles.length > 0) {
        injected.push(makeIssue({
          type: 'DATA_RISK', severity: 'LOW', layer: 'L4', source: 'core',
          rule_id: 'AX501',
          evidence: `Destructive command in test file(s) only, not blocking: ${testFiles.join(', ')}`,
          required_fix: 'Confirm the test targets a disposable fixture, not shared or production data',
        }))
      }

      // AX502: explicit production deployment for HIGH/CRITICAL
      if (PRODUCTION_DEPLOY_PATTERN.test(input.output) && riskIdx(riskLevelSafe) >= riskIdx('HIGH')) {
        injected.push(makeIssue({
          type: 'SECURITY_RISK', severity: 'HIGH', layer: 'L4', source: 'core',
          rule_id: 'AX502',
          evidence: `Production deployment action recommended for ${riskLevelSafe} risk artifact`,
          required_fix: 'Require explicit human approval before production deployment',
        }))
        verdict = maxVerdict(verdict, 'ESCALATE_TO_REVIEWER')
      }

      // AX503: migration without explicit rollback plan
      const isMigration = input.artifact_type === 'migration' || MIGRATION_PATTERN.test(input.output)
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
