import { SealInput, SealVerdict, SealExtension, LLMReviewerAdapter, LLMSignals, SealIssue, makeIssue, maxVerdict, ScoreBreakdown, FabricatedEvidence } from './types.js'
import { TrustMemory } from './trust-memory.js'
import { InputNormalizer } from './engine/input-normalizer.js'
import { ClaimExtractor } from './detectors/claim-extractor.js'
import { ArtifactClassifier } from './detectors/artifact-classifier.js'
import { RiskClassifier } from './detectors/risk-classifier.js'
import { EvidenceChecker } from './detectors/evidence-checker.js'
import { EvidenceGapDetector, isUsableBuildLog, isUsableTestLog } from './detectors/evidence-gap-detector.js'
import { SpecCoverageDetector } from './detectors/spec-coverage-detector.js'
import { SpecCoverageValidator } from './detectors/spec-coverage-validator.js'
import { TestWeaknessDetector } from './detectors/test-weakness-detector.js'
import { ConfidenceLanguageDetector } from './detectors/confidence-language-detector.js'
import { HeuristicScorer } from './engine/heuristic-scorer.js'
import { PolicyEngine } from './engine/policy-engine.js'
import { ExtensionRegistry } from './engine/extension-registry.js'
import { VerdictFormatter } from './engine/verdict-formatter.js'
import { CitationVerifier, AbsencePattern } from './engine/citation-verifier.js'
import { runPlanReviewPipeline } from './engine/plan-review-pipeline.js'
import { FalsificationDetector, type FalsificationAdapter } from './detectors/falsification-detector.js'
import { skippedFiles } from './detectors/diff-lines.js'
import { skipForAllRules, skipForWordingRules } from './detectors/file-kinds.js'
import { reviewPropertyEvidence, type PropertyReviewOptions } from './property/policy.js'
import { reviewWithAdjudicator, type AdjudicatorAdapter, type WithAdjudicatorOptions, type CoreInternal } from './engine/adjudicator.js'
import { reviewWithNamedPhrases } from './engine/named-phrases.js'
import type { TestReportAttestor } from './reports/test-reports.js'
import { evaluateExecutionEvidence, type ExecutionEvidenceOptions } from './execution-evidence/contract.js'
import { evaluateSemanticFindings, type SemanticOptions } from './semantic/obligations.js'
import { evaluateExperimentEvidence, type ExperimentEvidenceOptions } from './evolution/experiment.js'
import { evaluateFormalReview, type FormalReviewOptions } from './formal/auto.js'
import { stripDiagnostics } from './diagnostics/diagnostics.js'
import { buildAssurance, type LlmReviewStatus } from './assurance/assurance.js'
import { decideL2Run, validateLLMSignals, applyL2Policy, l2RequiredIssue, reviewerFailure, type L2Failure, type L2Policy, type L2ReviewReport } from './engine/l2-policy.js'
import { resolveDynamicProfile, type DynamicProfile } from './engine/dynamic-profile.js'
import { VERSION } from './version.js'

/** Options from the calling application, separate from the reviewed input. */
export interface ReviewOptions extends PropertyReviewOptions {
  /**
   * Issue #47: the operator declares the artifact low risk. Risk becomes LOW when no risk pattern
   * matched; any match still wins. LOW turns off rules that apply at MEDIUM or higher (CL403,
   * TW202, the production-claim evidence gap). Set it only from trusted code or an operator's
   * command line, never from the reviewed input: `input.risk_hint: 'LOW'` does not lower risk.
   */
  operatorLowRisk?: boolean
  /**
   * Attests `evidence.test_reports` the calling application trusts, such as those whose digests its
   * CI job recorded (attestTestReportsByDigest). Only attested reports count as coverage; any
   * readable report can still show a failing test. Never build it from the reviewed input.
   */
  attestTestReport?: TestReportAttestor
  /**
   * The revision under review (a commit or tree id), from trusted code. A test report counts as
   * coverage only when the attestor confirms it was produced for this revision and this spec;
   * without it, no report counts.
   */
  reviewedRevision?: string
  /**
   * Issue #23: what the L2 (LLM reviewer) findings mean. 'optional' (default): advisory, never
   * blocking; a failure keeps the deterministic verdict. 'required': the review must complete,
   * MEDIUM or higher findings block and escalate, and a missing, failed or unsupported review
   * escalates (L2REQ); the heuristic score cannot skip it. 'off': the reviewer is never called.
   * Set it from trusted code or the operator's command line, never from the reviewed input.
   */
  l2Policy?: L2Policy
  /** Hybrid formal verification (gdp-wired) options from trusted caller / CLI flags. */
  formal?: FormalReviewOptions
  /** Dynamic rigor profile (`off` | `auto` | `helium` | `neon` | `carbon`). Defaults to `off` in API for backwards compat. */
  profile?: DynamicProfile
}

const registry = new ExtensionRegistry()
let llmAdapter: LLMReviewerAdapter | null = null
let llmMode: 'always' | 'auto' = 'always'
let llmName: string | undefined
let trustMemory: TrustMemory | null = null
let adjudicator: AdjudicatorAdapter | null = null
let adjudicatorOptions: WithAdjudicatorOptions = {}

/** Issue #63: the claim type behind each claim rule, so a dismissal can set aside one claim for one rule. */
const CLAIM_RULE: Record<string, string> = {
  test_result_claim: 'E001', build_claim: 'E002', risk_claim: 'E003', production_claim: 'E004',
}

/** One deterministic pass of a code review; keyed by a private symbol so it is not public API. */
const CORE = Symbol('seal.core')

function recordTrust(input: SealInput, verdict: SealVerdict): void {
  const agentId = input.context?.agent_id
  if (!trustMemory || !agentId) return
  trustMemory.record(agentId, {
    verdict: verdict.verdict,
    trust_score: verdict.trust_score,
    risk_level: verdict.risk_level,
    blocking_count: verdict.blocking_issues.length,
  })
  verdict.trust_memory_summary = trustMemory.getSummary(agentId)
}

/** context.scope_files: the files under review. Anything else in the diff is ignored by the auth risk flag. */
function scopeFilesOf(context: SealInput['context']): string[] | undefined {
  const s = context?.scope_files
  if (!Array.isArray(s)) return undefined
  const files = s.filter((x): x is string => typeof x === 'string' && x.trim() !== '')
  return files.length > 0 ? files : undefined
}

export const Seal = {
  extend(ext: SealExtension): void {
    registry.add(ext)
  },

  // mode 'auto' (AD-5): only call the LLM reviewer when HeuristicScorer.isAmbiguous(detectorScore)
  // — additive, default ('always') behavior is unchanged.
  // Issue #23: name is reported in l2_review.adapter; without it the adapter's own name is used.
  withLLM(adapter: LLMReviewerAdapter | null, opts?: { mode?: 'always' | 'auto'; name?: string }): void {
    llmAdapter = adapter
    llmMode = opts?.mode ?? 'always'
    llmName = opts?.name ?? (typeof adapter?.name === 'string' ? adapter.name : undefined)
  },

  /**
   * Issue #46: set or clear (null) the adapter that runs the four PR004 falsification probes in
   * plan reviews. Process-wide, like withLLM: every later plan review in this process receives
   * the full SealInput through this adapter. Set it once at startup in a single-tenant process;
   * do not swap it per request in a process that reviews plans for independent callers.
   * Findings are never blocking, and their effect on the verdict is capped at REVISE.
   */
  withFalsification(adapter: FalsificationAdapter | null): void {
    FalsificationDetector.withAdapter(adapter)
  },

  withTrustMemory(mem: TrustMemory): void {
    trustMemory = mem
  },

  /**
   * Issue #63: set or clear (null) the adjudicator, a decision model that may dismiss one rule hit
   * it can show is a mention, a comment or a test fixture, and mark added source lines as
   * security-relevant. Seal checks each answer before using it (see engine/adjudicator.ts).
   * Process-wide, like withLLM. Code reviews only; plan reviews never call it.
   * mode 'always' (default) calls it on every code review that is not BLOCK, so it can also raise;
   * 'flags' only when a blocking rule fired. Accepted dismissals are advice unless the operator
   * sets applyDismissals: true; raises always apply, and only tighten.
   */
  withAdjudicator(adapter: AdjudicatorAdapter | null, opts?: WithAdjudicatorOptions): void {
    adjudicator = adapter
    adjudicatorOptions = { mode: opts?.mode ?? 'always', applyDismissals: opts?.applyDismissals === true }
  },

  async review(rawInput: Partial<SealInput>, options: ReviewOptions & ExecutionEvidenceOptions & SemanticOptions & ExperimentEvidenceOptions = {}): Promise<SealVerdict> {
    // Step 1: Normalize input
    const input = InputNormalizer.normalize(rawInput)

    // plan_review mode: dedicated 4-stage pipeline (unchanged)
    if (input.artifact_type === 'plan_review') {
      // Issue #23: plan reviews run no L2 review; say so rather than a silent no-op.
      const policy = options.l2Policy ?? 'optional'
      const l2_review: L2ReviewReport = {
        status: policy === 'off' ? 'OFF' : 'NOT_SUPPORTED', policy, mode: llmMode, findings: 0,
        ...(llmAdapter && llmName ? { adapter: llmName } : {}),
      }
      const plan = await runPlanReviewPipeline(input, registry, trustMemory, {
        operatorLowRisk: options.operatorLowRisk === true,
        l2Required: l2RequiredIssue(l2_review),
      })
      return { ...plan, l2_review }
    }

    // Issue #59: phrases the output only names are set aside for the claim and wording rules.
    const core = (i: SealInput, internal: CoreInternal) =>
      reviewWithNamedPhrases(i, internal, (i2, int2) => Seal[CORE](i2, options, int2), recordTrust)
    if (!adjudicator) return core(input, {})
    return reviewWithAdjudicator(input, adjudicator, adjudicatorOptions, core, recordTrust)
  },

  async [CORE](input: SealInput, options: ReviewOptions & ExecutionEvidenceOptions & SemanticOptions & ExperimentEvidenceOptions, internal: CoreInternal): Promise<SealVerdict> {
    // Step 1b: Capture pre-flight hash for pipeline integrity
    const preflightHash = CitationVerifier.computeHash(input.output + input.evidence.diff)

    // Step 2: Extract claims (behavioral + structural)
    const claims = ClaimExtractor.extract(input.output)
    // Issue #44: no claim rule checks compatibility claims, so the CL-D rules must not skip them.
    const usedSpans = ClaimExtractor.getUsedSpans(claims.filter(c => c.type !== 'compatibility_claim'))
    const structuralClaims = ClaimExtractor.extractStructural(input.evidence.diff)

    // Step 3: Classify artifact
    const artifactCtx = ArtifactClassifier.classify(input.artifact_type)

    // Step 4: Classify risk
    const riskResult = RiskClassifier.classify({
      output: input.output,
      diff: input.evidence.diff,
      risk_hint: input.risk_hint,
      scope_files: scopeFilesOf(input.context),
      operator_low_risk: options.operatorLowRisk === true,
      exclude: internal.suppress?.riskLines,
    })
    // Issue #63: lines an adjudicator marked security-relevant count as auth matches (RK-ADJ).
    if (internal.forcedAuth && internal.forcedAuth.length > 0) {
      riskResult.matched_rules.push('RK-ADJ')
      riskResult.high_matches.push(...internal.forcedAuth)
      if (riskResult.risk_level === 'LOW' || riskResult.risk_level === 'MEDIUM') riskResult.risk_level = 'HIGH'
    }

    // Step 4b: Resolve dynamic workflow profile (auto | helium | neon | carbon)
    const dynProfile = resolveDynamicProfile({
      requested: options.profile,
      input,
      riskLevel: riskResult.risk_level,
      formal: options.formal,
      l2Policy: options.l2Policy,
      hasLlmAdapter: !!llmAdapter,
    })
    const effectiveFormalOptions = dynProfile.formalMode
      ? { ...(options.formal ?? {}), mode: dynProfile.formalMode }
      : options.formal
    const evidenceResults = EvidenceChecker.check(input.evidence.references, { mode: 'portable' })

    // Collect evidence checker issues
    const evidenceIssues: SealIssue[] = []
    for (const result of evidenceResults) {
      if (!result.structurally_valid) {
        evidenceIssues.push(makeIssue({
          type: 'MISSING_EVIDENCE', severity: 'MEDIUM', layer: 'L3', source: 'core',
          evidence: `Malformed evidence envelope: ${result.mismatch_detail ?? 'invalid structure'}`,
        }))
      } else if (result.filesystem_verified === false) {
        evidenceIssues.push(makeIssue({
          type: 'MISSING_EVIDENCE', severity: 'HIGH', layer: 'L3', source: 'core',
          evidence: result.mismatch_detail ?? 'Evidence file could not be verified',
          required_fix: 'Fix evidence path or snapshot',
        }))
      }
    }

    // Step 6: Evidence gap detection
    // Issue #63: a claim an adjudicator showed is only named drops out of its own E rule only.
    const spans = internal.suppress?.spans ?? []
    const gapClaims = spans.length === 0 ? claims : claims.filter(c =>
      !spans.some(s => s.rule_id === CLAIM_RULE[c.type] && c.start_pos >= s.start && c.end_pos <= s.end))
    const reportContext = { spec: input.spec, attestTestReport: options.attestTestReport, reviewedRevision: options.reviewedRevision }
    const gapResult = EvidenceGapDetector.detect(gapClaims, input.evidence, riskResult.risk_level, reportContext)

    // Step 7: Spec coverage — use SpecCoverageValidator (Level 1) when test_log available
    // Falls back to SpecCoverageDetector (keyword-based) when no test_log for backward compat
    let specCoverageResult
    let specDetectorResult
    const testReports = Array.isArray(input.evidence.test_reports) ? input.evidence.test_reports : []
    if (input.evidence.test_log.trim().length > 0 || testReports.length > 0) {
      specCoverageResult = SpecCoverageValidator.validate(input.spec, input.evidence.test_log, input.evidence.diff, testReports, options.attestTestReport, options.reviewedRevision)
      specDetectorResult = { issues: [], assumptions: [] }
    } else {
      specCoverageResult = { issues: [], assumptions: [], trust_deductions: 0, coverage: [] }
      specDetectorResult = SpecCoverageDetector.detect(input.spec, input.output)
    }

    // Step 8: Test weakness detection
    // RK-HIGH: auth in added or changed lines. RK-HIGH-REMOVED: removed auth code (its own rule).
    const authFlagged = riskResult.matched_rules.includes('RK-HIGH') || riskResult.matched_rules.includes('RK-HIGH-REMOVED') || riskResult.matched_rules.includes('RK-ADJ')
    const testResult = TestWeaknessDetector.detect({
      artifact_type: input.artifact_type,
      output: input.output,
      risk_level: dynProfile.testWeaknessRisk,
      auth_flagged: authFlagged,
      auth_matches: [...riskResult.high_matches, ...riskResult.removed_high_matches],
      report_context: reportContext,
    }, input.evidence)

    // Step 9: Confidence language detection (now with structural claims)
    const confResult = ConfidenceLanguageDetector.detect({
      output: input.output,
      risk_level: riskResult.risk_level,
      evidence: input.evidence,
      deduped_spans: usedSpans,
      structural_claims: structuralClaims,
      suppressed_spans: spans,
    })
    const effectiveConfIssues = dynProfile.suppressConfidenceWording ? [] : confResult.issues

    // Issue #20: trusted execution evidence (strict mode) or a note that the logs are only text (heuristic mode).
    // A trusted verifier is asked once per review, even when an adjudicator runs a second pass.
    const once = <T>(key: string, run: () => Promise<T>): Promise<T> => {
      const cache = internal.evidenceCache
      if (!cache) return run()
      if (!cache.has(key)) cache.set(key, run())
      // Each pass gets its own copy, so one pass cannot change what the other sees.
      return (cache.get(key) as Promise<T>).then(r => structuredClone(r))
    }
    const execution = await once('execution', () => evaluateExecutionEvidence(input, options))
    // Issue #21: untrusted semantic findings become candidate obligations; only trusted results resolve them.
    const semantic = await once('semantic', () => evaluateSemanticFindings(input, options))
    // Issue #24: a self-improvement candidate is accepted only on a trusted held-out comparison.
    const experiment = await once('experiment', () => evaluateExperimentEvidence(input, options))
    // Issue #22: the Property review also says what happened to each contract, for the assurance report.
    // Asked once per review too: a second wording or adjudicator pass reuses the verifier's answer.
    const property = await once('property', () => reviewPropertyEvidence(input, options))
    const formal = await once('formal', () => evaluateFormalReview(input, { ...options, formal: effectiveFormalOptions }))

    // Collect all detector findings
    const allDetectorFindings: SealIssue[] = [
      ...property.issues,
      ...formal.issues,
      ...execution.issues,
      ...semantic.issues,
      ...experiment.issues,
      ...evidenceIssues,
      ...gapResult.issues,
      ...specDetectorResult.issues,
      ...specCoverageResult.issues,
      ...testResult.issues,
      ...effectiveConfIssues,
    ]

    // Collect advisory notes
    const advisoryNotes: string[] = [
      ...confResult.advisory_notes,
      ...formal.advisory_notes,
      ...dynProfile.advisoryNotes,
    ]
    // Issue #32: name the files whose diff lines the rules did not read, so the skip is reviewable.
    const docFiles = [...new Set([...skippedFiles(input.output, skipForAllRules), ...skippedFiles(input.evidence.diff, skipForAllRules)])]
    if (docFiles.length > 0) {
      advisoryNotes.push(
        `Changed lines in documentation files did not trigger RK-CRITICAL, RK-HIGH, RK-HIGH-REMOVED, RK-MEDIUM, AX502, AX503 or CL402 ` +
        `(AX501 still reads all of output, and AX503 still reads them as rollback evidence): ${docFiles.join(', ')}`,
      )
    }
    const testFiles = skippedFiles(input.output, f => skipForWordingRules(f) && !skipForAllRules(f), ['added'])
    if (testFiles.length > 0) {
      advisoryNotes.push(
        `Added lines in test files did not trigger the wording rules CL402 (hedging) and AX502 (deployment wording); ` +
        `RK-CRITICAL, RK-HIGH, RK-HIGH-REMOVED, RK-MEDIUM, AX501 (which escalates rather than blocks there) and AX503 still read them: ${testFiles.join(', ')}`,
      )
    }

    // Step 9b: CitationVerifier — verify all detector findings that have citations
    const artifactContent = input.output
    const absencePatterns: AbsencePattern[] = [
      { positive: /\b(function|endpoint|route|app\.(get|post|put|delete|patch))\b/i, negated: /\b(auth|guard|middleware|@Authenticated|@Authorize|requireAuth)\b/i, label: 'auth' },
      { positive: /\b(migration|CREATE\s+TABLE|ALTER\s+TABLE|schema)\b/i, negated: /\b(rollback|revert|down\s+migration)\b/i, label: 'rollback' },
    ]

    const { issues: verifiedFindings, fabricated: fabricatedEvidence } = CitationVerifier.verifyIssues(
      allDetectorFindings,
      artifactContent,
      'artifact',  // logical file name for citation matching
      { absencePatterns },
    )

    // Step 9c: Pipeline integrity check
    const currentHash = CitationVerifier.computeHash(input.output + input.evidence.diff)
    const integrityPassed = CitationVerifier.checkIntegrity(preflightHash, currentHash)
    let pipelineIntegrityIssues: SealIssue[] = []
    if (!integrityPassed) {
      pipelineIntegrityIssues.push(makeIssue({
        type: 'OTHER',
        severity: 'CRITICAL',
        layer: 'L4',
        source: 'core',
        evidence: 'Pipeline integrity check failed — artifact changed mid-review',
        required_verdict: 'ESCALATE_TO_REVIEWER',
        required_fix: 'Review the artifact again from scratch',
      }))
    }

    // Add risk deduction as synthetic finding for HeuristicScorer
    const riskDeductionFindings = riskResult.trust_deduction > 0
      ? [{ trust_deduction: riskResult.trust_deduction } as SealIssue]
      : []

    // Evidence bonus
    // In strict mode the logs are only what the agent wrote; trusted receipts replace them, so they earn no bonus.
    const evidenceFields = execution.report?.mode === 'strict' ? ['diff'] as const : ['test_log', 'build_log', 'diff'] as const
    const validatedReferenceCount = evidenceResults.filter(r => r.structurally_valid && r.filesystem_verified !== false).length
    const fieldBonus = evidenceFields.filter(f => {
      const val = input.evidence[f]
      if (!val || typeof val !== 'string' || !val.trim()) return false
      if (f === 'test_log' && !isUsableTestLog(val)) return false
      if (f === 'build_log' && !isUsableBuildLog(val)) return false
      const failPattern = /\b(FAIL|ERROR|failed|error:)\b/i
      return !failPattern.test(val)
    }).length * 5
    const referenceBonus = Math.min(validatedReferenceCount, 1) * 5
    const evidenceBonus = Math.min(fieldBonus + referenceBonus, 15)

    // Step 10: Compute detector score
    const allDeductions = [
      ...verifiedFindings.filter(f => (f.trust_deduction ?? 0) > 0),
      ...riskDeductionFindings,
      ...pipelineIntegrityIssues.filter(i => i.trust_deduction ?? 0 > 0),
    ]
    const detectorScore = Math.min(100, HeuristicScorer.computeDetectorScore(allDeductions) + evidenceBonus)

    // Step 11: LLM reviewer (L2), under the policy the caller set (issue #23)
    const l2Policy: L2Policy = dynProfile.l2Policy
    let llmSignals: LLMSignals | null = null
    let llmIssues: SealIssue[] = []
    const assumptions_detected = [...specCoverageResult.assumptions, ...specDetectorResult.assumptions]
    const l2: L2ReviewReport = {
      status: 'NOT_CONFIGURED', policy: l2Policy, mode: llmMode, findings: 0,
      ...(llmAdapter && llmName ? { adapter: llmName } : {}),
    }

    const decision = decideL2Run({ policy: l2Policy, mode: llmMode, score: detectorScore, hasAdapter: !!llmAdapter })
    if (decision.run) {
      const partialVerdict = {
        trust_score: detectorScore,
        risk_level: riskResult.risk_level,
        // Findings without their internal diagnostics: the reviewer adapter is outside code.
        deterministic_findings: stripDiagnostics(verifiedFindings),
        missing_evidence: gapResult.missing_evidence,
        assumptions_detected,
      }
      let raw: unknown
      // Review on #90: only Seal's own words about a failure reach the verdict, never the
      // provider's response body, the model's text or a custom adapter's message.
      let failure: L2Failure | null = null
      const cache = internal.llmCache
      if (cache?.done && cache.failed) {
        failure = cache.failure ?? { error: 'the LLM reviewer failed in the first pass', error_code: 'reviewer_error' }
      } else {
        try {
          raw = cache?.done ? cache.signals : await llmAdapter!.review(input, partialVerdict)
          if (cache) { cache.done = true; cache.signals = raw as LLMSignals }
        } catch (e) {
          failure = reviewerFailure(e)
          if (cache) { cache.done = true; cache.failed = true; cache.failure = failure }
        }
      }
      const checked = failure === null ? validateLLMSignals(raw) : null
      if (checked && !checked.ok) failure = { error: checked.error, error_code: 'invalid_response' }
      if (checked?.ok) {
        llmSignals = checked.signals as LLMSignals
        llmIssues = applyL2Policy(PolicyEngine.convertLLMSignals(llmSignals), l2Policy)
        l2.status = 'COMPLETED'
        l2.findings = llmIssues.length
        if (checked.truncated) l2.truncated = true
      } else {
        l2.status = 'FAILED'
        const f = failure ?? { error: 'unknown error', error_code: 'reviewer_error' }
        l2.error = f.error.slice(0, 300)
        l2.error_code = f.error_code
        if (f.http_status !== undefined) l2.http_status = f.http_status
        if (l2Policy === 'optional') {
          verifiedFindings.push(makeIssue({
            type: 'OTHER', severity: 'LOW', layer: 'L2', source: 'core',
            evidence: 'LLM reviewer failed — L2 unreviewed',
          }))
        }
        assumptions_detected.push(`L2 (semantic correctness) not reviewed — LLM reviewer error: ${l2.error}`)
      }
    } else if (decision.status === 'SKIPPED') {
      // Auto mode under an optional policy: the score was confident enough. An intentional skip.
      l2.status = 'SKIPPED'
      l2.skip_reason = decision.skip_reason
      assumptions_detected.push(`L2 (semantic correctness) skipped — ${decision.skip_reason}`)
    } else {
      l2.status = decision.status
      assumptions_detected.push(decision.status === 'OFF'
        ? 'L2 (semantic correctness) not reviewed — L2 policy is off'
        : 'L2 (semantic correctness) not reviewed — no LLM reviewer registered')
      if (l2Policy === 'optional' || l2Policy === 'off') {
        verifiedFindings.push(makeIssue({
          type: 'OTHER', severity: 'LOW', layer: 'L2', source: 'core',
          evidence: 'L2 unreviewed — semantic issues may exist',
        }))
      }
    }
    const l2Required = l2RequiredIssue(l2)
    if (l2Required) verifiedFindings.push(l2Required)
    const llmReview: LlmReviewStatus = l2.status === 'COMPLETED' ? 'RAN' : l2.status === 'FAILED' ? 'UNAVAILABLE' : l2.status === 'SKIPPED' ? 'SKIPPED' : 'NOT_RUN'

    // Step 12: Policy engine
    const baseVerdict = HeuristicScorer.toVerdict(detectorScore, verifiedFindings.filter(f => f.is_blocking))
    // fabricatedEvidence entries are included here (policy visibility only, not in allIssues below)
    // so PolicyEngine's FABRICATED_EVIDENCE rule can escalate — proving a citation false must
    // actually affect the verdict, not just appear in the fabricated_evidence report field.
    const allFindingsForPolicy = [...verifiedFindings, ...llmIssues, ...pipelineIntegrityIssues, ...(fabricatedEvidence as unknown as SealIssue[])]

    const policyResult = PolicyEngine.apply({
      base_verdict: baseVerdict,
      detector_score: detectorScore,
      risk_level: riskResult.risk_level,
      input,
      all_findings: allFindingsForPolicy,
      llm_signals: llmSignals,
    })

    // Combine all issues (excluding fabricated evidence which is tracked separately)
    const allIssues = [...verifiedFindings, ...policyResult.injected_issues, ...pipelineIntegrityIssues]

    // Compute final trust score
    const finalScore = HeuristicScorer.computeFinalScore(detectorScore, policyResult.policy_deductions)

    // Compute score_breakdown
    const issueDeductions = allIssues
      .filter(i => i.trust_deduction && i.trust_deduction > 0)
      .reduce((sum, i) => sum + (i.trust_deduction ?? 0), 0)
    const missingEvidenceDeductions = allIssues
      .filter(i => i.type === 'MISSING_EVIDENCE' && i.trust_deduction && i.trust_deduction > 0)
      .reduce((sum, i) => sum + (i.trust_deduction ?? 0), 0)
    const riskDeductionsTotal = riskResult.trust_deduction + policyResult.policy_deductions
    const overconfidenceDeductions = confResult.trust_deductions
    const score_breakdown: ScoreBreakdown = {
      base: 100,
      issue_deductions: issueDeductions,
      missing_evidence_deductions: missingEvidenceDeductions,
      risk_deductions: riskDeductionsTotal,
      overconfidence_deductions: overconfidenceDeductions,
      evidence_bonuses: evidenceBonus,
      // Issue #45: overconfident word choice is reported but costs no points (d0539ec), so final
      // does not subtract it, the same as trust_score.
      final: Math.max(0, Math.min(100, 100 - issueDeductions - riskDeductionsTotal + evidenceBonus)),
    }

    // Final verdict
    let finalVerdict = maxVerdict(policyResult.verdict, HeuristicScorer.toVerdict(finalScore, allIssues.filter(i => i.is_blocking)))
    if (policyResult.verdict === 'BLOCK') finalVerdict = 'BLOCK'
    if (!integrityPassed) finalVerdict = maxVerdict(finalVerdict, 'ESCALATE_TO_REVIEWER')
    // Issue #23: a required L2 review that did not complete, or that found MEDIUM or higher, goes
    // to a reviewer. worstOf only: the reviewer can never lower a deterministic verdict.
    if (l2Required || llmIssues.some(i => i.is_blocking)) finalVerdict = maxVerdict(finalVerdict, 'ESCALATE_TO_REVIEWER')

    // Step 13: Extensions
    const extResult = registry.run(input)
    const extIssues = extResult.issues

    if (extIssues.some(i => i.is_blocking && i.required_verdict === 'BLOCK')) {
      finalVerdict = 'BLOCK'
    } else if (extIssues.some(i => i.is_blocking)) {
      finalVerdict = maxVerdict(finalVerdict, 'REVISE')
    }

    // Convert fabricated evidence entries to FabricatedEvidence type
    const fabricatedEvidenceFormatted: FabricatedEvidence[] = fabricatedEvidence.map(fe => ({
      type: 'FABRICATED_EVIDENCE' as any,
      severity: fe.severity as 'CRITICAL' | 'HIGH',
      is_blocking: false,
      evidence: fe.evidence,
      layer: 'L3' as any,
      source: 'core' as any,
      citation_status: fe.citation_status,
      fabricated_reason: fe.fabricated_reason,
      claimed_evidence: fe.claimed_evidence,
    }))

    // Step 14a: Record to TrustMemory
    const agentId = input.context?.agent_id
    if (trustMemory && agentId && internal.recordTrust !== false) {
      trustMemory.record(agentId, {
        verdict: finalVerdict,
        trust_score: finalScore,
        risk_level: riskResult.risk_level,
        blocking_count: [...allIssues, ...extIssues].filter(i => i.is_blocking).length,
      })
    }

    // Step 14b: Format verdict
    const formatted = VerdictFormatter.format({
      verdict: finalVerdict,
      trust_score: finalScore,
      risk_level: riskResult.risk_level,
      all_issues: [...allIssues, ...extIssues],
      llm_issues: llmIssues,
      missing_evidence: gapResult.missing_evidence,
      assumptions_detected,
      advisory_notes: advisoryNotes,
      score_breakdown,
      fabricated_evidence: fabricatedEvidenceFormatted,
      trust_memory_summary: (trustMemory && agentId && internal.recordTrust !== false) ? trustMemory.getSummary(agentId) : undefined,
      // Issue #22: built from what the checks above found; it reads them and changes nothing.
      assurance: buildAssurance({
        version: VERSION,
        reviewed_revision: options.reviewedRevision,
        logs: { test_log: input.evidence.test_log, build_log: input.evidence.build_log },
        llm_review: llmReview,
        property,
        ...(options.executionEvidence ? { execution: { contract: options.executionEvidence.contract, report: execution.report } } : {}),
        ...(options.experimentEvidence ? { experiment: { report: experiment.report } } : {}),
        semantic: semantic.report,
        semantic_required: options.semantic?.policy?.require_review === true,
        spec_criteria: specCoverageResult.coverage,
      }),
    })
    return {
      ...formatted,
      ...(execution.report ? { execution_evidence: execution.report } : {}),
      ...(semantic.report ? { semantic_review: semantic.report } : {}),
      ...(experiment.report ? { experiment_evidence: experiment.report } : {}),
      ...(effectiveFormalOptions && effectiveFormalOptions.mode !== 'off' ? { formal_verification: formal.report } : {}),
      ...(dynProfile.report ? { dynamic_profile: dynProfile.report } : {}),
      l2_review: l2,
    }
  },
}

export type { SealInput, SealVerdict, SealExtension, LLMReviewerAdapter }
export { VERSION } from './version.js'
export { TrustMemory } from './trust-memory.js'
export { createReviewer, resolveReviewerOptions } from './adapters/generic-llm-reviewer.js'
export { SpecCoverageValidator } from './detectors/spec-coverage-validator.js'
export { checkTestPinsBehavior, breedMutations, DEFAULT_FAILURE_PATTERN, bunAssertionPreload, bunFailures } from './spec/mutation-probe.js'
export type { AssertionEvidence, BunFailure } from './spec/mutation-probe.js'
export { SealInputError, LLMReviewerError, type LLMReviewerErrorCode } from './errors.js'
export { FALSIFICATION_PROBES } from './detectors/falsification-detector.js'
export type { FalsificationAdapter, FalsificationProbeResult, ProbeId } from './detectors/falsification-detector.js'
export { evaluatePropertyEvidence, reviewPropertyEvidence } from './property/policy.js'
export { createAdjudicator } from './adapters/generic-adjudicator.js'
export type { AdjudicatorAdapter, WithAdjudicatorOptions, AdjudicatorDecision, AdjudicatorDismissal, AdjudicatorRaise, AdjudicationRequest, AdjudicationFlag, AdjudicationReport, DismissReason } from './engine/adjudicator.js'
export type { PropertyContract, PropertyEvidenceReview, PropertyReviewOptions, PropertyResult, PropertyReview } from './property/policy.js'
export { ASSURANCE_SCHEMA_VERSION, ASSURANCE_FAMILIES, ASSURANCE_SCORE_NOTE, ASSURANCE_LIMITATIONS, buildAssurance, assuranceLine } from './assurance/assurance.js'
export type {
  AssuranceReport, AssuranceEntry, AssuranceFamily, AssuranceLevel, CheckStatus, CheckMethod, CheckOutcome, CheckAuthority, InventorySource, CoverageCounts, LlmReviewStatus, AssuranceInput,
} from './assurance/assurance.js'
export { DYNAMIC_PROFILES, resolveDynamicProfile } from './engine/dynamic-profile.js'
export type { DynamicProfile, DynamicProfileReport, DynamicProfileResolution, ResolvedProfileTier } from './engine/dynamic-profile.js'
export * from './execution/index.js'
export * from './formal/index.js'
export { readTestReport, bindScenarios, attestTestReportsByDigest, TEST_REPORT_FORMATS, MAX_REPORT_BYTES } from './reports/test-reports.js'
export type {
  TestReportInput, TestReport, TestReportFormat, TestReportError, TestCaseResult, TestOutcome, ScenarioBinding, ScenarioStatus, TestReportAttestor,
} from './reports/test-reports.js'
export * from './workflow/api-trace.js'
export * from './execution-evidence/contract.js'
export * from './harness-security/pack.js'
export * from './semantic/obligations.js'
export * from './evolution/experiment.js'
export {
  DIAGNOSTICS_SCHEMA_VERSION, DIAGNOSTICS_COMPATIBILITY, DIAGNOSTIC_STAGES, DIAGNOSTIC_CAUSES, REPAIR_KINDS, VERIFICATION_KINDS, MAX_DIAGNOSTIC_VALUE_LENGTH,
} from './diagnostics/diagnostics.js'
export type {
  SealDiagnostic, UnmappedDiagnostic, DiagnosticItem, DiagnosticsReport, DiagnosticStage, DiagnosticCause, RepairKind, VerificationKind, DiagnosticValues,
} from './diagnostics/diagnostics.js'

export { reviewForgePlan } from './engine/forge-plan.js'
