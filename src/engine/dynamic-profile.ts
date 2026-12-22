import { parseUnifiedDiff, startsLikeDiff } from '../detectors/diff-lines.js'
import { isTestPath, skipForAllRules } from '../detectors/file-kinds.js'
import type { FormalReviewMode, FormalReviewOptions } from '../formal/auto.js'
import type { RiskLevel, SealInput } from '../types.js'
import type { L2Policy } from './l2-policy.js'

export type DynamicProfile = 'off' | 'auto' | 'helium' | 'neon' | 'carbon'
export type ResolvedProfileTier = 'helium' | 'neon' | 'carbon'

export const DYNAMIC_PROFILES: readonly DynamicProfile[] = ['off', 'auto', 'helium', 'neon', 'carbon']

export interface DynamicProfileReport {
  requested: DynamicProfile
  resolved: ResolvedProfileTier
  signals: {
    docs_only: boolean
    stateful_detected: boolean
    bug_fix_claim: boolean
    risk_level: RiskLevel
  }
  applied: {
    formal_mode: FormalReviewMode
    l2_policy: L2Policy
    test_weakness_risk: RiskLevel
    suppress_confidence_wording: boolean
  }
}

export interface DynamicProfileResolution {
  enabled: boolean
  formalMode?: FormalReviewMode
  l2Policy: L2Policy
  testWeaknessRisk: RiskLevel
  suppressConfidenceWording: boolean
  advisoryNotes: string[]
  report?: DynamicProfileReport
}

const STATEFUL_PATTERN = /\b(?:budget|quota|cap|rateLimit|rate_limit|allowance|stateMachine|transition|entitlement|permission|cooldown|balance|maxAttempts)\b/i
const BUGFIX_PATTERN = /\b(?:fix(?:ed|es|ing)?|bug|regression|hotfix|patch|repair(?:ed)?)\b/i

function collectChangedFiles(input: SealInput, diffText: string): string[] {
  const files = new Set<string>()
  for (const f of input.context?.scope_files ?? []) {
    if (typeof f === 'string' && f.trim() && f.trim() !== '/dev/null') files.add(f.trim())
  }
  if (diffText) {
    for (const line of parseUnifiedDiff(diffText).lines) {
      if (line.file && line.file !== '/dev/null') files.add(line.file)
    }
  }
  return [...files]
}

function detectStatefulSignal(input: SealInput, diffText: string): boolean {
  if (diffText) {
    const { lines } = parseUnifiedDiff(diffText)
    for (const row of lines) {
      if (!row.file) continue
      if (skipForAllRules(row.file) || isTestPath(row.file)) continue
      if (STATEFUL_PATTERN.test(row.text)) return true
    }
    return false
  }
  const files = collectChangedFiles(input, '')
  if (files.length > 0 && files.every(f => skipForAllRules(f) || isTestPath(f))) {
    return false
  }
  return STATEFUL_PATTERN.test(input.output)
}

export function resolveDynamicProfile(params: {
  requested?: DynamicProfile
  input: SealInput
  riskLevel: RiskLevel
  formal?: FormalReviewOptions
  l2Policy?: L2Policy
  hasLlmAdapter: boolean
}): DynamicProfileResolution {
  const requested = params.requested ?? 'off'
  const baseL2Policy: L2Policy = params.l2Policy ?? 'optional'

  if (requested === 'off') {
    return {
      enabled: false,
      formalMode: params.formal?.mode,
      l2Policy: baseL2Policy,
      testWeaknessRisk: params.riskLevel,
      suppressConfidenceWording: false,
      advisoryNotes: [],
    }
  }

  const diffText = params.input.evidence.diff && startsLikeDiff(params.input.evidence.diff)
    ? params.input.evidence.diff
    : startsLikeDiff(params.input.output)
      ? params.input.output
      : ''

  const files = collectChangedFiles(params.input, diffText)
  const docsOnly =
    (files.length > 0 && files.every(f => skipForAllRules(f))) ||
    (files.length === 0 && !diffText && params.input.artifact_type === 'plan_review')
  const statefulDetected = detectStatefulSignal(params.input, diffText)
  const bugFixClaim = BUGFIX_PATTERN.test(`${params.input.spec ?? ''}\n${params.input.output}`)
  const isHighRisk = params.riskLevel === 'HIGH' || params.riskLevel === 'CRITICAL'

  const resolved: ResolvedProfileTier =
    requested === 'auto'
      ? isHighRisk || statefulDetected
        ? 'helium'
        : docsOnly || (params.riskLevel === 'LOW' && !bugFixClaim)
          ? 'carbon'
          : 'neon'
      : requested

  const advisoryNotes: string[] = []
  let formalMode: FormalReviewMode = params.formal?.mode ?? 'auto'
  let l2Policy: L2Policy = baseL2Policy
  let testWeaknessRisk: RiskLevel = params.riskLevel
  let suppressConfidenceWording = false

  if (resolved === 'helium') {
    if (params.formal?.mode !== 'off') {
      formalMode = statefulDetected ? 'required' : (params.formal?.mode ?? 'auto')
    }
    if (params.riskLevel === 'LOW' && !docsOnly) {
      testWeaknessRisk = 'MEDIUM'
    }
  } else if (resolved === 'carbon') {
    const lowCeremonyEligible = docsOnly || (params.riskLevel === 'LOW' && !statefulDetected && !isHighRisk)
    if (lowCeremonyEligible) {
      if (params.formal?.mode !== 'required') formalMode = 'off'
      // Never silently turn off an explicitly configured LLM reviewer (--llm).
      if (!params.l2Policy && !params.hasLlmAdapter) l2Policy = 'off'
      suppressConfidenceWording = true
    } else if (params.formal?.mode === undefined) {
      formalMode = 'auto'
    }
  }

  // Non-bypassable risk floor: HIGH/CRITICAL and stateful diffs keep formal + L2 protections
  // even when carbon or neon was explicitly requested.
  if (statefulDetected && params.formal?.mode !== 'off' && (resolved === 'helium' || isHighRisk)) {
    formalMode = 'required'
  }
  if (isHighRisk) {
    suppressConfidenceWording = false
    if (!params.l2Policy) {
      if (params.hasLlmAdapter) {
        l2Policy = 'required'
      } else {
        advisoryNotes.push(
          `Dynamic profile '${resolved}' recommends an L2 LLM review on ${params.riskLevel} changes (no LLM adapter configured; keeping optional).`,
        )
      }
    }
  }

  return {
    enabled: true,
    formalMode,
    l2Policy,
    testWeaknessRisk,
    suppressConfidenceWording,
    advisoryNotes,
    report: {
      requested,
      resolved,
      signals: {
        docs_only: docsOnly,
        stateful_detected: statefulDetected,
        bug_fix_claim: bugFixClaim,
        risk_level: params.riskLevel,
      },
      applied: {
        formal_mode: formalMode,
        l2_policy: l2Policy,
        test_weakness_risk: testWeaknessRisk,
        suppress_confidence_wording: suppressConfidenceWording,
      },
    },
  }
}
