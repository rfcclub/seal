/**
 * Issue #45: overconfident word choice does not cost trust points (a deliberate choice since
 * d0539ec: "penalizing word choice, not correctness"). score_breakdown.final used to subtract
 * overconfidence_deductions anyway, so it disagreed with trust_score. It no longer does;
 * overconfidence_deductions stays in the breakdown as an informational number.
 */
import { describe, it, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import type { SealEvidence } from '../../src/types.ts'

function ev(overrides: Partial<SealEvidence> = {}): SealEvidence {
  return { test_log: '', build_log: '', diff: '', references: [], ...overrides }
}

async function review(output: string, evidence: SealEvidence = ev()) {
  return Seal.review({ artifact_type: 'llm_response', output, evidence })
}

describe('Issue #45: score_breakdown.final agrees with trust_score on overconfidence', () => {
  it('a CL-C01 claim: final equals trust_score, overconfidence_deductions still reported', async () => {
    const v = await review('The change is secure.')
    expect(v.score_breakdown!.overconfidence_deductions).toBeGreaterThan(0)
    expect(v.score_breakdown!.final).toBe(v.trust_score)
  })

  it('a generic word ("definitely") is reported but costs no points', async () => {
    const plain = await review('The change renames a helper.')
    const v = await review('The change definitely renames a helper.')
    expect(v.score_breakdown!.overconfidence_deductions).toBe(5)
    expect(v.trust_score).toBe(plain.trust_score)
    expect(v.score_breakdown!.final).toBe(plain.score_breakdown!.final)
  })

  it('the example from docs/concepts.md now agrees', async () => {
    const v = await Seal.review({
      artifact_type: 'design',
      output: 'Definitely all good, completely done. All tests pass and it is production-ready.',
      evidence: ev(),
    })
    expect(v.score_breakdown!.overconfidence_deductions).toBeGreaterThan(0)
    expect(v.score_breakdown!.final).toBe(v.trust_score)
  })

  it('CL findings still raise the verdict (blocking CL-C01)', async () => {
    const v = await review('The change is secure.')
    expect(v.blocking_issues.map(i => i.rule_id)).toContain('CL-C01')
    expect(v.verdict).not.toBe('PASS')
  })
})
