/**
 * Issue #43: the overconfidence-language rules (CL-B/C/D/E), the completeness group and the
 * generic word list skip fenced blocks and inline code, the same ranges the claim extractor skips.
 */
import { describe, it, expect } from 'bun:test'
import { ConfidenceLanguageDetector } from '../../src/detectors/confidence-language-detector.ts'
import { Seal } from '../../src/index.ts'
import type { RiskLevel, SealEvidence } from '../../src/types.ts'

function ev(overrides: Partial<SealEvidence> = {}): SealEvidence {
  return { test_log: '', build_log: '', diff: '', references: [], ...overrides }
}

function detect(output: string, risk_level: RiskLevel = 'MEDIUM', evidence: SealEvidence = ev()) {
  return ConfidenceLanguageDetector.detect({ output, risk_level, evidence, deduped_spans: new Set() })
}

const FENCED = [
  'Here is the helper.',
  '```ts',
  '// returns a secure token, guaranteed bug-free, ready to ship',
  '// no breaking changes, fully implemented, definitely all good',
  'function f() {}',
  '```',
  'Done.',
].join('\n')

describe('Issue #43: CL rules skip code fences', () => {
  it('a fenced block fires no CL finding and no deduction', () => {
    const r = detect(FENCED, 'HIGH')
    expect(r.issues.map(i => i.rule_id)).toEqual([])
    expect(r.trust_deductions).toBe(0)
    expect(r.matched_groups).toEqual([])
    expect(r.advisory_notes).toEqual([])
  })

  it('inline code fires no CL finding and no deduction', () => {
    const r = detect('Set the flag `secure: true` and the option `guaranteed` in the config.')
    expect(r.issues).toEqual([])
    expect(r.trust_deductions).toBe(0)
    expect(r.matched_groups).toEqual([])
  })

  it('a fenced block with no language tag is skipped too', () => {
    const r = detect('See:\n```\nthis is secure\n```\n')
    expect(r.issues).toEqual([])
    expect(r.trust_deductions).toBe(0)
  })

  it('the same phrases in prose still fire', () => {
    const r = detect('The helper is secure and guaranteed bug-free.')
    const ids = r.issues.map(i => i.rule_id)
    expect(ids).toContain('CL-C01')
    expect(ids).toContain('CL-B01')
    expect(r.trust_deductions).toBeGreaterThan(0)
  })

  it('prose after a closed fence still fires', () => {
    const r = detect('```js\nconst x = 1\n```\nThis change is secure.')
    expect(r.issues.map(i => i.rule_id)).toEqual(['CL-C01'])
  })

  it('an unclosed fence does not hide the rest of the text', () => {
    // The claim extractor only treats a closed ``` pair as a fence; the CL rules follow it.
    const r = detect('```\nThis change is secure.')
    expect(r.issues.map(i => i.rule_id)).toEqual(['CL-C01'])
  })

  it('CL402 hedging keeps its own diff handling (#27, #32)', () => {
    const r = detect('```\nthis probably works\n```', 'HIGH')
    expect(r.issues.map(i => i.rule_id)).toEqual(['CL402'])
  })

  it('Seal.review: a fenced comment no longer adds CL findings', async () => {
    const v = await Seal.review({ artifact_type: 'llm_response', output: FENCED, evidence: ev() })
    const ids = [...v.blocking_issues, ...v.non_blocking_issues].map(i => i.rule_id ?? '')
    expect(ids.filter(id => id.startsWith('CL'))).toEqual([])
    expect(v.score_breakdown?.overconfidence_deductions).toBe(0)
  })
})
