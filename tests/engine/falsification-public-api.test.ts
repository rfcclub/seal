/**
 * Issue #46: the PR004 falsification probes can be registered through the public entry point.
 */
import { describe, it, expect, afterEach } from 'bun:test'
import * as api from '../../src/index.ts'

const { Seal } = api

const PLAN = '# Plan\n\n## Steps\n1. Add the column.\n2. Backfill.\n'

function planInput() {
  return {
    artifact_type: 'plan_review' as const,
    output: PLAN,
    context: { locked_criteria: [{ id: 'AC-1', text: 'Add the column' }] },
  }
}

function pr004(v: Awaited<ReturnType<typeof Seal.review>>): string[] {
  return [...v.blocking_issues, ...v.non_blocking_issues]
    .map(i => i.rule_id ?? '')
    .filter(id => id.startsWith('PR004'))
}

afterEach(() => {
  ;Seal.withFalsification(null)
})

describe('Issue #46: PR004 reachable from the public API', () => {
  it('exports Seal.withFalsification and FALSIFICATION_PROBES', () => {
    expect(typeof Seal.withFalsification).toBe('function')
    expect(api.FALSIFICATION_PROBES.map((p) => p.id))
      .toEqual(['failure_mode', 'assumption_collapse', 'missing_step', 'reversibility'])
  })

  it('a registered adapter receives the four probes and its findings become PR004 issues', async () => {
    let seen: string[] = []
    Seal.withFalsification({
      runProbes: async (_input: unknown, probes: ReadonlyArray<{ id: string }>) => {
        seen = probes.map(p => p.id)
        return [
          { probe: 'missing_step', finding: 'Nothing checks the backfill finished before step 3.', confidence: 0.6 },
          { probe: 'reversibility', finding: 'Dropping the old column cannot be undone.', evidence_file: 'plan.md', evidence_lines: [4], confidence: 0.9 },
        ]
      },
    })
    const v = await Seal.review(planInput())
    expect(seen).toEqual(['failure_mode', 'assumption_collapse', 'missing_step', 'reversibility'])
    expect(pr004(v).sort()).toEqual(['PR004:missing_step', 'PR004:reversibility'])
    expect(v.llm_findings.map(i => i.rule_id).sort()).toEqual(['PR004:missing_step', 'PR004:reversibility'])
  })

  it('withFalsification(null) clears the adapter', async () => {
    Seal.withFalsification({
      runProbes: async () => [{ probe: 'failure_mode', finding: 'Concurrent writers are not handled.', confidence: 0.5 }],
    })
    Seal.withFalsification(null)
    const v = await Seal.review(planInput())
    expect(pr004(v)).toEqual([])
  })

  it('code reviews never call the adapter', async () => {
    let called = false
    Seal.withFalsification({ runProbes: async () => { called = true; return [] } })
    await Seal.review({ artifact_type: 'code_diff', output: 'Renamed a helper.' })
    expect(called).toBe(false)
  })
})

describe('PR004 findings cap the plan verdict at REVISE (review on #53)', () => {
  function adapterWith(n: number, located: boolean) {
    return {
      runProbes: async () => Array.from({ length: n }, (_, i) => ({
        probe: 'failure_mode' as const,
        finding: `Finding number ${i} about the backfill step`,
        confidence: 0.9,
        ...(located ? { evidence_file: 'plan.md', evidence_lines: [3] } : {}),
      })),
    }
  }

  it('the plan passes with no adapter', async () => {
    const v = await Seal.review(planInput())
    expect(v.verdict).toBe('PASS')
  })

  it('many cited findings lower the score but end at REVISE, not ESCALATE or BLOCK', async () => {
    Seal.withFalsification(adapterWith(8, true))
    const v = await Seal.review(planInput())
    expect(v.trust_score).toBeLessThan(50)
    expect(v.verdict).toBe('REVISE')

    Seal.withFalsification(adapterWith(14, true))
    const w = await Seal.review(planInput())
    expect(w.trust_score).toBeLessThan(30)
    expect(w.verdict).toBe('REVISE')
    expect(w.blocking_issues).toEqual([])
  })

  it('on a HIGH-risk plan, advisory findings do not push the score into the escalate band', async () => {
    Seal.withFalsification(adapterWith(7, false))
    const v = await Seal.review({ ...planInput(), risk_hint: 'HIGH' as const })
    expect(v.risk_level).toBe('HIGH')
    expect(v.trust_score).toBeLessThan(90)
    expect(v.verdict).not.toBe('ESCALATE_TO_REVIEWER')
    expect(['PASS', 'PASS_WITH_WARNINGS', 'REVISE']).toContain(v.verdict)
  })

  it('a deterministic escalation is kept: the cap only limits what PR004 adds', async () => {
    Seal.withFalsification(adapterWith(1, false))
    const v = await Seal.review({ ...planInput(), context: {} })
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
  })
})
