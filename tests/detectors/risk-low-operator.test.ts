/**
 * Issue #47: only the operator can lower risk to LOW. A LOW `risk_hint` inside the input (which the
 * reviewed agent may fill) still only keeps the MEDIUM floor; the trusted review option
 * `operatorLowRisk` (set by `seal --risk low`) gives LOW when no risk pattern matched.
 */
import { describe, it, expect, afterEach } from 'bun:test'
import { spawnSync } from 'child_process'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { fileURLToPath } from 'url'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'
import { Seal } from '../../src/index.ts'
import type { RiskLevel } from '../../src/types.ts'

function classify(output: string, risk_hint: RiskLevel | null, operator_low_risk = false) {
  return RiskClassifier.classify({ output, diff: '', risk_hint, operator_low_risk })
}

const PLAIN = 'Renamed a variable in the README example.'

afterEach(() => {
  Seal.withLLM(null)
})

describe('Issue #47: LOW risk comes from the operator, not the input', () => {
  it('a LOW risk_hint in the input keeps the MEDIUM floor', () => {
    expect(classify(PLAIN, 'LOW').risk_level).toBe('MEDIUM')
  })

  it('the operator option gives LOW when no risk word matched', () => {
    const r = classify(PLAIN, null, true)
    expect(r.risk_level).toBe('LOW')
    expect(r.trust_deduction).toBe(0)
  })

  it('matched risk words win over the operator option', () => {
    expect(classify('Rotated the session token.', null, true).risk_level).toBe('MEDIUM')
    expect(classify('Added an admin check.', null, true).risk_level).toBe('HIGH')
    expect(classify('Ran DROP TABLE on staging.', null, true).risk_level).toBe('CRITICAL')
  })

  it('a HIGH hint still raises the level, with or without the operator option', () => {
    expect(classify(PLAIN, 'HIGH', true).risk_level).toBe('HIGH')
  })

  it('Seal.review: input hint alone is MEDIUM, operator option is LOW (code and plan reviews)', async () => {
    const input = { artifact_type: 'llm_response' as const, output: 'Renamed a variable.', risk_hint: 'LOW' as const }
    expect((await Seal.review(input)).risk_level).toBe('MEDIUM')
    expect((await Seal.review(input, { operatorLowRisk: true })).risk_level).toBe('LOW')

    const plan = { artifact_type: 'plan_review' as const, output: '# Plan\n\n1. Rename a variable.\n', context: { locked_criteria: [{ id: 'AC-1', text: 'Rename a variable' }] } }
    expect((await Seal.review(plan)).risk_level).toBe('MEDIUM')
    expect((await Seal.review(plan, { operatorLowRisk: true })).risk_level).toBe('LOW')
  })

  it('verdict: a low-confidence LLM review still escalates (CL403) when only the input says LOW', async () => {
    Seal.withLLM({
      review: () => ({ suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [], risk_guess: 'LOW', confidence: 0.4 }),
    })
    const input = { artifact_type: 'llm_response' as const, output: 'Renamed a variable.', risk_hint: 'LOW' as const }
    const ids = (v: Awaited<ReturnType<typeof Seal.review>>) => [...v.blocking_issues, ...v.non_blocking_issues].map(i => i.rule_id)

    const fromInput = await Seal.review(input)
    expect(ids(fromInput)).toContain('CL403')
    expect(fromInput.verdict).toBe('ESCALATE_TO_REVIEWER')

    const fromOperator = await Seal.review(input, { operatorLowRisk: true })
    expect(fromOperator.risk_level).toBe('LOW')
    expect(ids(fromOperator)).not.toContain('CL403')
  })

  it('seal --risk low reports LOW', () => {
    const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
    const dir = mkdtempSync(join(tmpdir(), 'seal-47-'))
    const file = join(dir, 'a.md')
    writeFileSync(file, 'Renamed a variable.')
    const r = spawnSync('node', [cli, '--json', '--risk', 'low', 'code', file], { encoding: 'utf-8' })
    expect(JSON.parse(r.stdout).risk_level).toBe('LOW')
  })
})
