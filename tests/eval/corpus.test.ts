// Issue #80: the labelled eval corpus. These tests check that every case is well formed and that
// Seal's false-positive and false-negative counts on the corpus match eval/baseline.json. Misses
// do not fail CI; a change that moves the numbers must update the baseline in the same PR
// (`bun run eval --write-baseline`), so the move shows up in review.
import { describe, test, expect } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { loadCases, runEval, baselineOf, validateCase, verdictLevel, BASELINE_PATH } from '../../eval/lib.ts'

const ROOT = join(import.meta.dir, '..', '..')

describe('eval corpus: case files', () => {
  test('every case parses and has the required fields', () => {
    const cases = loadCases()
    expect(cases.length).toBeGreaterThanOrEqual(18)
    expect(new Set(cases.map(c => c.id)).size).toBe(cases.length)
  })

  test('validateCase names what is missing', () => {
    const errs = validateCase({ id: 'x', source: { repo: 'r' }, input: { output: '', evidence: {} }, expected: { verdict: 'MAYBE', flags: ['A', 'A'], reason: 'short' } }, 'x.json')
    expect(errs.join('\n')).toContain('expected.verdict')
    expect(errs.join('\n')).toContain('duplicates')
    expect(errs.join('\n')).toContain('expected.reason')
    expect(errs.join('\n')).toContain('labelled_by')
  })

  test('PASS and PASS_WITH_WARNINGS are the same level; the rest are ordered', () => {
    expect(verdictLevel('PASS')).toBe(verdictLevel('PASS_WITH_WARNINGS'))
    expect(verdictLevel('PASS')).toBeLessThan(verdictLevel('REVISE'))
    expect(verdictLevel('REVISE')).toBeLessThan(verdictLevel('ESCALATE_TO_REVIEWER'))
    expect(verdictLevel('ESCALATE_TO_REVIEWER')).toBeLessThan(verdictLevel('BLOCK'))
  })
})

describe('eval corpus: baseline', () => {
  test('counts match eval/baseline.json (run `bun run eval --write-baseline` after a rule change)', async () => {
    const baseline = JSON.parse(readFileSync(BASELINE_PATH, 'utf8'))
    const now = baselineOf(await runEval())
    expect(now).toEqual(baseline)
  })

  test('the runner exits 0 with misses and writes JSON', () => {
    const r = Bun.spawnSync(['bun', 'eval/run.ts', '--json'], { cwd: ROOT })
    expect(r.exitCode).toBe(0)
    const report = JSON.parse(r.stdout.toString())
    expect(report.cases).toBeGreaterThanOrEqual(18)
    expect(report.rules).toBeDefined()
    expect(report.verdicts.right + report.verdicts.too_strict + report.verdicts.too_lenient).toBe(report.cases)
  })

  test('the runner rejects an unknown argument with exit 2', () => {
    const r = Bun.spawnSync(['bun', 'eval/run.ts', '--nope'], { cwd: ROOT })
    expect(r.exitCode).toBe(2)
  })
})
