// Issue #80: the labelled eval corpus. These tests check that every case is well formed and that
// Seal's false-positive and false-negative counts on the corpus match eval/baseline.json. Misses
// do not fail CI; a change that moves the numbers must update the baseline in the same PR
// (`bun run eval --write-baseline`), so the move shows up in review.
import { describe, test, expect } from 'bun:test'
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { loadCases, runEvalIsolated, baselineOf, validateCase, verdictLevel, BASELINE_PATH } from '../../eval/lib.ts'
import { Seal } from '../../src/index.ts'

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

  test('an input path must stay inside eval/ and exist', () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-eval-'))
    const corpus = join(dir, 'corpus')
    mkdirSync(corpus)
    const base = { source: { repo: 'r' }, expected: { verdict: 'PASS', flags: [], reason: 'twenty characters or more' }, labelled_by: 'test' }
    writeFileSync(join(corpus, 'a.json'), JSON.stringify({ id: 'a', input: '../../outside.json', ...base }))
    writeFileSync(join(corpus, 'b.json'), JSON.stringify({ id: 'b', input: '../inputs/missing.json.gz', ...base }))
    expect(() => loadCases(corpus)).toThrow(/a\.json: input path must stay inside eval\/[\s\S]*b\.json: input file .* not found/)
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
    // In a child process: this test process may hold Seal state other test files registered.
    const now = baselineOf(runEvalIsolated())
    expect(now).toEqual(baseline)
  })

  test("the caller's Seal state neither changes the counts nor is changed by the run", async () => {
    let calls = 0
    Seal.withLLM({ review: () => { calls++; return { suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [], risk_guess: 'LOW', confidence: 1 } } })
    try {
      const report = runEvalIsolated()
      expect(baselineOf(report)).toEqual(JSON.parse(readFileSync(BASELINE_PATH, 'utf8')))
      expect(calls).toBe(0)
      await Seal.review({ artifact_type: 'code_diff', output: 'Added a helper.', evidence: { test_log: '1 pass', build_log: '', diff: '', references: [] } })
      expect(calls).toBeGreaterThan(0)
    } finally {
      Seal.withLLM(null)
    }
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
