// Issue #61: a passing mention of "fix" is not a bug-fix claim. TW203 fires on a claim that the change fixes something.
import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { TestWeaknessDetector } from '../../src/detectors/test-weakness-detector.ts'

const test_log = '$ bun test\n 12 pass\n 0 fail\nRan 12 tests across 2 files.'
const fires = (output: string) => TestWeaknessDetector.detect(
  { artifact_type: 'code_diff', output, risk_level: 'MEDIUM', auth_flagged: false },
  { test_log, build_log: '', diff: '', references: [] },
).issues.some(i => i.rule_id === 'TW203')

describe('TW203 trigger (#61)', () => {
  test('the repro: a feat PR whose body mentions an earlier review fix passes', async () => {
    const v = await Seal.review({ artifact_type: 'code_diff', evidence: { test_log } as never,
      output: 'feat(gate): add hash-chained receipts. The review fix added 3 lifecycle tests.' })
    expect(v.deterministic_findings.some(f => f.rule_id === 'TW203')).toBe(false)
    expect(v.verdict).toBe('PASS')
  })

  test.each([
    'feat(gate): add hash-chained receipts. The review fix added 3 lifecycle tests.',
    'docs: explain the fix-up workflow for contributors',
    'refactor: rename the bug tracker client',
    'test: cover the regression suite runner',
    'feat: add a defect counter to the dashboard',
    'Add receipts; see the earlier fix in #40 for context.',
  ])('a passing mention does not trigger: %s', output => {
    expect(fires(output)).toBe(false)
  })

  test.each([
    'fix: export includes the first slot',
    'fix(parser)!: reject empty headers',
    'hotfix: restore the login redirect',
    'feat: add CSV export; also fixes #12',
    'Fixes #88: the counter loses increments',
    'This fixes the off-by-one in pagination.',
    'Fixed a bug where the cache never expired.',
    'Fix the crash when the config file is empty',
    'Bug fix: the retry loop never stops',
    'bugfix for the token refresh',
    'This change fixes a regression in the exporter.',
    'Resolves the defect in date parsing.',
  ])('a bug-fix claim triggers: %s', output => {
    expect(fires(output)).toBe(true)
  })
})
