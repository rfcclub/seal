import { describe, expect, it } from 'bun:test'
import { Seal } from '../../src/index.js'
import { isUsableBuildLog } from '../../src/detectors/evidence-gap-detector.js'

const baseEvidence = {
  test_log: '',
  build_log: '',
  diff: '',
  references: [],
}

describe('P0 anti-confabulation hardening (E001/E002/TW201/TW206/TW207)', () => {
  it('E001 rejects placeholder, failure, zero-test, and exit-1 command envelopes', async () => {
    for (const badLog of ['N/A', 'TODO', 'none', '0 tests ran', 'FAIL: 2 failed']) {
      const v = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'All tests pass for auth handler.',
        evidence: { ...baseEvidence, test_log: badLog },
        risk_hint: 'LOW',
      })
      expect(v.deterministic_findings.some(f => f.rule_id === 'E001')).toBe(true)
      expect(v.verdict).not.toBe('PASS')
    }

    const badCmd = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'All tests pass.',
      evidence: {
        ...baseEvidence,
        references: [{ type: 'command', command: 'bun test', exit_code: 1, output: '1 failed' }],
      },
      risk_hint: 'LOW',
    })
    expect(badCmd.deterministic_findings.some(f => f.rule_id === 'E001')).toBe(true)

    const good = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'All tests pass.',
      evidence: {
        ...baseEvidence,
        test_log: '✓ handles token verification\n12 pass, 0 fail',
      },
      risk_hint: 'LOW',
    })
    expect(good.deterministic_findings.some(f => f.rule_id === 'E001')).toBe(false)
    expect(good.verdict).toBe('PASS')
  })

  it('TW201 catches code diffs disguised as design artifacts', async () => {
    const disguisedDiff = [
      'diff --git a/src/quota.ts b/src/quota.ts',
      '--- a/src/quota.ts',
      '+++ b/src/quota.ts',
      '@@ -1,2 +1,3 @@',
      ' export function allowRequest(used: number, cap: number) {',
      '+  return used <= cap',
      ' }',
    ].join('\n')

    const v = await Seal.review({
      artifact_type: 'design',
      spec: null,
      output: disguisedDiff,
      evidence: { ...baseEvidence, diff: disguisedDiff },
      risk_hint: 'LOW',
    })
    expect(v.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)
    expect(v.verdict).not.toBe('PASS')
  })

  it('TW206 blocks zero-test runs and newly added .only(), and flags skipped/filtered runs', async () => {
    const zeroPass = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated counter logic.',
      evidence: { ...baseEvidence, test_log: 'Ran 0 tests in 2ms\n0 pass\n0 fail' },
      risk_hint: 'LOW',
    })
    expect(zeroPass.deterministic_findings.some(f => f.rule_id === 'TW206')).toBe(true)
    expect(zeroPass.verdict).toBe('BLOCK')

    const grepRun = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated counter logic.',
      evidence: { ...baseEvidence, test_log: '$ vitest run -t "only this"\n2 pass\n1 skipped' },
      risk_hint: 'LOW',
    })
    expect(grepRun.deterministic_findings.some(f => f.rule_id === 'TW206')).toBe(true)
    expect(grepRun.verdict).toBe('REVISE')

    const onlyDiff = [
      'diff --git a/tests/quota.test.ts b/tests/quota.test.ts',
      '--- a/tests/quota.test.ts',
      '+++ b/tests/quota.test.ts',
      '@@ -1,3 +1,3 @@',
      '-it("checks cap", () => {',
      '+it.only("checks cap", () => {',
      '   expect(true).toBe(true)',
      ' })',
    ].join('\n')
    const addedOnly = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: onlyDiff,
      evidence: { ...baseEvidence, diff: onlyDiff, test_log: '✓ checks cap\n1 pass\n0 fail' },
      risk_hint: 'LOW',
    })
    expect(addedOnly.deterministic_findings.some(f => f.rule_id === 'TW206')).toBe(true)
    expect(addedOnly.verdict).toBe('BLOCK')
  })

  it('TW207 escalates when test diff removes assertions without replacement', async () => {
    const weakenedDiff = [
      'diff --git a/tests/quota.test.ts b/tests/quota.test.ts',
      '--- a/tests/quota.test.ts',
      '+++ b/tests/quota.test.ts',
      '@@ -1,4 +1,2 @@',
      ' it("checks cap", () => {',
      '-  expect(allow(3, 2)).toBe(false)',
      '-  expect(allow(2, 2)).toBe(true)',
      ' })',
    ].join('\n')
    const v = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: weakenedDiff,
      evidence: { ...baseEvidence, diff: weakenedDiff, test_log: '✓ checks cap\n1 pass\n0 fail' },
      risk_hint: 'LOW',
    })
    expect(v.deterministic_findings.some(f => f.rule_id === 'TW207')).toBe(true)
    expect(['ESCALATE_TO_REVIEWER', 'BLOCK']).toContain(v.verdict)
  })

  it('rejects plural failures, all-skipped TAP, non-test logs, and build error counts while allowing passing test names mentioning "failed"', async () => {
    const codeDiff = [
      'diff --git a/src/math.ts b/src/math.ts',
      '--- a/src/math.ts',
      '+++ b/src/math.ts',
      '@@ -1 +1 @@',
      '-export const add = (a: number, b: number) => a + b',
      '+export const add = (a: number, b: number) => a + b + 0',
    ].join('\n')

    for (const badLog of ['10 failures', '1..0 # SKIP', 'hello world']) {
      const res = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'All tests pass.',
        evidence: { diff: codeDiff, test_log: badLog, build_log: '' },
        risk_hint: 'LOW',
      })
      expect(res.deterministic_findings.some(f => f.rule_id === 'E001' || f.rule_id === 'TW201')).toBe(true)
    }

    const nonRunnerCmd = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'All tests pass.',
      evidence: {
        diff: codeDiff,
        test_log: '',
        build_log: '',
        references: [{ type: 'command', command: 'bun --version', exit_code: 0, output: '1.4.4' }],
      },
      risk_hint: 'LOW',
    })
    expect(nonRunnerCmd.deterministic_findings.some(f => f.rule_id === 'E001' || f.rule_id === 'TW201')).toBe(true)

    const catCmd = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'All tests pass.',
      evidence: {
        diff: codeDiff,
        test_log: '',
        build_log: '',
        references: [{ type: 'command', command: 'cat spec.md', exit_code: 0, output: 'spec contents' }],
      },
      risk_hint: 'LOW',
    })
    expect(catCmd.deterministic_findings.some(f => f.rule_id === 'E001' || f.rule_id === 'TW201')).toBe(true)

    const greenWithFailedWord = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated math helper.',
      evidence: {
        diff: codeDiff,
        test_log: '(pass) returns an error when the payment failed\n12 pass\n0 fail\nRan 12 tests across 2 files.',
        build_log: 'compiled with 0 errors',
      },
      risk_hint: 'LOW',
    })
    expect(greenWithFailedWord.verdict).toBe('PASS')

    expect(isUsableBuildLog('compiled with 2 errors')).toBe(false)
    expect(isUsableBuildLog('compiled with 0 errors')).toBe(true)

    const badBuild = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Build succeeded.',
      evidence: {
        diff: codeDiff,
        test_log: '12 pass\n0 fail',
        build_log: 'compiled with 2 errors',
      },
      risk_hint: 'LOW',
    })
    expect(badBuild.deterministic_findings.some(f => f.rule_id === 'E002')).toBe(true)
  })
})
