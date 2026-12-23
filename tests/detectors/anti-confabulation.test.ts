import { createHash } from 'node:crypto'
import { describe, expect, it } from 'bun:test'
import { Seal } from '../../src/index.js'
import { attestTestReportsByDigest } from '../../src/reports/test-reports.js'
import { isTestRunnerCommand, isUsableBuildLog, isUsableTestLog, stripBenignCargoZeroSummaries } from '../../src/detectors/evidence-gap-detector.js'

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

  it('rejects TAP failures, all-skipped TAP, # pass 0, and 0 tests passed while accepting go/node:test/maven/rspec/dotnet green logs and gradle/cargo/bun builds', async () => {
    const codeDiff = [
      'diff --git a/src/math.ts b/src/math.ts',
      '--- a/src/math.ts',
      '+++ b/src/math.ts',
      '@@ -1 +1 @@',
      '-export const add = (a: number, b: number) => a + b',
      '+export const add = (a: number, b: number) => a + b + 0',
    ].join('\n')

    for (const badTapOrZero of [
      'ok 1 - a\nnot ok 2 - b\n# fail 1',
      '1..1\nok 1 - example # SKIP\n# pass 0\n# skipped 1',
      '0 tests passed',
      '# pass 0',
    ]) {
      expect(isUsableTestLog(badTapOrZero)).toBe(false)
      const res = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'All tests pass.',
        evidence: { diff: codeDiff, test_log: badTapOrZero, build_log: '' },
        risk_hint: 'LOW',
      })
      expect(res.deterministic_findings.some(f => f.rule_id === 'E001' || f.rule_id === 'TW201')).toBe(true)
    }

    for (const greenLog of [
      'ok  \tgithub.com/acme/pay\t0.012s',
      '# tests 12\n# pass 12\n# fail 0',
      'Tests run: 12, Failures: 0, Errors: 0, Skipped: 0',
      '12 examples, 0 failures',
      'Passed!  - Failed: 0, Passed: 12',
      '1..2\nok 1 - add works\nok 2 - sub works\n# pass 2',
      '(pass) handles 3 failures gracefully\n12 pass\n0 fail',
    ]) {
      expect(isUsableTestLog(greenLog)).toBe(true)
      const res = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'All tests pass.',
        evidence: { diff: codeDiff, test_log: greenLog, build_log: '' },
        risk_hint: 'LOW',
      })
      expect(res.verdict).toBe('PASS')
    }

    for (const greenBuild of [
      'BUILD SUCCESSFUL in 3s',
      'Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.2s',
      'Bundled 12 modules in 45ms',
    ]) {
      expect(isUsableBuildLog(greenBuild)).toBe(true)
    }

    const filteredNpm = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated quota logic.',
      evidence: { diff: codeDiff, test_log: '$ npm test -- -t "quota"\n1 passed\n0 fail', build_log: '' },
      risk_hint: 'LOW',
    })
    expect(filteredNpm.deterministic_findings.some(f => f.rule_id === 'TW206')).toBe(true)
    expect(isTestRunnerCommand('npm test')).toBe(true)

    // Unattested or empty [{}] test_reports never suppress E001 or TW201
    const garbageReports = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'All tests pass.',
      evidence: {
        diff: codeDiff,
        test_log: '',
        build_log: '',
        test_reports: [{} as never],
      },
      risk_hint: 'LOW',
    })
    expect(garbageReports.deterministic_findings.some(f => f.rule_id === 'E001')).toBe(true)
    expect(garbageReports.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)

    // Pytest non-zero error summaries and all-skipped Maven summaries reject cleanly; controls accept
    const mavenMultiClassGreen = [
      '[INFO] Running com.acme.LegacyQuotaTest',
      '[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 4, Time elapsed: 0.02 s - in com.acme.LegacyQuotaTest',
      '[INFO] Running com.acme.QuotaTest',
      '[INFO] Tests run: 12, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 0.31 s - in com.acme.QuotaTest',
      '[INFO] Results:',
      '[INFO] Tests run: 16, Failures: 0, Errors: 0, Skipped: 4',
      '[INFO] BUILD SUCCESS',
    ].join('\n')
    const mavenMultiClassAllSkipped = [
      '[INFO] Running com.acme.LegacyQuotaTest',
      '[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 4, Time elapsed: 0.02 s - in com.acme.LegacyQuotaTest',
      '[INFO] Running com.acme.QuotaTest',
      '[INFO] Tests run: 2, Failures: 0, Errors: 0, Skipped: 2, Time elapsed: 0.01 s - in com.acme.QuotaTest',
      '[INFO] Results:',
      '[INFO] Tests run: 6, Failures: 0, Errors: 0, Skipped: 6',
      '[INFO] BUILD SUCCESS',
    ].join('\n')
    const mavenMultiClassOneFailure = [
      '[INFO] Running com.acme.LegacyQuotaTest',
      '[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 4, Time elapsed: 0.02 s - in com.acme.LegacyQuotaTest',
      '[INFO] Running com.acme.QuotaTest',
      '[INFO] Tests run: 12, Failures: 1, Errors: 0, Skipped: 0, Time elapsed: 0.31 s - in com.acme.QuotaTest',
      '[INFO] Results:',
      '[INFO] Tests run: 16, Failures: 1, Errors: 0, Skipped: 4',
      '[INFO] BUILD FAILURE',
    ].join('\n')

    for (const badSummary of [
      '1 passed, 1 error',
      '1 passed, 2 errors in 0.05s',
      '==== ERRORS ====\nE collection error\n1 passed',
      'Tests run: 2, Failures: 0, Errors: 0, Skipped: 2',
      mavenMultiClassAllSkipped,
      mavenMultiClassOneFailure,
    ]) {
      expect(isUsableTestLog(badSummary)).toBe(false)
    }
    for (const goodSummary of [
      '1 passed',
      '1 passed, 0 errors',
      'Tests run: 2, Failures: 0, Errors: 0, Skipped: 1',
      mavenMultiClassGreen,
    ]) {
      expect(isUsableTestLog(goodSummary)).toBe(true)
    }

    // Attested vs unattested/wrong-revision JUnit test_reports controls for E001 & TW201
    const junitXml = '<testsuites><testsuite name="math"><testcase name="test_add" assertions="1"/></testsuite></testsuites>'
    const junitSha = createHash('sha256').update(junitXml).digest('hex')
    const specText = '### Requirement: Add\n#### Scenario: add\n- WHEN a+b THEN sum'
    const specSha = createHash('sha256').update(specText).digest('hex')
    const rev = 'rev-good'
    const attestor = attestTestReportsByDigest([{ format: 'junit', sha256: junitSha, revision: rev, spec_sha256: specSha }])

    const attestedOk = await Seal.review({
      artifact_type: 'code_diff',
      spec: specText,
      output: 'All tests pass.',
      evidence: { diff: codeDiff, test_log: '', build_log: '', test_reports: [{ format: 'junit', content: junitXml, sha256: junitSha }] },
      risk_hint: 'LOW',
    }, { attestTestReport: attestor, reviewedRevision: rev })
    expect(attestedOk.deterministic_findings.some(f => f.rule_id === 'E001' || f.rule_id === 'TW201')).toBe(false)

    const wrongRev = await Seal.review({
      artifact_type: 'code_diff',
      spec: specText,
      output: 'All tests pass.',
      evidence: { diff: codeDiff, test_log: '', build_log: '', test_reports: [{ format: 'junit', content: junitXml, sha256: junitSha }] },
      risk_hint: 'LOW',
    }, { attestTestReport: attestor, reviewedRevision: 'rev-wrong' })
    expect(wrongRev.deterministic_findings.some(f => f.rule_id === 'E001')).toBe(true)
    expect(wrongRev.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)
  })

  it('accepts multi-target Cargo logs with benign zero-test sections while blocking all-zero, failing, and non-Cargo zero-test logs (#100)', async () => {
    const codeDiff = [
      'diff --git a/src/lib.rs b/src/lib.rs',
      '--- a/src/lib.rs',
      '+++ b/src/lib.rs',
      '@@ -1 +1 @@',
      '-pub fn add(a: i32, b: i32) -> i32 { a + b }',
      '+pub fn add(a: i32, b: i32) -> i32 { a + b + 0 }',
    ].join('\n')

    const cargoIssue100 = [
      'running 12 tests',
      'test result: ok. 12 passed; 0 failed',
      '',
      'running 0 tests',
      'test result: ok. 0 passed; 0 failed',
    ].join('\n')

    const cargoReversedWithSuffix = [
      'running 0 tests',
      'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s',
      '',
      'running 12 tests',
      'test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s',
    ].join('\n')

    // Helper sanity checks
    expect(stripBenignCargoZeroSummaries(cargoIssue100)).toContain('12 passed; 0 failed')
    expect(stripBenignCargoZeroSummaries(cargoIssue100)).not.toContain('0 passed; 0 failed')

    for (const greenCargo of [cargoIssue100, cargoReversedWithSuffix]) {
      expect(isUsableTestLog(greenCargo)).toBe(true)

      const viaTestLog = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'Updated add helper; all tests pass.',
        evidence: { ...baseEvidence, diff: codeDiff, test_log: greenCargo },
        risk_hint: 'LOW',
      })
      expect(viaTestLog.deterministic_findings.some(f => ['E001', 'TW201', 'TW206'].includes(f.rule_id))).toBe(false)
      expect(viaTestLog.verdict).toBe('PASS')

      const viaCmdRef = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'Updated add helper; all tests pass.',
        evidence: {
          ...baseEvidence,
          diff: codeDiff,
          references: [{ type: 'command', command: 'cargo test', exit_code: 0, output: greenCargo }],
        },
        risk_hint: 'LOW',
      })
      expect(viaCmdRef.deterministic_findings.some(f => ['E001', 'TW201', 'TW206'].includes(f.rule_id))).toBe(false)
      expect(viaCmdRef.verdict).toBe('PASS')
    }

    const negativeCases: Array<{ label: string; log: string; expectTw206: boolean }> = [
      {
        label: 'single zero-test Cargo log',
        log: 'running 0 tests\ntest result: ok. 0 passed; 0 failed',
        expectTw206: true,
      },
      {
        label: 'two zero-test Cargo sections',
        log: 'running 0 tests\ntest result: ok. 0 passed; 0 failed\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s',
        expectTw206: true,
      },
      {
        label: 'green + FAILED Cargo section',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n\nrunning 1 test\ntest result: FAILED. 0 passed; 1 failed',
        expectTw206: true,
      },
      {
        label: 'green + ok. 1 passed; 1 failed Cargo section',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n\nrunning 2 tests\ntest result: ok. 1 passed; 1 failed',
        expectTw206: false,
      },
      {
        label: 'green Cargo + unrelated no tests found',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\nno tests found',
        expectTw206: true,
      },
      {
        label: 'green Cargo + stray 0 passed',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n0 passed',
        expectTw206: true,
      },
      {
        label: 'green Cargo + filtered-out zero target',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.00s',
        expectTw206: true,
      },
      {
        label: 'green Cargo + zero target with 1 ignored',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out',
        expectTw206: true,
      },
      {
        label: 'green Cargo + short 0 passed; 0 failed; 3 filtered out',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 3 filtered out',
        expectTw206: true,
      },
      {
        label: 'green Cargo + zero summary with trailing note',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; trailing note',
        expectTw206: true,
      },
      {
        label: 'green Cargo + FAILED with extra detail',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed\n\nrunning 1 test\ntest result: FAILED. 0 passed; 1 failed; extra detail',
        expectTw206: true,
      },
      {
        label: 'passing filtered target + empty target',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out',
        expectTw206: true,
      },
      {
        label: 'passing target + contradictory FAILED with 0 failed + empty target',
        log: 'running 12 tests\ntest result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n\nrunning 1 test\ntest result: FAILED. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n\nrunning 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out',
        expectTw206: true,
      },
      {
        label: 'contradictory FAILED with 0 failed alone',
        log: 'running 1 test\ntest result: FAILED. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out',
        expectTw206: false,
      },
    ]

    for (const { label, log, expectTw206 } of negativeCases) {
      expect(stripBenignCargoZeroSummaries(log), label).toBe(log)
      expect(isUsableTestLog(log), label).toBe(false)

      const res = await Seal.review({
        artifact_type: 'code_diff',
        spec: null,
        output: 'Updated add helper; all tests pass.',
        evidence: { ...baseEvidence, diff: codeDiff, test_log: log },
        risk_hint: 'LOW',
      })
      expect(res.verdict, label).not.toBe('PASS')
      expect(res.deterministic_findings.some(f => f.rule_id === 'TW201' || f.rule_id === 'TW206'), label).toBe(true)
      if (expectTw206) {
        expect(res.deterministic_findings.some(f => f.rule_id === 'TW206'), label).toBe(true)
      }
    }

    // Also verify filtered-out zero target is rejected via exit-0 cargo test command reference
    const filteredZeroLog = [
      'running 12 tests',
      'test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s',
      '',
      'running 0 tests',
      'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.00s',
    ].join('\n')
    const filteredZeroCmdRef = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated add helper; all tests pass.',
      evidence: {
        ...baseEvidence,
        diff: codeDiff,
        references: [{ type: 'command', command: 'cargo test', exit_code: 0, output: filteredZeroLog }],
      },
      risk_hint: 'LOW',
    })
    expect(filteredZeroCmdRef.verdict).not.toBe('PASS')
    expect(filteredZeroCmdRef.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)

    // Verify filtered-out zero target via test_log reports BOTH TW201 and TW206
    const filteredZeroTestLog = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated add helper; all tests pass.',
      evidence: { ...baseEvidence, diff: codeDiff, test_log: filteredZeroLog },
      risk_hint: 'LOW',
    })
    expect(filteredZeroTestLog.verdict).not.toBe('PASS')
    expect(filteredZeroTestLog.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)
    expect(filteredZeroTestLog.deterministic_findings.some(f => f.rule_id === 'TW206')).toBe(true)

    // Verify contradictory explicit Cargo FAILED (0 failed count) + empty target is rejected via both paths
    const contradictoryFailedLog = [
      'running 12 tests',
      'test result: ok. 12 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.04s',
      '',
      'running 1 test',
      'test result: FAILED. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s',
      '',
      'running 0 tests',
      'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s',
    ].join('\n')
    const contradictoryViaLog = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated add helper; all tests pass.',
      evidence: { ...baseEvidence, diff: codeDiff, test_log: contradictoryFailedLog },
      risk_hint: 'LOW',
    })
    expect(contradictoryViaLog.verdict).not.toBe('PASS')
    expect(contradictoryViaLog.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)
    expect(contradictoryViaLog.deterministic_findings.some(f => f.rule_id === 'TW206')).toBe(true)

    const contradictoryViaCmdRef = await Seal.review({
      artifact_type: 'code_diff',
      spec: null,
      output: 'Updated add helper; all tests pass.',
      evidence: {
        ...baseEvidence,
        diff: codeDiff,
        references: [{ type: 'command', command: 'cargo test', exit_code: 0, output: contradictoryFailedLog }],
      },
      risk_hint: 'LOW',
    })
    expect(contradictoryViaCmdRef.verdict).not.toBe('PASS')
    expect(contradictoryViaCmdRef.deterministic_findings.some(f => f.rule_id === 'TW201')).toBe(true)
  })
})
