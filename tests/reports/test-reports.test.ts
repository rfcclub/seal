import { describe, expect, it } from 'bun:test'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { Seal, attestTestReportsByDigest, bindScenarios, readTestReport, type SealInput, type TestReport, type TestReportInput } from '../../src/index.ts'
import { SpecCoverageValidator } from '../../src/detectors/spec-coverage-validator.ts'

const text = (name: string) => readFileSync(join(import.meta.dir, 'fixtures', name), 'utf8')
const sha = (s: string) => createHash('sha256').update(s).digest('hex')
const input = (name: string, format: 'junit' | 'trx'): TestReportInput => {
  const content = text(name)
  return { format, content, sha256: sha(content), label: name }
}
// The revision under review, as the calling application knows it.
const REV = '3f1c2a9e0b7d4c5a6e8f9a0b1c2d3e4f5a6b7c8d'
// What the CI job that ran the tests recorded: the digests of the reports it wrote, for this revision and spec.
const record = (spec: string, revision = REV) => ['gut-pass.xml', 'gut-fail.xml', 'dotnet-pass.trx', 'dotnet-fail.trx'].map(n => ({
  format: n.endsWith('.trx') ? 'trx' as const : 'junit' as const, sha256: sha(text(n)), revision, spec_sha256: sha(spec), run_id: 'ci-1042',
}))
const read = (i: TestReportInput): TestReport => {
  const r = readTestReport(i)
  if (!('report' in r)) throw new Error(JSON.stringify(r))
  return r.report
}

describe('readTestReport', () => {
  it('reads Godot GUT JUnit XML: names, outcomes, assertion counts and scenario ids', () => {
    const r = read(input('gut-pass.xml', 'junit'))
    // The helper test is marked risky by GUT, so it is not a pass.
    expect(r.totals).toEqual({ passed: 2, failed: 0, error: 0, skipped: 1 })
    expect(r.cases[0]).toEqual({
      name: 'test_sc_0001_door_opens_when_room_cleared', suite: 'res://test/unit/test_room_manager.gd', outcome: 'passed',
      assertions: 2, duration_ms: 11, ids: ['SC-0001'],
    })
    expect(r.cases[2]).toMatchObject({ name: 'test_helper_builds_room', assertions: 0, ids: [] })
  })

  it('reads a GUT failure with its message', () => {
    const r = read(input('gut-fail.xml', 'junit'))
    expect(r.cases[1]).toMatchObject({ outcome: 'failed', message: 'failed', ids: ['SC-0002'] })
  })

  it('reads .NET TRX: outcomes, class names, durations, messages, and no invented assertion counts', () => {
    const r = read(input('dotnet-pass.trx', 'trx'))
    expect(r.cases).toEqual([
      { name: 'SC_0003_SaveThenRespawn_RestoresCheckpoint', suite: 'Game.Tests.SaveSystemTests', outcome: 'passed', duration_ms: 12, ids: ['SC-0003'] },
      { name: 'SC_0004_Reconstructor_KeepsMethodOrder', suite: 'Game.Tests.ReconstructorTests', outcome: 'skipped', duration_ms: 1500, ids: ['SC-0004'] },
    ])
    const f = read(input('dotnet-fail.trx', 'trx'))
    expect(f.cases[0]).toMatchObject({ outcome: 'failed', message: 'Assert.Equal() Failure: Expected: 3 Actual: 0 & checkpoint lost' })
  })

  it('fails closed on a missing, malformed or mismatched hash', () => {
    const good = input('gut-pass.xml', 'junit')
    expect(readTestReport({ ...good, sha256: '' })).toEqual({ error: expect.objectContaining({ code: 'HASH_MISSING' }) })
    expect(readTestReport({ ...good, sha256: 'ABC' })).toEqual({ error: expect.objectContaining({ code: 'HASH_MISSING' }) })
    const tampered = { ...good, content: good.content.replace('status="pass"', 'status="pass" ') }
    expect(readTestReport(tampered)).toEqual({ error: expect.objectContaining({ code: 'HASH_MISMATCH' }) })
  })

  it('refuses a report with a DTD or entity declaration, and malformed XML', () => {
    const xxe = '<?xml version="1.0"?><!DOCTYPE t [<!ENTITY x SYSTEM "file:///etc/passwd">]><testsuites><testsuite><testcase name="t">&x;</testcase></testsuite></testsuites>'
    expect(readTestReport({ format: 'junit', content: xxe, sha256: sha(xxe) })).toEqual({ error: expect.objectContaining({ code: 'MALFORMED' }) })
    const broken = '<testsuites><testsuite><testcase name="t"></testsuite></testsuites>'
    expect(readTestReport({ format: 'junit', content: broken, sha256: sha(broken) })).toEqual({ error: expect.objectContaining({ code: 'MALFORMED' }) })
    const wrongRoot = '<TestRun><Results/></TestRun>'
    expect(readTestReport({ format: 'junit', content: wrongRoot, sha256: sha(wrongRoot) })).toEqual({ error: expect.objectContaining({ code: 'MALFORMED' }) })
    expect(readTestReport({ format: 'xunit' as never, content: wrongRoot, sha256: sha(wrongRoot) })).toEqual({ error: expect.objectContaining({ code: 'UNSUPPORTED_FORMAT' }) })
  })

  it('reads a bare <testsuite> root and the usual JUnit skipped and error children', () => {
    const x = '<testsuite name="s"><testcase name="AC-1 works" classname="a"/><testcase name="REQ_2 errs"><error message="boom"/></testcase><testcase name="sc3 later"><skipped/></testcase></testsuite>'
    const r = read({ format: 'junit', content: x, sha256: sha(x) })
    expect(r.cases.map(c => [c.ids, c.outcome])).toEqual([[['AC-1'], 'passed'], [['REQ-2'], 'error'], [['SC-3'], 'skipped']])
  })
})

describe('bindScenarios', () => {
  const gut = read(input('gut-pass.xml', 'junit'))
  const gutFail = read(input('gut-fail.xml', 'junit'))
  const trx = read(input('dotnet-pass.trx', 'trx'))

  it('binds each id to the executed tests and their outcome', () => {
    const b = bindScenarios([gut, trx], ['SC-0001', 'SC-0003', 'SC-0004', 'SC-0099'])
    expect(b.map(x => [x.id, x.status])).toEqual([['SC-0001', 'passed'], ['SC-0003', 'passed'], ['SC-0004', 'not_run'], ['SC-0099', 'missing']])
    expect(b[0].cases).toEqual([{ report_sha256: gut.sha256, name: 'test_sc_0001_door_opens_when_room_cleared', outcome: 'passed', assertions: 2 }])
  })

  it('a failure in any report wins over a pass in another', () => {
    expect(bindScenarios([gut, gutFail], ['SC-0002'])[0].status).toBe('failed')
  })

  it('a GUT pass with zero assertions, or a risky one, does not count as covered', () => {
    const x = '<testsuites><testsuite><testcase name="test_sc_0007_nothing" assertions="0" status="pass"/></testsuite></testsuites>'
    const r = read({ format: 'junit', content: x, sha256: sha(x) })
    expect(bindScenarios([r], ['SC-0007'])[0].status).toBe('no_assertions')
    const y = '<testsuites><testsuite><testcase name="test_sc_0007_nothing" assertions="0" status="risky"/></testsuite></testsuites>'
    expect(bindScenarios([read({ format: 'junit', content: y, sha256: sha(y) })], ['SC-0007'])[0].status).toBe('not_run')
  })
})

const SPEC = `## Rooms
- SC-0001: the door opens when the room is cleared
- SC-0002: the stage advances exactly once per clear
- SC-0003: saving then respawning restores the checkpoint
`
const attested = attestTestReportsByDigest(record(SPEC))

describe('SV101 with test reports', () => {
  it('covers criteria from the reports, without false SV101 warnings, even with an empty test log', () => {
    const r = SpecCoverageValidator.validate(SPEC, '', '', [input('gut-pass.xml', 'junit'), input('dotnet-pass.trx', 'trx')], attested, REV)
    expect(r.issues).toEqual([])
    expect(r.coverage.map(c => [c.level, c.match_type])).toEqual([[1, 'test_report'], [1, 'test_report'], [1, 'test_report']])
    expect(r.coverage[0].evidence).toBe('SC-0001: 1 passing test in the test report')
  })

  it('a failing test for a criterion is SV103, a HIGH finding, not a coverage gap', () => {
    const r = SpecCoverageValidator.validate(SPEC, '', '', [input('gut-fail.xml', 'junit'), input('dotnet-pass.trx', 'trx')], attested, REV)
    const sv103 = r.issues.filter(i => i.rule_id === 'SV103')
    expect(sv103).toHaveLength(1)
    expect(sv103[0]).toMatchObject({ severity: 'HIGH', type: 'SPEC_MISMATCH', is_blocking: true })
    expect(sv103[0].evidence).toContain('SC-0002 test_sc_0002_stage_advances_once (failed)')
    expect(r.issues.some(i => i.rule_id === 'SV101')).toBe(false)
  })

  it('a tampered report is SV102, is not used, and its criteria fall back to the test log', () => {
    const t = input('gut-pass.xml', 'junit')
    const r = SpecCoverageValidator.validate(SPEC, '', '', [{ ...t, sha256: sha('another run') }, input('dotnet-pass.trx', 'trx')], attested, REV)
    const sv102 = r.issues.filter(i => i.rule_id === 'SV102')
    expect(sv102).toHaveLength(1)
    expect(sv102[0].evidence).toContain('gut-pass.xml')
    expect(sv102[0].evidence).toContain('HASH_MISMATCH')
    expect(r.coverage.map(c => c.level)).toEqual([0, 0, 1])
    expect(r.issues.filter(i => i.rule_id === 'SV101')).toHaveLength(2)
  })

  it('a skipped test leaves its criterion uncovered and says why', () => {
    const spec = '- SC-0004: the reconstructor keeps method order\n'
    const r = SpecCoverageValidator.validate(spec, '', '', [input('dotnet-pass.trx', 'trx')], attestTestReportsByDigest(record(spec)), REV)
    expect(r.issues[0].rule_id).toBe('SV101')
    expect(r.issues[0].evidence).toContain('SC-0004 was skipped, not run')
  })

  it('reports a tampered report even when there is no spec', () => {
    const t = input('gut-pass.xml', 'junit')
    const r = SpecCoverageValidator.validate(null, '', '', [{ ...t, sha256: sha('x') }], attested, REV)
    expect(r.issues.map(i => i.rule_id)).toEqual(['SV102'])
  })

  it('without reports, behaves exactly as before', () => {
    const r = SpecCoverageValidator.validate(SPEC, 'test("door opens") passed', '')
    expect(r.coverage.every(c => c.match_type !== 'test_report' && c.scenarios === undefined)).toBe(true)
  })
})

describe('Seal.review with test reports', () => {
  const review = (reports: TestReportInput[], attest: typeof attested | undefined = attested): Promise<Awaited<ReturnType<typeof Seal.review>>> => Seal.review({
    artifact_type: 'code_diff',
    spec: SPEC,
    output: 'Rooms now open their door on clear and advance the stage once.',
    evidence: { test_log: '', build_log: '', diff: '', references: [], test_reports: reports },
    risk_hint: null,
  } as SealInput, { attestTestReport: attest, reviewedRevision: REV })

  it('passing GUT and TRX reports raise no SV101', async () => {
    const v = await review([input('gut-pass.xml', 'junit'), input('dotnet-pass.trx', 'trx')])
    expect(v.deterministic_findings.filter(i => i.rule_id?.startsWith('SV'))).toEqual([])
  })

  it('a failing report or a tampered one cannot pass', async () => {
    const failing = await review([input('gut-fail.xml', 'junit'), input('dotnet-pass.trx', 'trx')])
    expect(failing.deterministic_findings.some(i => i.rule_id === 'SV103')).toBe(true)
    expect(['PASS', 'PASS_WITH_WARNINGS']).not.toContain(failing.verdict)
    const t = input('dotnet-pass.trx', 'trx')
    const tampered = await review([{ ...t, content: t.content.replace('NotExecuted', 'Passed') }])
    expect(tampered.deterministic_findings.some(i => i.rule_id === 'SV102')).toBe(true)
    expect(['PASS', 'PASS_WITH_WARNINGS']).not.toContain(tampered.verdict)
  })
})

describe('only reports the host attests count as coverage', () => {
  it('a report the host did not attest covers nothing: its criteria fall back to the test log', () => {
    const r = SpecCoverageValidator.validate(SPEC, '', '', [input('gut-pass.xml', 'junit'), input('dotnet-pass.trx', 'trx')])
    expect(r.coverage.map(c => c.level)).toEqual([0, 0, 0])
    expect(r.issues.filter(i => i.rule_id === 'SV101')).not.toHaveLength(0)
    expect(r.assumptions.join(' ')).toContain('gut-pass.xml is not attested by the host')
  })

  it('a forged passing report with a matching hash still covers nothing', () => {
    const forged = '<testsuites><testsuite name="s"><testcase name="test_sc_0001_door_opens" assertions="3"/></testsuite></testsuites>'
    const r = SpecCoverageValidator.validate(SPEC, '', '', [{ format: 'junit', content: forged, sha256: sha(forged), label: 'forged' }], attested, REV)
    expect(r.coverage[0].level).toBe(0)
  })

  it('a failing test counts against the change whether or not the host attested the report', () => {
    const r = SpecCoverageValidator.validate(SPEC, '', '', [input('gut-fail.xml', 'junit')])
    expect(r.issues.some(i => i.rule_id === 'SV103')).toBe(true)
  })

  it('an attestor that throws or answers anything but true attests nothing', () => {
    for (const attest of [() => { throw new Error('down') }, () => 'yes' as never, () => 1 as never]) {
      const r = SpecCoverageValidator.validate(SPEC, '', '', [input('gut-pass.xml', 'junit')], attest, REV)
      expect(r.coverage[0].level).toBe(0)
    }
  })

  it('a digest attests only the same format and content', () => {
    const asTrx = attestTestReportsByDigest([{ format: 'trx', sha256: sha(text('gut-pass.xml')), revision: REV, spec_sha256: sha(SPEC) }])
    expect(SpecCoverageValidator.validate(SPEC, '', '', [input('gut-pass.xml', 'junit')], asTrx, REV).coverage[0].level).toBe(0)
    expect(() => attestTestReportsByDigest([{ format: 'junit', sha256: 'abc', revision: REV, spec_sha256: sha(SPEC) }])).toThrow(TypeError)
  })

  it('a report attested for another revision or another spec covers nothing', () => {
    const pass = [input('gut-pass.xml', 'junit'), input('dotnet-pass.trx', 'trx')]
    const otherRev = attestTestReportsByDigest(record(SPEC, 'a'.repeat(40)))
    expect(SpecCoverageValidator.validate(SPEC, '', '', pass, otherRev, REV).coverage.map(c => c.level)).toEqual([0, 0, 0])
    const otherSpec = attestTestReportsByDigest(record(SPEC + '\n- AC-9: an extra criterion'))
    expect(SpecCoverageValidator.validate(SPEC, '', '', pass, otherSpec, REV).coverage.map(c => c.level)).toEqual([0, 0, 0])
  })

  it('without a trusted revision under review, no report counts as coverage', () => {
    const r = SpecCoverageValidator.validate(SPEC, '', '', [input('gut-pass.xml', 'junit'), input('dotnet-pass.trx', 'trx')], attested)
    expect(r.coverage.map(c => c.level)).toEqual([0, 0, 0])
    expect(r.assumptions.join(' ')).toContain('no trusted revision')
  })

  it('the attestor is asked about the revision and the spec under review', () => {
    const seen: unknown[] = []
    SpecCoverageValidator.validate(SPEC, '', '', [input('gut-pass.xml', 'junit')], r => { seen.push(r); return false }, REV)
    expect(seen[0]).toMatchObject({ format: 'junit', revision: REV, spec_sha256: sha(SPEC) })
  })

  it('a digest record needs the revision and the spec it ran for', () => {
    expect(() => attestTestReportsByDigest([{ format: 'junit', sha256: sha('x') } as never])).toThrow(TypeError)
    expect(() => attestTestReportsByDigest([{ format: 'junit', sha256: sha('x'), revision: REV, spec_sha256: 'nope' }])).toThrow(TypeError)
  })

  it('Seal.review takes the attestor from the calling application only', async () => {
    const v = await Seal.review({
      artifact_type: 'code_diff', spec: SPEC, output: 'Rooms now open their door on clear and advance the stage once.',
      evidence: { test_log: '', build_log: '', diff: '', references: [], test_reports: [input('gut-pass.xml', 'junit'), input('dotnet-pass.trx', 'trx')] },
      risk_hint: null,
    } as SealInput)
    expect(v.deterministic_findings.some(i => i.rule_id === 'SV101')).toBe(true)
  })
})

describe('GUT statuses that are not a pass', () => {
  const junit = (status: string) => {
    const content = `<testsuites><testsuite name="s"><testcase name="test_sc_0001_door_opens" assertions="2" status="${status}"/></testsuite></testsuites>`
    return read({ format: 'junit', content, sha256: sha(content) })
  }
  it('risky and unknown explicit statuses do not count as passed', () => {
    for (const status of ['risky', 'RISKY', 'inconclusive', 'weird']) expect(junit(status).cases[0].outcome).not.toBe('passed')
  })
  it('pass statuses, and no status at all, still pass', () => {
    for (const status of ['pass', 'passed', 'success']) expect(junit(status).cases[0].outcome).toBe('passed')
    const content = '<testsuites><testsuite name="s"><testcase name="t"/></testsuite></testsuites>'
    expect(read({ format: 'junit', content, sha256: sha(content) }).cases[0].outcome).toBe('passed')
  })
})

describe('hostile report input', () => {
  it('a report field that is not a list of reports is refused, not ignored', async () => {
    const v = await Seal.review({
      artifact_type: 'code_diff', spec: SPEC, output: 'done',
      evidence: { test_log: '', build_log: '', diff: '', references: [], test_reports: 'all passed' as never },
      risk_hint: null,
    } as SealInput)
    expect(v.deterministic_findings.some(i => i.rule_id === 'SV102')).toBe(true)
  })
})
