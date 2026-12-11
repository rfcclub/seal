import { afterEach, describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  Seal, EXECUTION_EVIDENCE_SCHEMA, executionContractDigest,
  type ExecutionEvidenceContract, type ExecutionEvidenceOptions, type ExecutionEvidenceReview, type SealVerdict,
} from '../../src/index.ts'

const handoff = JSON.parse(readFileSync(join(import.meta.dir, 'fixtures', 'orca-handoff.json'), 'utf8'))
const NOW = Date.parse('2026-12-11T12:00:00Z')
const RAN = '2026-12-11T11:00:00Z'

const contract = (): ExecutionEvidenceContract => structuredClone(handoff.contract)
const reviewsFor = (c: ExecutionEvidenceContract, over: Record<string, Partial<ExecutionEvidenceReview>> = {}): ExecutionEvidenceReview[] =>
  handoff.reviews.map((r: ExecutionEvidenceReview) => ({
    schema: EXECUTION_EVIDENCE_SCHEMA, status: 'verified', contract_sha256: executionContractDigest(c), executed_at: RAN,
    ...structuredClone(r), ...(over[r.obligation_id] ?? {}),
  }))

const input = (extra: Record<string, unknown> = {}) => ({
  artifact_type: 'code_diff' as const, spec: null,
  output: 'Routine returns consistent values.',
  evidence: { test_log: 'All 214 tests passed', build_log: 'Build passed', diff: '', references: [] },
  risk_hint: 'LOW' as const, ...extra,
})

const strict = (c: ExecutionEvidenceContract, reviews: unknown[] | (() => Promise<unknown[]>), extra: Partial<NonNullable<ExecutionEvidenceOptions['executionEvidence']>> = {}): ExecutionEvidenceOptions => ({
  executionEvidence: { contract: c, verifier: typeof reviews === 'function' ? reviews : async () => reviews, now: () => NOW, ...extra },
})

const rules = (v: SealVerdict) => v.deterministic_findings.map(f => f.rule_id).filter(r => r?.startsWith('EX'))
const outcome = (v: SealVerdict, id: string) => v.execution_evidence?.mode === 'strict' ? v.execution_evidence.obligations.find(o => o.id === id)?.outcome : undefined

afterEach(() => { Seal.withLLM(null); Seal.withTrustMemory(null) })

describe('strict execution evidence', () => {
  it('matching authentic successful evidence satisfies the contract and keeps ordinary evaluation', async () => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, reviewsFor(c)))
    expect(rules(v)).toEqual([])
    expect(['PASS', 'PASS_WITH_WARNINGS']).toContain(v.verdict)
    expect(v.execution_evidence).toMatchObject({ mode: 'strict', verified: true, contract_id: 'change-1842', contract_sha256: executionContractDigest(c), ignored_reviews: [] })
    if (v.execution_evidence?.mode !== 'strict') throw new Error('expected strict')
    expect(v.execution_evidence.obligations.map(o => [o.id, o.outcome])).toEqual([
      ['build', 'satisfied'], ['unit', 'satisfied'], ['regression-1842', 'satisfied'], ['lint', 'satisfied'], ['parse-speed', 'satisfied'],
    ])
    expect(v.execution_evidence.obligations[1]).toMatchObject({ criterion_id: 'SC-0001', reproducibility: { command: 'bun test tests/parser', seed: 42 } })
  })

  it('with an adjudicator that runs a second pass, the verifier is asked once and its report is kept', async () => {
    const c = contract()
    let calls = 0
    const creds = 'export function canUseCredential(grant, secretRef) {'
    Seal.withAdjudicator({ adjudicate: () => ({ raise: [{ line: creds, reason: 'credential' }] }) })
    try {
      const diff = `diff --git a/src/creds.ts b/src/creds.ts\n--- a/src/creds.ts\n+++ b/src/creds.ts\n@@ -1,2 +1,2 @@\n const a = 1\n+${creds}\n`
      const v = await Seal.review(input({ evidence: { ...input().evidence, diff } }), strict(c, async () => { calls++; return reviewsFor(c) }))
      expect(v.adjudication!.raised.length).toBe(1)
      expect(calls).toBe(1)
      expect(v.execution_evidence).toMatchObject({ mode: 'strict', verified: true })
    } finally {
      Seal.withAdjudicator(null)
    }
  })

  it('fabricated PASS logs and verified flags in the input are not evidence: a missing receipt blocks', async () => {
    let calls = 0
    Seal.withLLM({ review: async () => { calls++; return { confidence: 1, issues: [], contradictions: [], hallucinations: [], ambiguities: [], uncertainty_signals: [] } } })
    const c = contract()
    const raw = input({ context: { execution_evidence: reviewsFor(c), verified: true } })
    const v = await Seal.review(raw, strict(c, reviewsFor(c).filter(r => r.obligation_id !== 'unit')))
    expect(v.verdict).toBe('BLOCK')
    expect(calls).toBe(1)
    expect(v.blocking_issues.find(i => i.rule_id === 'EX101')?.evidence).toBe('unit (UNIT_TEST, SC-0001): no review for this obligation')
    expect(v.execution_evidence).toMatchObject({ verified: false })
  })

  it('strict mode gives the agent-written logs no score bonus', async () => {
    const c = contract()
    const heuristic = await Seal.review(input())
    const strictV = await Seal.review(input(), strict(c, reviewsFor(c)))
    expect(heuristic.score_breakdown.evidence_bonuses).toBe(10)
    expect(strictV.score_breakdown.evidence_bonuses).toBe(0)
  })

  it.each([
    ['another commit', { binding: { ...handoff.reviews[1].binding, source_sha256: 'f'.repeat(64) } }, 'source digest differs'],
    ['another test digest', { binding: { ...handoff.reviews[1].binding, tests_sha256: 'e'.repeat(64) } }, 'tests digest differs'],
    ['another tool version', { binding: { ...handoff.reviews[1].binding, tool: { name: 'bun test', version: '1.3.0' } } }, 'ran with bun test 1.3.0'],
    ['another contract', { contract_sha256: 'd'.repeat(64) }, 'checked against another contract'],
    ['a stale run', { executed_at: '2026-12-09T12:00:00Z' }, 'at most 86400000 ms allowed'],
    ['a receipt the verifier found forged', { status: 'invalid' as const }, 'not authentic'],
  ])('rejects an authentic-looking receipt for %s', async (_, over, why) => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { unit: over })))
    expect(v.verdict).toBe('BLOCK')
    expect(v.blocking_issues.find(i => i.rule_id === 'EX102')?.evidence).toContain(why)
  })

  it('valid fresh evidence of failure blocks regardless of trust score', async () => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { unit: { outcome: 'failure', failures: [{ test_id: 'parser > keeps unicode keys', kind: 'assertion' }] } })))
    expect(v.verdict).toBe('BLOCK')
    expect(v.trust_score).toBeGreaterThanOrEqual(80)
    expect(v.blocking_issues.find(i => i.rule_id === 'EX103')?.evidence).toBe('unit (UNIT_TEST, SC-0001): the run failed: parser > keeps unicode keys (assertion)')
  })

  it('a run that skipped a declared test does not satisfy it', async () => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { unit: { scope: { tests: ['parser > rejects trailing comma'] } } })))
    expect(v.blocking_issues.find(i => i.rule_id === 'EX103')?.evidence).toContain('required tests did not run: parser > keeps unicode keys')
  })

  it('evidence satisfies only its declared obligation: a review for an undeclared one is ignored', async () => {
    const c = contract()
    const rs = reviewsFor(c)
    const unit = rs.find(r => r.obligation_id === 'unit')!
    const v = await Seal.review(input(), strict(c, [...rs.filter(r => r.obligation_id !== 'build'), { ...unit, obligation_id: 'integration' }]))
    expect(outcome(v, 'build')).toBe('missing')
    expect(v.execution_evidence).toMatchObject({ ignored_reviews: ['integration'] })
    expect(v.verdict).toBe('BLOCK')
  })

  it.each([
    ['the baseline failed by compilation', { baseline: { revision: '9f1c0de', source_sha256: 'a'.repeat(64), outcome: 'failure' as const, failure_kind: 'compilation' as const } }, 'baseline failed by compilation'],
    ['the baseline failed by an unrelated infrastructure error', { baseline: { revision: '9f1c0de', source_sha256: 'a'.repeat(64), outcome: 'failure' as const, failure_kind: 'infrastructure' as const } }, 'not by the test\'s assertion'],
    ['the baseline passed', { baseline: { revision: '9f1c0de', source_sha256: 'a'.repeat(64), outcome: 'success' as const } }, 'passed on the baseline'],
    ['another test ran', { test_id: 'parser > other' }, 'not the declared test'],
    ['another baseline revision', { baseline: { revision: '0000000', source_sha256: 'a'.repeat(64), outcome: 'failure' as const, failure_kind: 'assertion' as const } }, 'revision differs'],
    ['the baseline ran on another source tree under the declared revision name', { baseline: { revision: '9f1c0de', source_sha256: 'b'.repeat(64), outcome: 'failure' as const, failure_kind: 'assertion' as const } }, 'baseline ran on another source tree'],
    ['the fixed run was not on the tree under review', { fixed: { revision: 'a7b3e21', source_sha256: 'b'.repeat(64), outcome: 'success' as const } }, 'not on the source tree under review'],
    ['the runs name no source tree at all', { baseline: { revision: '9f1c0de', outcome: 'failure' as const, failure_kind: 'assertion' as const }, fixed: { revision: 'a7b3e21', outcome: 'success' as const } }, 'baseline ran on another source tree'],
  ])('rejects a regression obligation when %s', async (_, change, why) => {
    const c = contract()
    const base = handoff.reviews[2].regression
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { 'regression-1842': { regression: { ...base, ...change } } })))
    expect(v.verdict).toBe('BLOCK')
    expect(outcome(v, 'regression-1842')).toBe('regression_invalid')
    expect(v.blocking_issues.find(i => i.rule_id === 'EX104')?.evidence).toContain(why)
  })

  it('a regression test that still fails on the fixed revision is a failure, not a bad regression', async () => {
    const c = contract()
    const base = handoff.reviews[2].regression
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { 'regression-1842': { regression: { ...base, fixed: { revision: 'a7b3e21', source_sha256: '1'.repeat(64), outcome: 'failure' } } } })))
    expect(outcome(v, 'regression-1842')).toBe('failed')
  })

  it.each([
    ['the verifier throws', async () => { throw new Error('receipt store down') }, 'the verifier failed: receipt store down'],
    ['the verifier never answers', () => new Promise<unknown[]>(() => {}), 'the verifier failed: timed out after 50 ms'],
    ['the verifier returns something other than a list', async () => ({}) as unknown as unknown[], 'the verifier did not return a list of reviews'],
  ])('fails closed when %s', async (_, verifier, why) => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, verifier as () => Promise<unknown[]>, { timeout_ms: 50 }))
    expect(v.verdict).toBe('BLOCK')
    expect(v.blocking_issues.filter(i => i.rule_id === 'EX101').map(i => i.evidence)).toContain(`build: ${why}`)
  })

  it('an unknown evidence schema, a duplicate review or an unusable contract fails closed', async () => {
    const c = contract()
    const v1 = await Seal.review(input(), strict(c, reviewsFor(c, { build: { schema: 'seal.execution-evidence/9' as never } })))
    expect(v1.blocking_issues.find(i => i.rule_id === 'EX101')?.evidence).toBe('build (BUILD): unknown evidence schema "seal.execution-evidence/9"')
    const rs = reviewsFor(c)
    const v2 = await Seal.review(input(), strict(c, [...rs, rs[0]]))
    expect(v2.blocking_issues.find(i => i.rule_id === 'EX101')?.evidence).toContain('more than one review')
    const v3 = await Seal.review(input(), strict({ ...c, obligations: [] }, []))
    expect(v3.verdict).toBe('BLOCK')
    expect(v3.blocking_issues[0].evidence).toBe('execution contract unusable: the contract lists no obligations')
  })

  it('the verifier gets a frozen copy and cannot change the input or the contract', async () => {
    const c = contract()
    const before = JSON.stringify(c)
    await Seal.review(input(), strict(c, (async (inp: unknown, con: unknown) => {
      expect(Object.isFrozen(inp)).toBe(true)
      expect(Object.isFrozen(con)).toBe(true)
      return reviewsFor(c)
    }) as never))
    expect(JSON.stringify(c)).toBe(before)
  })

  it('a receipt that reports success and failures at once is not usable', async () => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { unit: { outcome: 'success', failures: [{ test_id: 'parser > keeps unicode keys', kind: 'assertion' }] } })))
    expect(v.verdict).toBe('BLOCK')
    expect(outcome(v, 'unit')).not.toBe('satisfied')
    expect(v.blocking_issues.map(i => i.evidence).join(' ')).toContain('success and failures at once')
  })

  it('refuses a contract whose regression or benchmark names no baseline source tree', async () => {
    for (const k of [2, 4]) {
      const c = contract()
      const o = c.obligations[k] as unknown as Record<string, Record<string, unknown>>
      delete (o.regression ?? o.benchmark).baseline_source_sha256
      const v = await Seal.review(input(), strict(c, reviewsFor(c)))
      expect(v.verdict).toBe('BLOCK')
      expect(v.blocking_issues[0].evidence).toContain('baseline_source_sha256')
    }
  })

  it('a non-mandatory obligation that fails is reported but does not decide the verdict', async () => {
    const c = contract()
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { lint: { outcome: 'failure' } })))
    expect(outcome(v, 'lint')).toBe('failed')
    expect(v.deterministic_findings.find(f => f.rule_id === 'EX103')).toMatchObject({ severity: 'LOW', is_blocking: false })
    expect(['PASS', 'PASS_WITH_WARNINGS']).toContain(v.verdict)
    expect(v.execution_evidence).toMatchObject({ verified: true })
  })
})

describe('benchmarks', () => {
  const bench = (baseline: number[], candidate: number[], extra: Record<string, unknown> = {}) => {
    const c = contract()
    return Seal.review(input(), strict(c, reviewsFor(c, { 'parse-speed': { benchmark: { ...handoff.reviews[4].benchmark, baseline, candidate, ...extra } } })))
  }

  it('a clear slowdown beyond the threshold is a regression and blocks', async () => {
    const v = await bench([100, 101, 99, 100, 100], [110, 111, 109, 110, 110])
    expect(v.verdict).toBe('BLOCK')
    expect(v.blocking_issues.find(i => i.rule_id === 'EX105')?.evidence).toBe('parse-speed (BENCHMARK): ms per 10k documents is 10% worse than the baseline, more than the 5% allowed')
  })

  it('noisy samples are inconclusive and escalate instead of passing or blocking', async () => {
    const v = await bench([80, 120, 95, 105, 100], [85, 125, 100, 110, 105])
    expect(outcome(v, 'parse-speed')).toBe('benchmark_inconclusive')
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(v.deterministic_findings.find(f => f.rule_id === 'EX106')?.evidence).toContain('too noisy')
  })

  it('too few repetitions and an incomparable workload are inconclusive', async () => {
    expect(outcome(await bench([100, 100], [100, 100]), 'parse-speed')).toBe('benchmark_inconclusive')
    const v = await bench([100, 101, 99, 100, 100], [100, 101, 99, 100, 100], { workload_sha256: '0'.repeat(64) })
    expect(v.deterministic_findings.find(f => f.rule_id === 'EX106')?.evidence).toContain('incomparable')
  })

  it('samples from another candidate or baseline tree do not count: the comparison is bound to both trees', async () => {
    const other = await bench([100, 101, 99, 100, 100], [100, 101, 99, 100, 100], { candidate_source_sha256: 'b'.repeat(64) })
    expect(outcome(other, 'parse-speed')).toBe('mismatch')
    expect(other.verdict).toBe('BLOCK')
    const base = await bench([100, 101, 99, 100, 100], [100, 101, 99, 100, 100], { baseline_source_sha256: 'b'.repeat(64) })
    expect(outcome(base, 'parse-speed')).toBe('mismatch')
    const none = await bench([100, 101, 99, 100, 100], [100, 101, 99, 100, 100], { baseline_source_sha256: undefined, candidate_source_sha256: undefined })
    expect(outcome(none, 'parse-speed')).toBe('mismatch')
  })

  it('a change past the threshold but inside the noise is inconclusive, not a regression', async () => {
    // Allow 10% noise so that a 6% slowdown can sit within twice its standard error.
    const c = contract()
    c.obligations[4].benchmark!.max_rel_stddev_pct = 10
    const v = await Seal.review(input(), strict(c, reviewsFor(c, { 'parse-speed': { benchmark: { ...handoff.reviews[4].benchmark, baseline: [95, 105, 98, 102, 100], candidate: [98, 114, 102, 110, 106] } } })))
    expect(outcome(v, 'parse-speed')).toBe('benchmark_inconclusive')
    expect(v.deterministic_findings.find(f => f.rule_id === 'EX106')?.evidence).toContain('within twice its standard error')
  })
})

describe('heuristic (legacy) mode', () => {
  it('keeps the old behavior and marks the logs as unverified text', async () => {
    const v = await Seal.review(input())
    expect(rules(v)).toEqual([])
    expect(v.execution_evidence).toEqual({ mode: 'heuristic', verified: false, note: 'test_log and build_log were read as text; nothing shows they came from a real run' })
  })

  it('says nothing when there are no logs', async () => {
    const v = await Seal.review(input({ evidence: { test_log: '', build_log: '', diff: '', references: [] } }))
    expect(v.execution_evidence).toBeUndefined()
  })
})
