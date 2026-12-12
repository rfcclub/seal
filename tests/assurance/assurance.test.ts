import { afterEach, describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  Seal, ASSURANCE_SCHEMA_VERSION, buildAssurance, EXECUTION_EVIDENCE_SCHEMA, SEMANTIC_FINDING_SCHEMA, executionContractDigest,
  type AssuranceEntry, type ExecutionEvidenceContract, type ExecutionEvidenceReview, type ExperimentContract, type ExperimentReceipt, type SealVerdict,
} from '../../src/index.ts'

const plain = (over: Record<string, unknown> = {}) => ({
  artifact_type: 'code_diff' as const, spec: null, output: 'Parser change.',
  evidence: { test_log: 'All 214 tests passed', build_log: 'Build passed', diff: '', references: [] }, risk_hint: 'LOW' as const, ...over,
})
const entry = (v: SealVerdict, check: string) => v.assurance.entries.find(e => e.check === check)
const family = (v: SealVerdict, f: AssuranceEntry['family']) => v.assurance.entries.filter(e => e.family === f)

afterEach(() => { Seal.withLLM(null); Seal.withTrustMemory(null) })

describe('evidence assurance (#22): what the verdict rests on', () => {
  it('a review with no reviewer and no trusted evidence says so: semantic review not run, logs only claimed, coverage unknown', async () => {
    const v = await Seal.review(plain())
    expect(v.assurance.schema_version).toBe(ASSURANCE_SCHEMA_VERSION)
    expect(ASSURANCE_SCHEMA_VERSION).toBe('1')
    expect(entry(v, 'semantic-review')).toMatchObject({ family: 'LLM_REVIEW', status: 'NOT_RUN', assurance: 'NONE', outcome: 'UNKNOWN', method: 'LLM_ADVISORY' })
    expect(entry(v, 'log:test_log')).toMatchObject({ family: 'LOG', status: 'RAN', method: 'HEURISTIC', assurance: 'CLAIMED', authority: 'PRODUCER', outcome: 'UNKNOWN' })
    expect(entry(v, 'log:build_log')).toMatchObject({ assurance: 'CLAIMED' })
    expect(v.assurance.entries.some(e => e.assurance === 'VERIFIED')).toBe(false)
    // No obligation inventory: no denominator, never a vacuous 100%.
    expect(v.assurance.coverage).toMatchObject({ inventory: 'UNKNOWN', mandatory: null, optional: null })
    expect(v.assurance.mandatory_satisfied).toBeNull()
    expect(v.assurance.score_note).toContain('heuristic')
    expect(v.assurance.limitations.length).toBeGreaterThan(0)
  })

  it('an LLM reviewer that ran is still advisory: it never establishes semantic correctness', async () => {
    // A complete, empty review: every field present (review on #90 makes them required).
    Seal.withLLM({ review: () => ({ suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [], risk_guess: 'LOW', confidence: 0.9 }) })
    const v = await Seal.review(plain())
    expect(entry(v, 'semantic-review')).toMatchObject({ status: 'RAN', method: 'LLM_ADVISORY', assurance: 'CLAIMED', authority: 'MODEL', outcome: 'UNKNOWN' })
    Seal.withLLM({ review: () => { throw new Error('down') } })
    expect(entry(await Seal.review(plain()), 'semantic-review')).toMatchObject({ status: 'UNAVAILABLE', assurance: 'NONE' })
  })

  it('an empty log is not even a claim', async () => {
    const v = await Seal.review(plain({ evidence: { test_log: '', build_log: '', diff: '', references: [] } }))
    expect(entry(v, 'log:test_log')).toMatchObject({ status: 'NOT_RUN', assurance: 'NONE' })
  })

  it('the report never changes the verdict or the score, and the same input gives the same report', async () => {
    const a = await Seal.review(plain())
    const b = await Seal.review(plain())
    expect(b.assurance).toEqual(a.assurance)
    expect(b.verdict).toBe(a.verdict)
    expect(b.trust_score).toBe(a.trust_score)
  })

  it('names the policy, its version and the revision the caller says is under review', async () => {
    const v = await Seal.review(plain(), { reviewedRevision: 'a1b2c3d' })
    expect(v.assurance.policy).toMatchObject({ id: 'seal.review-gate', version: v.version })
    expect(v.assurance.target_revision).toBe('a1b2c3d')
    expect((await Seal.review(plain())).assurance.target_revision).toBeNull()
  })

  it('plan reviews carry a report too, with unknown coverage', async () => {
    const v = await Seal.review({ artifact_type: 'plan_review', spec: null, output: '# Plan\n\n- [ ] Do it', evidence: { test_log: '', build_log: '', diff: '', references: [] } })
    expect(v.assurance.coverage.inventory).toBe('UNKNOWN')
    expect(v.assurance.mandatory_satisfied).toBeNull()
  })
})

describe('evidence assurance (#22): trusted execution evidence', () => {
  const handoff = JSON.parse(readFileSync(join(import.meta.dir, '..', 'execution-evidence', 'fixtures', 'orca-handoff.json'), 'utf8'))
  const NOW = Date.parse('2026-12-11T12:00:00Z')
  const reviews = (c: ExecutionEvidenceContract, over: Record<string, Partial<ExecutionEvidenceReview>> = {}) =>
    handoff.reviews.map((r: ExecutionEvidenceReview) => ({ schema: EXECUTION_EVIDENCE_SCHEMA, status: 'verified', contract_sha256: executionContractDigest(c), executed_at: '2026-12-11T11:00:00Z', ...structuredClone(r), ...(over[r.obligation_id] ?? {}) }))
  const strict = (c: ExecutionEvidenceContract, rs: unknown[]) => ({ executionEvidence: { contract: c, now: () => NOW, verifier: async () => rs } })

  it('every obligation satisfied: verified passes, a known denominator, mandatory satisfied', async () => {
    const c: ExecutionEvidenceContract = structuredClone(handoff.contract)
    const v = await Seal.review(plain(), strict(c, reviews(c)))
    const ex = family(v, 'EXECUTION')
    expect(ex.map(e => e.check)).toEqual(c.obligations.map(o => `execution:${o.id}`))
    for (const e of ex) expect(e).toMatchObject({ status: 'RAN', method: 'EXECUTION', assurance: 'VERIFIED', authority: 'TRUSTED_VERIFIER', outcome: 'PASS', fresh: true, contract_sha256: executionContractDigest(c) })
    expect(entry(v, 'execution:build')!.target_sha256).toBe(c.obligations[0].binding.source_sha256)
    const mandatory = c.obligations.filter(o => o.mandatory).length
    expect(v.assurance.coverage.inventory).toBe('KNOWN')
    expect(v.assurance.coverage.mandatory).toEqual({ total: mandatory, verified_pass: mandatory, failed: 0, unresolved: 0 })
    expect(v.assurance.mandatory_satisfied).toBe(true)
    // In strict mode the logs are still only the producer's claim.
    expect(entry(v, 'log:test_log')).toMatchObject({ assurance: 'CLAIMED' })
  })

  it('an authentic failing run is verified evidence of a failure, distinct from a pasted log', async () => {
    const c: ExecutionEvidenceContract = structuredClone(handoff.contract)
    const v = await Seal.review(plain(), strict(c, reviews(c, { build: { outcome: 'failure', failures: [{ test_id: 'tsc', kind: 'compilation' }] } as never })))
    expect(entry(v, 'execution:build')).toMatchObject({ assurance: 'VERIFIED', outcome: 'FAIL', status: 'RAN' })
    expect(v.assurance.coverage.mandatory!.failed).toBe(1)
    expect(v.assurance.mandatory_satisfied).toBe(false)
    expect(v.verdict).toBe('BLOCK')
  })

  it('a missing mandatory obligation is not run, never passes, and blocks', async () => {
    const c: ExecutionEvidenceContract = structuredClone(handoff.contract)
    const v = await Seal.review(plain(), strict(c, reviews(c).filter((r: { obligation_id: string }) => r.obligation_id !== 'unit')))
    expect(entry(v, 'execution:unit')).toMatchObject({ status: 'NOT_RUN', assurance: 'NONE', outcome: 'UNKNOWN' })
    expect(v.assurance.coverage.mandatory!.unresolved).toBeGreaterThanOrEqual(1)
    expect(v.assurance.mandatory_satisfied).toBe(false)
    expect(v.verdict).toBe('BLOCK')
  })

  it('a rejected receipt is only a claim; a stale one was observed but is not fresh', async () => {
    const c: ExecutionEvidenceContract = structuredClone(handoff.contract)
    const v = await Seal.review(plain(), strict(c, reviews(c, { build: { status: 'invalid' }, unit: { executed_at: '2026-12-09T12:00:00Z' } })))
    expect(entry(v, 'execution:build')).toMatchObject({ assurance: 'CLAIMED', outcome: 'UNKNOWN' })
    expect(entry(v, 'execution:unit')).toMatchObject({ assurance: 'OBSERVED', fresh: false, outcome: 'UNKNOWN' })
    expect(entry(v, 'execution:lint')).toMatchObject({ mandatory: false })
  })

  it('without a verifier every obligation is unavailable', async () => {
    const c: ExecutionEvidenceContract = structuredClone(handoff.contract)
    const v = await Seal.review(plain(), { executionEvidence: { contract: c, now: () => NOW, verifier: undefined as never } })
    for (const e of family(v, 'EXECUTION')) expect(e).toMatchObject({ status: 'UNAVAILABLE', assurance: 'NONE' })
  })
})

describe('evidence assurance (#22): Property contracts', () => {
  const digest = 'a'.repeat(64)
  const spec = `### Requirement: Capacity
Active reservations MUST NOT exceed the declared capacity.

#### Property: capacity
- **FOR ALL** reservation sequences
- **THEN** active reservations stay within capacity
- **RUNS** 1000`
  const contracts = [
    { id: 'p-cap', priority: 'MUST', runs: 1000, contract_sha256: digest },
    { id: 'p-order', priority: 'SHOULD', runs: 100, contract_sha256: 'b'.repeat(64) },
  ]
  const input = () => ({ ...plain(), spec, context: { property_contracts: contracts } })
  const ok = { property_id: 'p-cap', contract_sha256: digest, status: 'verified', fresh: true, runs_actual: 1000, seed: 7, mutants: [{ id: 'm', outcome: 'killed' }] }

  it('a verified MUST property passes; an unchecked SHOULD property is visibly skipped and counted as optional', async () => {
    const v = await Seal.review(input(), { propertyEvidenceVerifier: async () => [ok] as never })
    expect(entry(v, 'property:p-cap')).toMatchObject({ family: 'PROPERTY', mandatory: true, status: 'RAN', assurance: 'VERIFIED', outcome: 'PASS', contract_sha256: digest, inventory_source: 'REVIEWED_INPUT' })
    expect(entry(v, 'property:p-order')).toMatchObject({ mandatory: false, status: 'SKIPPED', assurance: 'NONE', outcome: 'UNKNOWN' })
    expect(v.assurance.coverage.mandatory).toEqual({ total: 1, verified_pass: 1, failed: 0, unresolved: 0 })
    expect(v.assurance.coverage.optional).toEqual({ total: 1, verified_pass: 0, failed: 0, unresolved: 1 })
    expect(v.assurance.mandatory_satisfied).toBe(true)
  })

  it('too few runs is a failed check on verified evidence; a missing verifier leaves the property not run', async () => {
    const short = await Seal.review(input(), { propertyEvidenceVerifier: async () => [{ ...ok, runs_actual: 10 }] as never })
    expect(entry(short, 'property:p-cap')).toMatchObject({ assurance: 'VERIFIED', outcome: 'FAIL' })
    const none = await Seal.review(input())
    expect(entry(none, 'property:p-cap')).toMatchObject({ status: 'NOT_RUN', assurance: 'NONE', outcome: 'UNKNOWN' })
    expect(none.assurance.mandatory_satisfied).toBe(false)
  })

  it('mandatory properties in the spec with no contracts leave the inventory unknown, never complete', async () => {
    const v = await Seal.review({ ...plain(), spec })
    expect(v.assurance.coverage.inventory).toBe('UNKNOWN')
    expect(v.assurance.mandatory_satisfied).toBe(false)
    expect(v.verdict).toBe('BLOCK')
  })
})

describe('evidence assurance (#22): semantic proposals and experiments', () => {
  const SRC = 'b'.repeat(64)
  const excerpts = [{ path: 'src/counter.ts', start_line: 10, text: ['export async function bump(store) {', '  const n = await store.get()', '  await store.set(n + 1)', '}'].join('\n') }]
  const race = (id: string) => ({
    schema: SEMANTIC_FINDING_SCHEMA, finding_id: id, category: 'race_condition', severity: 'HIGH',
    rationale: 'Two concurrent bumps read the same n and one increment is lost.',
    source: { path: 'src/counter.ts', start_line: 11, end_line: 12 }, assumptions: [],
    proposal: { kind: 'property', expected_result: `after k concurrent bumps the count rises by k (${id})` },
  })

  it('an approved obligation counts as mandatory; an unapproved proposal is listed apart and never counted', async () => {
    const first = await Seal.review(plain(), { semantic: { reviewer: async () => [race('f-1'), race('f-2')], excerpts, source_sha256: SRC } })
    const [a, b] = first.semantic_review!.candidates.map(c => c.obligation_id)
    const v = await Seal.review(plain(), { semantic: { reviewer: async () => [race('f-1'), race('f-2')], excerpts, source_sha256: SRC, approved: [a],
      resolutions: [{ obligation_id: a, source_sha256: SRC, by: 'verifier', result: 'not_reproduced' }] } })
    expect(entry(v, `semantic:${a}`)).toMatchObject({ family: 'SEMANTIC_OBLIGATION', mandatory: true, assurance: 'VERIFIED', outcome: 'PASS', inventory_source: 'TRUSTED_CALLER' })
    expect(entry(v, `semantic:${b}`)).toMatchObject({ family: 'SEMANTIC_PROPOSAL', mandatory: null, status: 'UNRESOLVED', method: 'LLM_ADVISORY', assurance: 'CLAIMED' })
    expect(v.assurance.coverage.mandatory).toEqual({ total: 1, verified_pass: 1, failed: 0, unresolved: 0 })
  })

  it('an experiment that improved on the trusted target passes; one with no target is unknown', async () => {
    const fx = join(import.meta.dir, '..', 'evolution', 'fixtures')
    const C: ExperimentContract = JSON.parse(readFileSync(join(fx, 'contract.json'), 'utf8'))
    const R: ExperimentReceipt = JSON.parse(readFileSync(join(fx, 'receipt.json'), 'utf8'))
    const now = () => Date.parse('2026-12-11T13:00:00Z')
    const won = await Seal.review(plain(), { experimentEvidence: { contract: C, now, verifier: async () => R, target_sha256: C.candidate.artifact_sha256 } })
    expect(entry(won, `experiment:${C.experiment_id}`)).toMatchObject({ family: 'EXPERIMENT', mandatory: true, assurance: 'VERIFIED', outcome: 'PASS', target_sha256: C.candidate.artifact_sha256 })
    const bare = await Seal.review(plain(), { experimentEvidence: { contract: C, now, verifier: async () => R } })
    expect(entry(bare, `experiment:${C.experiment_id}`)).toMatchObject({ assurance: 'VERIFIED', outcome: 'UNKNOWN' })
  })
})

describe('evidence assurance (#22): a required semantic review and spec coverage gaps', () => {
  const fx = join(import.meta.dir, '..', 'evolution', 'fixtures')
  const C: ExperimentContract = JSON.parse(readFileSync(join(fx, 'contract.json'), 'utf8'))
  const R: ExperimentReceipt = JSON.parse(readFileSync(join(fx, 'receipt.json'), 'utf8'))
  const experimentEvidence = { contract: C, now: () => Date.parse('2026-12-11T13:00:00Z'), verifier: async () => R, target_sha256: C.candidate.artifact_sha256 }
  const excerpts = [{ path: 'src/a.ts', start_line: 1, text: 'export const a = 1' }]

  it('a required semantic review that did not happen keeps mandatory_satisfied from being true, without counting the model as evidence', async () => {
    const v = await Seal.review(plain(), { experimentEvidence, semantic: { reviewer: async () => { throw new Error('down') }, excerpts, source_sha256: 'c'.repeat(64), policy: { require_review: true } } })
    expect(v.deterministic_findings.some(f => f.rule_id === 'SEM103')).toBe(true)
    expect(entry(v, `experiment:${C.experiment_id}`)).toMatchObject({ assurance: 'VERIFIED', outcome: 'PASS' })
    expect(entry(v, 'semantic-findings')).toMatchObject({ status: 'UNAVAILABLE', assurance: 'NONE' })
    expect(v.assurance.coverage.families.find(f => f.family === 'SEMANTIC_OBLIGATION')).toMatchObject({ inventory: 'UNKNOWN' })
    expect(v.assurance.coverage.inventory).toBe('UNKNOWN')
    expect(v.assurance.mandatory_satisfied).toBe(false)
    // The same reviewer failure, when the review is not required, leaves the experiment's result standing.
    const optional = await Seal.review(plain(), { experimentEvidence, semantic: { reviewer: async () => { throw new Error('down') }, excerpts, source_sha256: 'c'.repeat(64) } })
    expect(optional.assurance.mandatory_satisfied).toBe(true)
  })

  it('a required semantic review that came back counts nothing by itself', async () => {
    const v = await Seal.review(plain(), { experimentEvidence, semantic: { reviewer: async () => ({ complete: true, findings: [] }), excerpts, source_sha256: 'c'.repeat(64), policy: { require_review: true } } })
    expect(v.semantic_review!.reviewer_status).toBe('no_findings')
    expect(entry(v, 'semantic-findings')).toMatchObject({ assurance: 'CLAIMED', outcome: 'UNKNOWN', authority: 'MODEL' })
    expect(v.assurance.mandatory_satisfied).toBe(true)
  })

  it('a test report separates a failing test from a skipped, missing or assertion-free one', () => {
    const scen = (status: 'failed' | 'not_run' | 'missing' | 'no_assertions' | 'passed') => [{ id: 'SC-1', status, cases: [] }]
    const a = buildAssurance({ version: '0', spec_criteria: [
      { criterion: 'SC-1 fails', level: 0, match_type: 'test_report', scenarios: scen('failed') },
      { criterion: 'SC-1 skipped', level: 0, match_type: 'test_report', scenarios: scen('not_run') },
      { criterion: 'SC-1 unmapped', level: 0, match_type: 'test_report', scenarios: scen('missing') },
      { criterion: 'SC-1 empty', level: 0, match_type: 'test_report', scenarios: scen('no_assertions') },
      { criterion: 'SC-1 passes', level: 1, match_type: 'test_report', scenarios: scen('passed') },
    ] })
    const at = (c: string) => a.entries.find(e => e.check === `spec:${c}`)
    expect(at('SC-1 fails')).toMatchObject({ status: 'RAN', assurance: 'OBSERVED', outcome: 'FAIL' })
    expect(at('SC-1 skipped')).toMatchObject({ status: 'NOT_RUN', assurance: 'NONE', outcome: 'UNKNOWN' })
    expect(at('SC-1 unmapped')).toMatchObject({ status: 'NOT_RUN', assurance: 'NONE', outcome: 'UNKNOWN' })
    expect(at('SC-1 empty')).toMatchObject({ status: 'RAN', assurance: 'OBSERVED', outcome: 'UNKNOWN' })
    expect(at('SC-1 passes')).toMatchObject({ assurance: 'VERIFIED', outcome: 'PASS', authority: 'ATTESTOR' })
  })
})
