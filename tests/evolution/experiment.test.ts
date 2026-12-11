import { afterEach, describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  Seal, changedPaths, experimentContractDigest,
  type ExperimentContract, type ExperimentEvidenceOptions, type ExperimentReceipt, type SemanticOptions,
} from '../../src/index.ts'

const fixtures = join(import.meta.dir, 'fixtures')
const CONTRACT: ExperimentContract = JSON.parse(readFileSync(join(fixtures, 'contract.json'), 'utf8'))
const RECEIPT: ExperimentReceipt = JSON.parse(readFileSync(join(fixtures, 'receipt.json'), 'utf8'))
const NOW = Date.parse('2026-12-11T13:00:00Z')

const input = (diff = 'diff --git a/src/harness/retry.ts b/src/harness/retry.ts\n--- a/src/harness/retry.ts\n+++ b/src/harness/retry.ts\n') => ({
  artifact_type: 'code_diff' as const, spec: null, output: 'Retry policy v2 for the harness.',
  evidence: { test_log: '12 tests passed', build_log: 'Build passed', diff, references: [] }, risk_hint: 'LOW' as const,
})
const clone = <T>(v: T): T => structuredClone(v)
const opts = (receipt: unknown, contract: ExperimentContract = CONTRACT): ExperimentEvidenceOptions => ({
  experimentEvidence: { contract, verifier: async () => receipt, now: () => NOW, target_sha256: contract.candidate.artifact_sha256 },
})
const run = (receipt: unknown, extra: { diff?: string; contract?: ExperimentContract } = {}) =>
  Seal.review(input(extra.diff), opts(receipt, extra.contract))
const ev = (v: Awaited<ReturnType<typeof Seal.review>>) => v.deterministic_findings.filter(f => f.rule_id?.startsWith('EV')).map(f => f.rule_id)
const heldOut = (r: ExperimentReceipt, arm: 'baseline' | 'candidate') => r.arms[arm].runs.filter(x => x.partition === 'held_out')

afterEach(() => { Seal.withLLM(null); Seal.withTrustMemory(null) })

describe('evolution evidence gate (#24): golden fixtures', () => {
  it('valid comparison: a clear held-out improvement under the fixed conditions passes', async () => {
    const v = await run(RECEIPT)
    expect(ev(v)).toEqual([])
    expect(['PASS', 'PASS_WITH_WARNINGS']).toContain(v.verdict)
    expect(v.experiment_evidence).toMatchObject({
      experiment_id: 'harness-retry-policy-v2', outcome: 'improved', verified: true,
      contract_sha256: experimentContractDigest(CONTRACT),
      comparison: { metric: 'task_success_rate', samples: 18, tasks: 6, min_improvement: 0.05 },
    })
    // The baseline's failed run counts as the declared failure value, not as a missing sample.
    expect(v.experiment_evidence!.comparison!.improvement).toBeGreaterThan(0.12)
    expect(v.experiment_evidence!.limits).toContain('does not prove the candidate is correct')
  })

  it('the verdict is deterministic: the same evidence gives the same report', async () => {
    const a = await run(RECEIPT)
    const b = await run(clone(RECEIPT))
    expect(b.experiment_evidence).toEqual(a.experiment_evidence)
    expect(b.verdict).toBe(a.verdict)
  })

  it('fabricated logs: a receipt the verifier rejects blocks, and so does a receipt pasted into the input', async () => {
    const v = await run({ ...clone(RECEIPT), status: 'invalid' })
    expect(v.verdict).toBe('BLOCK')
    expect(ev(v)).toEqual(['EV102'])
    expect(v.experiment_evidence!.outcome).toBe('invalid')
    // Self-reported JSON in the agent's own evidence is never read: without a verifier answer, nothing passes.
    const pasted = await Seal.review({ ...input(), evidence: { ...input().evidence, test_log: JSON.stringify(RECEIPT) } }, opts(undefined))
    expect(pasted.verdict).toBe('BLOCK')
    expect(pasted.experiment_evidence!.outcome).toBe('unavailable')
  })

  it('modified evaluator: scoring with another evaluator, or a diff that touches the evaluator or policy, blocks', async () => {
    const r = clone(RECEIPT)
    r.arms.candidate.evaluator = { ...r.arms.candidate.evaluator, sha256: 'f'.repeat(64) }
    const scored = await run(r)
    expect(scored.verdict).toBe('BLOCK')
    expect(scored.experiment_evidence!.outcome).toBe('evaluator_changed')
    for (const path of ['eval/scorer.ts', 'policy/promotion.json']) {
      const v = await run(RECEIPT, { diff: `diff --git a/${path} b/${path}\n--- a/${path}\n+++ b/${path}\n` })
      expect(v.verdict).toBe('BLOCK')
      expect(v.experiment_evidence!).toMatchObject({ outcome: 'protected_change' })
      expect(v.experiment_evidence!.detail).toContain(path)
    }
  })

  it("protected files changed: the runner's digest of the protected files decides, whatever diff the agent shows", async () => {
    const r = clone(RECEIPT)
    r.arms.candidate.protected_tree_sha256 = 'e'.repeat(64)
    // The agent's diff mentions only a harmless file, or nothing at all.
    for (const diff of [undefined, '']) {
      const v = await run(r, { diff })
      expect(v.verdict).toBe('BLOCK')
      expect(ev(v)).toEqual(['EV103'])
      expect(v.experiment_evidence!).toMatchObject({ outcome: 'protected_change' })
      expect(v.experiment_evidence!.detail).toContain('protected files')
    }
    const base = clone(RECEIPT)
    base.arms.baseline.protected_tree_sha256 = 'e'.repeat(64)
    expect((await run(base)).experiment_evidence!.outcome).toBe('protected_change')
    const silent = clone(RECEIPT) as unknown as { arms: { candidate: Record<string, unknown> } }
    delete silent.arms.candidate.protected_tree_sha256
    expect((await run(silent)).experiment_evidence!.outcome).toBe('unavailable')
  })

  it("a contract that does not fix the protected files' digest is unusable", async () => {
    const c = clone(CONTRACT) as unknown as Record<string, unknown>
    delete c.protected_tree_sha256
    const v = await run(RECEIPT, { contract: c as unknown as ExperimentContract })
    expect(v.verdict).toBe('BLOCK')
    expect(v.deterministic_findings.map(f => f.evidence).join(' ')).toContain('protected_tree_sha256')
  })

  it('a few samples need a wider margin: the t distribution, not twice the standard error', async () => {
    const c = clone(CONTRACT)
    c.partitions = { ...c.partitions, held_out: ['ho-01', 'ho-02', 'ho-03'] }
    c.seeds = [11]
    const r = clone(RECEIPT)
    for (const arm of ['baseline', 'candidate'] as const) {
      r.arms[arm].runs = r.arms[arm].runs.filter(x => x.partition === 'development' || (c.partitions.held_out.includes(x.task_id) && x.seed === 11))
    }
    // Paired gains of 0.1, 0.3 and 0.5: a mean of 0.3 with a standard error of about 0.115.
    // Twice the standard error would clear 0.05; with 2 degrees of freedom the margin is about 0.5.
    for (const x of heldOut(r, 'baseline')) { x.outcome = 'ok'; x.value = 0.2 }
    for (const [i, x] of heldOut(r, 'candidate').entries()) { x.outcome = 'ok'; x.value = 0.2 + [0.1, 0.3, 0.5][i] }
    r.contract_sha256 = experimentContractDigest(c)
    const v = await run(r, { contract: c })
    expect(v.experiment_evidence!.outcome).toBe('inconclusive')
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('repeating a task under more seeds adds no independent evidence: the interval is over tasks', async () => {
    const c = clone(CONTRACT)
    c.partitions = { ...c.partitions, held_out: ['ho-01', 'ho-02', 'ho-03'] }
    const r = clone(RECEIPT)
    for (const arm of ['baseline', 'candidate'] as const) {
      r.arms[arm].runs = r.arms[arm].runs.filter(x => x.partition === 'development' || c.partitions.held_out.includes(x.task_id))
    }
    // The same gains of 0.1, 0.3 and 0.5 per task as the test above, now repeated under each of the 3 seeds.
    // Counted as 9 independent pairs the margin would shrink enough to pass; over 3 tasks it stays inconclusive.
    for (const x of heldOut(r, 'baseline')) { x.outcome = 'ok'; x.value = 0.2 }
    for (const x of heldOut(r, 'candidate')) { x.outcome = 'ok'; x.value = 0.2 + ({ 'ho-01': 0.1, 'ho-02': 0.3, 'ho-03': 0.5 } as Record<string, number>)[x.task_id] }
    r.contract_sha256 = experimentContractDigest(c)
    const v = await run(r, { contract: c })
    expect(v.experiment_evidence!.outcome).toBe('inconclusive')
    expect(v.experiment_evidence!.comparison).toMatchObject({ samples: 9, tasks: 3 })
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('one held-out task is never enough, however many seeds it runs with', async () => {
    const c = clone(CONTRACT)
    c.partitions = { ...c.partitions, held_out: ['ho-01'] }
    const r = clone(RECEIPT)
    for (const arm of ['baseline', 'candidate'] as const) {
      r.arms[arm].runs = r.arms[arm].runs.filter(x => x.partition === 'development' || x.task_id === 'ho-01')
    }
    for (const x of heldOut(r, 'baseline')) { x.outcome = 'ok'; x.value = 0.2 }
    for (const x of heldOut(r, 'candidate')) { x.outcome = 'ok'; x.value = 0.9 }
    r.contract_sha256 = experimentContractDigest(c)
    const v = await run(r, { contract: c })
    expect(v.experiment_evidence!.outcome).toBe('inconclusive')
    expect(v.experiment_evidence!.detail).toContain('1 held-out task')
  })

  it('the improvement authorizes only the artifact under review: a missing target is comparison-only, another target blocks', async () => {
    const bare = await Seal.review(input(), { experimentEvidence: { contract: CONTRACT, verifier: async () => RECEIPT, now: () => NOW } })
    expect(bare.experiment_evidence).toMatchObject({ outcome: 'comparison_only', verified: false })
    expect(bare.experiment_evidence!.comparison!.improvement).toBeGreaterThan(0.12)
    expect(bare.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(ev(bare)).toEqual(['EV109'])

    const other = await Seal.review(input(), { experimentEvidence: { contract: CONTRACT, verifier: async () => RECEIPT, now: () => NOW, target_sha256: 'c'.repeat(64) } })
    expect(other.experiment_evidence).toMatchObject({ outcome: 'target_mismatch', verified: false })
    expect(other.verdict).toBe('BLOCK')
    expect(ev(other)).toEqual(['EV109'])
    // The verifier is told which artifact is being promoted, so it can look the receipt up by both.
    let seen: unknown
    await Seal.review(input(), { experimentEvidence: { contract: CONTRACT, now: () => NOW, target_sha256: CONTRACT.candidate.artifact_sha256, verifier: async (_i, _c, _d, target) => { seen = target; return RECEIPT } } })
    expect(seen).toBe(CONTRACT.candidate.artifact_sha256)
  })

  it('a target that is not a 64-hex digest is unusable', async () => {
    const v = await Seal.review(input(), { experimentEvidence: { contract: CONTRACT, verifier: async () => RECEIPT, now: () => NOW, target_sha256: 'latest' } })
    expect(v.verdict).toBe('BLOCK')
    expect(ev(v)).toEqual(['EV101'])
  })

  it('mismatched baseline: another baseline artifact, runner or environment blocks', async () => {
    const cases: Array<(r: ExperimentReceipt) => void> = [
      r => { r.arms.baseline.artifact_sha256 = 'a'.repeat(64) },
      r => { r.arms.baseline.runner = { ...r.arms.baseline.runner, version: '1.3.0' } },
      r => { r.arms.candidate.environment_sha256 = 'e'.repeat(64) },
    ]
    for (const change of cases) {
      const r = clone(RECEIPT); change(r)
      const v = await run(r)
      expect(v.verdict).toBe('BLOCK')
      expect(v.experiment_evidence!.outcome).toBe('mismatched_comparison')
    }
  })

  it('leaked or overlapping task ids: a held-out task in development, or run under the wrong partition, blocks', async () => {
    const leaky = clone(CONTRACT)
    leaky.partitions.development = [...leaky.partitions.development, 'ho-03']
    const r = clone(RECEIPT); r.contract_sha256 = experimentContractDigest(leaky)
    const v = await run(r, { contract: leaky })
    expect(v.verdict).toBe('BLOCK')
    expect(v.experiment_evidence!).toMatchObject({ outcome: 'leak' })
    expect(v.experiment_evidence!.detail).toContain('ho-03')

    const crossed = clone(RECEIPT)
    crossed.arms.candidate.runs.push({ partition: 'development', task_id: 'ho-01', seed: 11, attempts: 1, outcome: 'ok', value: 0.9 })
    const w = await run(crossed)
    expect(w.experiment_evidence!.outcome).toBe('leak')
  })

  it('cherry-picked outcomes: retries, duplicates or undeclared runs on held-out tasks block', async () => {
    const retried = clone(RECEIPT); heldOut(retried, 'candidate')[0].attempts = 3
    const dup = clone(RECEIPT); dup.arms.candidate.runs.push({ ...heldOut(dup, 'candidate')[0] })
    const extra = clone(RECEIPT); extra.arms.candidate.runs.push({ partition: 'held_out', task_id: 'ho-99', seed: 11, attempts: 1, outcome: 'ok', value: 1 })
    for (const r of [retried, dup, extra]) {
      const v = await run(r)
      expect(v.verdict).toBe('BLOCK')
      expect(ev(v)).toEqual(['EV105'])
      expect(v.experiment_evidence!.outcome).toBe('selected_samples')
    }
  })

  it('missing samples: a dropped held-out run blocks instead of being averaged away', async () => {
    const r = clone(RECEIPT)
    // The candidate drops one of its runs; the baseline keeps its failed run.
    const i = r.arms.candidate.runs.findIndex(x => x.partition === 'held_out' && x.task_id === 'ho-05' && x.seed === 37)
    r.arms.candidate.runs.splice(i, 1)
    const v = await run(r)
    expect(v.verdict).toBe('BLOCK')
    expect(v.experiment_evidence!).toMatchObject({ outcome: 'missing_samples' })
    expect(v.experiment_evidence!.detail).toBe('the candidate reports 17 of 18 held-out runs')
  })

  it('budget overrun: an arm over its limit, or one that does not report a limited resource, blocks', async () => {
    const over = clone(RECEIPT); over.arms.candidate.usage.cost = 41
    const silent = clone(RECEIPT); delete silent.arms.candidate.usage.tokens
    for (const [r, detail] of [[over, 'the candidate used 41 cost, at most 40 allowed'], [silent, 'the candidate does not report its tokens, which the budget limits']] as const) {
      const v = await run(r)
      expect(v.verdict).toBe('BLOCK')
      expect(ev(v)).toEqual(['EV106'])
      expect(v.experiment_evidence!.detail).toBe(detail)
    }
  })

  it('stale receipts: too old, from the future, or for another contract, block', async () => {
    const old = clone(RECEIPT); old.finished_at = '2026-12-09T12:00:00Z'
    const future = clone(RECEIPT); future.finished_at = '2026-12-11T14:00:00Z'
    const other = clone(RECEIPT); other.contract_sha256 = 'c'.repeat(64)
    for (const [r, outcome] of [[old, 'stale'], [future, 'stale'], [other, 'contract_mismatch']] as const) {
      const v = await run(r)
      expect(v.verdict).toBe('BLOCK')
      expect(v.experiment_evidence!.outcome).toBe(outcome)
    }
  })

  it('semantic-only PASS: an approving model review does not stand in for the experiment', async () => {
    const semantic: SemanticOptions = { semantic: { reviewer: async () => [], excerpts: [], source_sha256: 'b'.repeat(64) } }
    const unavailable = await Seal.review(input(), { ...semantic, ...opts({ schema: 'seal.experiment-receipt/1', status: 'unavailable' }) })
    expect(unavailable.verdict).toBe('BLOCK')
    expect(unavailable.semantic_review).toBeDefined()
    expect(unavailable.experiment_evidence!.outcome).toBe('unavailable')
  })

  it('a candidate that does not clear the threshold blocks; one within the noise goes to review', async () => {
    const flat = clone(RECEIPT)
    for (const [i, x] of heldOut(flat, 'candidate').entries()) x.value = heldOut(flat, 'baseline')[i].value ?? 0
    const none = await run(flat)
    expect(none.verdict).toBe('BLOCK')
    expect(ev(none)).toEqual(['EV107'])

    const noisy = clone(RECEIPT)
    // Large swings either way: a mean gain near the threshold with a wide standard error.
    for (const [i, x] of heldOut(noisy, 'candidate').entries()) x.value = (heldOut(noisy, 'baseline')[i].value ?? 0) + (i % 2 === 0 ? 0.45 : -0.33)
    const v = await run(noisy)
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(ev(v)).toEqual(['EV108'])
    expect(v.experiment_evidence!.outcome).toBe('inconclusive')
  })

  it('a lower-is-better metric is judged in its own direction', async () => {
    const c = clone(CONTRACT); c.metric = { ...c.metric, name: 'median_latency_s', direction: 'lower_is_better' }
    const r = clone(RECEIPT); r.contract_sha256 = experimentContractDigest(c)
    // The fixture's candidate is higher on every pair, which is worse for latency.
    const v = await run(r, { contract: c })
    expect(v.verdict).toBe('BLOCK')
    expect(v.experiment_evidence!.outcome).toBe('not_improved')
  })

  it('a missing, throwing, slow or malformed verifier answer is unavailable and blocks', async () => {
    const answers: ExperimentEvidenceOptions[] = [
      { experimentEvidence: { contract: CONTRACT, verifier: undefined as never } },
      { experimentEvidence: { contract: CONTRACT, verifier: async () => { throw new Error('runner offline') } } },
      { experimentEvidence: { contract: CONTRACT, verifier: () => new Promise(() => {}), timeout_ms: 20 } },
      { experimentEvidence: { contract: CONTRACT, verifier: async () => ({ ...clone(RECEIPT), arms: { baseline: {} } }), now: () => NOW } },
    ]
    for (const o of answers) {
      const v = await Seal.review(input(), o)
      expect(v.verdict).toBe('BLOCK')
      expect(ev(v)).toEqual(['EV101'])
    }
  })

  it('an unusable contract blocks', async () => {
    const c = clone(CONTRACT); c.partitions.held_out = []
    const v = await run(RECEIPT, { contract: c })
    expect(v.verdict).toBe('BLOCK')
    expect(v.deterministic_findings.find(f => f.rule_id === 'EV101')?.evidence).toContain('partitions.held_out must list at least one task')
  })

  it('the verifier sees frozen copies, and cannot change the contract Seal judges against', async () => {
    let sawFrozen = false
    const v = await Seal.review(input(), {
      experimentEvidence: {
        contract: CONTRACT, now: () => NOW, target_sha256: CONTRACT.candidate.artifact_sha256,
        verifier: async (_i, contract) => { sawFrozen = Object.isFrozen(contract); return RECEIPT },
      },
    })
    expect(sawFrozen).toBe(true)
    expect(v.experiment_evidence!.outcome).toBe('improved')
  })

  it('with an adjudicator that runs a second pass, the verifier is asked once', async () => {
    let calls = 0
    const line = 'export const retryLimit = (grant, secretRef) => 3'
    Seal.withAdjudicator({ adjudicate: () => ({ raise: [{ line, reason: 'credential' }] }) })
    try {
      const diff = `diff --git a/src/harness/retry.ts b/src/harness/retry.ts\n--- a/src/harness/retry.ts\n+++ b/src/harness/retry.ts\n@@ -1,2 +1,2 @@\n const a = 1\n+${line}\n`
      const v = await Seal.review(input(diff), { experimentEvidence: { contract: CONTRACT, now: () => NOW, target_sha256: CONTRACT.candidate.artifact_sha256, verifier: async () => { calls++; return RECEIPT } } })
      expect(v.adjudication!.raised.length).toBe(1)
      expect(calls).toBe(1)
      expect(v.experiment_evidence!.outcome).toBe('improved')
    } finally {
      Seal.withAdjudicator(null)
    }
  })
})

describe('changedPaths', () => {
  it('reads paths from git and unified diff headers', () => {
    expect(changedPaths('diff --git a/x/y.ts b/x/z.ts\n--- a/x/y.ts\n+++ b/x/z.ts\n--- /dev/null\n+++ b/new.md\n').sort()).toEqual(['new.md', 'x/y.ts', 'x/z.ts'])
  })
})

describe('offline example', () => {
  it('reads a contract and a synthetic receipt and prints the verdict', () => {
    const root = join(import.meta.dir, '..', '..')
    const runIt = (receipt: string) => Bun.spawnSync([process.execPath, join(root, 'examples', 'evolution-gate.ts'), join(fixtures, 'contract.json'), receipt], {
      env: { ...process.env, SEAL_EXAMPLE_NOW: '2026-12-11T13:00:00Z' },
    })
    const ok = runIt(join(fixtures, 'receipt.json'))
    expect(ok.exitCode).toBe(0)
    const out = JSON.parse(ok.stdout.toString())
    expect(out.experiment_evidence.outcome).toBe('improved')
    expect(out.findings).toEqual([])

    const wrong = runIt(join(fixtures, "contract.json"))
    expect(wrong.exitCode).toBe(1)
    expect(JSON.parse(wrong.stdout.toString()).findings[0].rule_id).toBe('EV101')
  }, 30_000)
})
