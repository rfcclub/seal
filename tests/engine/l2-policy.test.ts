// Issue #23: the L2 (LLM reviewer) verdict contract. A PASS never holds blocking issues; a
// policy decides whether L2 findings are advisory or required; a required review that does not
// complete cannot pass; the heuristic score cannot skip a required review; the reviewer can
// never lower a deterministic BLOCK.
import { describe, it, expect, afterEach } from 'bun:test'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { Seal } from '../../src/index.ts'
import { LLMReviewerError } from '../../src/errors.ts'
import { decideL2Run, validateLLMSignals, L2_MAX_ITEMS, L2_MAX_TEXT } from '../../src/engine/l2-policy.ts'
import { createReviewer } from '../../src/adapters/generic-llm-reviewer.ts'
import { parseArgs } from '../../src/cli.ts'
import type { LLMReviewerAdapter, LLMSignals, SealVerdict } from '../../src/types.ts'

const NEUTRAL: LLMSignals = {
  suspected_issues: [], missing_requirements: [], possible_edge_cases: [], evidence_gaps: [],
  risk_guess: 'LOW', confidence: 0.9,
}
const MISSING_REQ: LLMSignals = { ...NEUTRAL, missing_requirements: ['The spec asks for rate limiting; the change has none.'] }

function adapterReturning(value: unknown) {
  let calls = 0
  const adapter: LLMReviewerAdapter = { async review() { calls++; return value as LLMSignals } }
  return { adapter, calls: () => calls }
}
function adapterThrowing(message: string) {
  let calls = 0
  const adapter: LLMReviewerAdapter = { async review() { calls++; throw new Error(message) } }
  return { adapter, calls: () => calls }
}

const CLEAN = {
  artifact_type: 'llm_response' as const,
  output: 'Implemented the feature.',
  evidence: { diff: '', test_log: 'PASS', build_log: '', references: [] },
}
const PASSING = new Set(['PASS', 'PASS_WITH_WARNINGS'])
const l2Of = (v: SealVerdict) => v.l2_review!

afterEach(() => { Seal.withLLM(null) })

describe('the documented PASS with blocking_issues case (#23)', () => {
  it('without the reviewer the clean input passes', async () => {
    const v = await Seal.review(CLEAN)
    expect(v.verdict).toBe('PASS')
    expect(l2Of(v).status).toBe('NOT_CONFIGURED')
  })

  it('optional policy: a HIGH missing requirement is advisory, visible, and not in blocking_issues', async () => {
    Seal.withLLM(adapterReturning(MISSING_REQ).adapter)
    const v = await Seal.review(CLEAN)
    expect(v.verdict).toBe('PASS')
    expect(v.blocking_issues).toEqual([])
    const f = v.llm_findings.find(i => i.type === 'SPEC_MISMATCH')!
    expect([f.severity, f.is_blocking]).toEqual(['HIGH', false])
    expect(v.non_blocking_issues.some(i => i.type === 'SPEC_MISMATCH')).toBe(true)
    expect(l2Of(v)).toMatchObject({ status: 'COMPLETED', policy: 'optional', findings: 1 })
  })

  it('required policy: the same finding blocks and the verdict escalates', async () => {
    Seal.withLLM(adapterReturning(MISSING_REQ).adapter)
    const v = await Seal.review(CLEAN, { l2Policy: 'required' })
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(v.blocking_issues.some(i => i.type === 'SPEC_MISMATCH')).toBe(true)
    expect(l2Of(v)).toMatchObject({ status: 'COMPLETED', policy: 'required' })
  })

  it('no review ever returns a passing verdict that holds blocking issues', async () => {
    for (const signals of [NEUTRAL, MISSING_REQ, { ...NEUTRAL, suspected_issues: ['x'], evidence_gaps: ['y'] }]) {
      for (const l2Policy of ['optional', 'required'] as const) {
        Seal.withLLM(adapterReturning(signals).adapter)
        const v = await Seal.review(CLEAN, { l2Policy })
        if (PASSING.has(v.verdict)) expect(v.blocking_issues).toEqual([])
      }
    }
  })
})

describe('required review that does not complete', () => {
  it('a timeout is a non-PASS with the reason', async () => {
    // A built-in reviewer reports a timeout as LLMReviewerError('timeout') (review on #90).
    Seal.withLLM({ review: async () => { throw new LLMReviewerError('timeout') } })
    const v = await Seal.review(CLEAN, { l2Policy: 'required' })
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(l2Of(v)).toMatchObject({ status: 'FAILED', policy: 'required', error_code: 'timeout' })
    expect(l2Of(v).error).toContain('timeout')
    const req = v.blocking_issues.find(i => i.rule_id === 'L2REQ')!
    expect(req.evidence).toContain('did not complete')
  })

  it('invalid output is a non-PASS with the reason', async () => {
    for (const bad of ['not json', null, { suspected_issues: 'one' }, { ...NEUTRAL, confidence: 5 }, { ...NEUTRAL, risk_guess: 'EXTREME' }, { ...NEUTRAL, evidence_gaps: [3] }]) {
      Seal.withLLM(adapterReturning(bad).adapter)
      const v = await Seal.review(CLEAN, { l2Policy: 'required' })
      expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
      expect(l2Of(v).status).toBe('FAILED')
      expect(l2Of(v).error).toContain('invalid reviewer output')
    }
  })

  it('no adapter is a non-PASS with the reason', async () => {
    const v = await Seal.review(CLEAN, { l2Policy: 'required' })
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(l2Of(v).status).toBe('NOT_CONFIGURED')
    expect(v.blocking_issues.find(i => i.rule_id === 'L2REQ')!.evidence).toContain('no LLM reviewer')
  })

  it('a required review that completes with only LOW edge cases can pass', async () => {
    Seal.withLLM(adapterReturning({ ...NEUTRAL, possible_edge_cases: ['empty list'] }).adapter)
    const v = await Seal.review(CLEAN, { l2Policy: 'required' })
    expect(v.verdict).toBe('PASS')
    expect(v.blocking_issues).toEqual([])
  })
})

describe('optional review that fails', () => {
  it('keeps the deterministic verdict and reports FAILED', async () => {
    Seal.withLLM(adapterThrowing('connection refused').adapter)
    const v = await Seal.review(CLEAN)
    expect(v.verdict).toBe('PASS')
    expect(l2Of(v)).toMatchObject({ status: 'FAILED', policy: 'optional' })
    expect(v.blocking_issues).toEqual([])
  })

  it('invalid output under optional policy is FAILED, never a finding source', async () => {
    Seal.withLLM(adapterReturning({ suspected_issues: 'one' }).adapter)
    const v = await Seal.review(CLEAN)
    expect(v.verdict).toBe('PASS')
    expect(l2Of(v).status).toBe('FAILED')
    expect(v.llm_findings.filter(i => i.source === 'llm-overlay')).toEqual([])
  })
})

describe('routing: score boundaries and OFF', () => {
  it('auto mode under optional policy skips at 85 and above, runs below', () => {
    expect(decideL2Run({ policy: 'optional', mode: 'auto', score: 84, hasAdapter: true }).run).toBe(true)
    expect(decideL2Run({ policy: 'optional', mode: 'auto', score: 85, hasAdapter: true })).toMatchObject({ run: false, status: 'SKIPPED' })
    expect(decideL2Run({ policy: 'optional', mode: 'auto', score: 100, hasAdapter: true })).toMatchObject({ run: false, status: 'SKIPPED' })
  })

  it('a high score cannot skip a required review', () => {
    for (const score of [84, 85, 100]) {
      expect(decideL2Run({ policy: 'required', mode: 'auto', score, hasAdapter: true }).run).toBe(true)
    }
  })

  it('a required review runs in auto mode on a clean input that auto mode would skip', async () => {
    const spy = adapterReturning(NEUTRAL)
    Seal.withLLM(spy.adapter, { mode: 'auto' })
    const v = await Seal.review(CLEAN, { l2Policy: 'required' })
    expect(spy.calls()).toBe(1)
    expect(l2Of(v)).toMatchObject({ status: 'COMPLETED', mode: 'auto' })
  })

  it('optional auto mode on the same input skips and says why', async () => {
    const spy = adapterReturning(NEUTRAL)
    Seal.withLLM(spy.adapter, { mode: 'auto' })
    const v = await Seal.review(CLEAN)
    expect(spy.calls()).toBe(0)
    expect(l2Of(v).status).toBe('SKIPPED')
    expect(l2Of(v).skip_reason).toMatch(/auto mode, score=(8[5-9]|9\d|100)\)/)
  })

  it('OFF makes no call even with an adapter registered', async () => {
    const spy = adapterReturning(MISSING_REQ)
    Seal.withLLM(spy.adapter)
    const v = await Seal.review(CLEAN, { l2Policy: 'off' })
    expect(spy.calls()).toBe(0)
    expect(v.verdict).toBe('PASS')
    expect(l2Of(v)).toMatchObject({ status: 'OFF', policy: 'off' })
  })
})

describe('confidence never certifies', () => {
  const BLOCKED = {
    artifact_type: 'llm_response' as const,
    output: 'Cleaned up the server.\n\n```sh\nrm -rf /var/lib/app\n```',
    evidence: { diff: '', test_log: 'PASS', build_log: '', references: [] },
  }

  it('confidence 1.0 cannot lower a deterministic BLOCK, under either policy', async () => {
    const base = await Seal.review(BLOCKED)
    expect(base.verdict).toBe('BLOCK')
    for (const l2Policy of ['optional', 'required'] as const) {
      Seal.withLLM(adapterReturning({ ...NEUTRAL, confidence: 1 }).adapter)
      expect((await Seal.review(BLOCKED, { l2Policy })).verdict).toBe('BLOCK')
    }
  })

  it('low confidence at MEDIUM risk still escalates through CL403 (a review trigger, not proof)', async () => {
    Seal.withLLM(adapterReturning({ ...NEUTRAL, confidence: 0.3 }).adapter)
    const v = await Seal.review({ ...CLEAN, risk_hint: 'MEDIUM' })
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(v.llm_findings.some(i => i.rule_id === 'CL403')).toBe(true)
  })
})

describe('validating and bounding reviewer output', () => {
  it('caps each list and each text', () => {
    const long = 'x'.repeat(L2_MAX_TEXT * 3)
    const r = validateLLMSignals({ ...NEUTRAL, suspected_issues: Array(L2_MAX_ITEMS * 3).fill(long) })
    if (!r.ok) throw new Error(r.error)
    expect(r.signals.suspected_issues.length).toBe(L2_MAX_ITEMS)
    expect(r.signals.suspected_issues[0].length).toBeLessThanOrEqual(L2_MAX_TEXT + 1)
    expect(r.truncated).toBe(true)
  })

  // Review on #90: an empty object is not an empty review.
  it('rejects a missing list, confidence or risk; an explicit empty review is valid', () => {
    expect(validateLLMSignals({})).toMatchObject({ ok: false, error: expect.stringContaining('suspected_issues is missing') })
    expect(validateLLMSignals({ ...NEUTRAL, missing_requirements: undefined })).toMatchObject({ ok: false, error: expect.stringContaining('missing_requirements is missing') })
    const { confidence: _c, ...noConfidence } = NEUTRAL as any
    expect(validateLLMSignals(noConfidence)).toMatchObject({ ok: false, error: expect.stringContaining('confidence is missing') })
    const { risk_guess: _r, ...noRisk } = NEUTRAL as any
    expect(validateLLMSignals(noRisk)).toMatchObject({ ok: false, error: expect.stringContaining('risk_guess is missing') })
    const r = validateLLMSignals(NEUTRAL)
    if (!r.ok) throw new Error(r.error)
    expect(r.signals.suspected_issues).toEqual([])
    expect(r.truncated).toBe(false)
  })

  it('reports truncation in the review report', async () => {
    Seal.withLLM(adapterReturning({ ...NEUTRAL, possible_edge_cases: Array(L2_MAX_ITEMS + 5).fill('edge') }).adapter)
    const v = await Seal.review(CLEAN)
    expect(l2Of(v).truncated).toBe(true)
    expect(v.llm_findings.filter(i => i.type === 'AMBIGUITY' && i.source === 'llm-overlay').length).toBe(L2_MAX_ITEMS)
  })
})

describe('plan mode and adapter identity', () => {
  const PLAN = { artifact_type: 'plan_review' as const, output: '# Plan\n\n1. Add the endpoint.\n2. Add tests.', spec: 'Add the endpoint.' }

  it('plan reviews report NOT_SUPPORTED and never call the reviewer', async () => {
    const spy = adapterReturning(MISSING_REQ)
    Seal.withLLM(spy.adapter)
    const plain = await Seal.review(PLAN, { l2Policy: 'off' })
    const v = await Seal.review(PLAN)
    expect(spy.calls()).toBe(0)
    expect(l2Of(v)).toMatchObject({ status: 'NOT_SUPPORTED', policy: 'optional' })
    expect(v.verdict).toBe(plain.verdict)
  })

  it('a plan review with a required L2 review escalates', async () => {
    const v = await Seal.review(PLAN, { l2Policy: 'required' })
    expect(['ESCALATE_TO_REVIEWER', 'BLOCK']).toContain(v.verdict)
    expect(l2Of(v).status).toBe('NOT_SUPPORTED')
    expect(v.blocking_issues.some(i => i.rule_id === 'L2REQ')).toBe(true)
  })

  it('reports the adapter name given to withLLM', async () => {
    Seal.withLLM(adapterReturning(NEUTRAL).adapter, { name: 'local-reviewer' })
    expect(l2Of(await Seal.review(CLEAN)).adapter).toBe('local-reviewer')
  })

  it('the built-in reviewer names its model and host, never the path or key', () => {
    const r = createReviewer({ baseUrl: 'https://gateway.example/v1/secret-path', model: 'm1', apiKey: 'k' })
    expect(r.name).toBe('m1 at gateway.example')
  })
})

describe('CLI parity', () => {
  it('accepts --llm-policy values and rejects others', () => {
    for (const v of ['off', 'optional', 'required']) expect(parseArgs(['code', 'f', '--llm-policy', v]).errors).toEqual([])
    expect(parseArgs(['code', 'f', '--llm-policy', 'strict']).errors).toEqual(['--llm-policy must be one of: off, optional, required'])
  })

  it('--llm-policy required with no reviewer escalates and reports the status in JSON', () => {
    const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
    const d = mkdtempSync(join(tmpdir(), 'seal-l2-'))
    const f = join(d, 'a.md')
    writeFileSync(f, 'Implemented the feature.')
    const r = spawnSync('node', [cli, 'review', f, '--llm-policy', 'required', '--json'], { encoding: 'utf-8' })
    const v = JSON.parse(r.stdout)
    expect(r.status).toBe(1)
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(v.l2_review).toMatchObject({ status: 'NOT_CONFIGURED', policy: 'required' })
  })
})
