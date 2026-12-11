import { describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  FORMAL_STATUSES, checkerVerifierFromAttestations, evaluateFormalEvidence, formatFormalSummary, parseFormalEvidence,
  type CheckerBinding, type FormalPolicy,
} from '../../src/formal/index.js'

const fixture = (name: string) => JSON.parse(readFileSync(join(import.meta.dir, 'fixtures', `${name}.json`), 'utf8'))
const H = (c: string) => c.repeat(64)

const policy: FormalPolicy = {
  required: [{ property_id: 'withdraw-never-negative', contract_id: 'account-withdraw', contract_sha256: H('c'), requires: 'source_proof' }],
  source_sha256: H('a'),
}

// What the trusted checker step in CI recorded for the fixtures' proofs.
const attest = (target: string) => ({
  property_id: 'withdraw-never-negative', contract_sha256: H('c'), target_sha256: target, certificate_sha256: H('d'),
  checker: { name: 'openjml-check', version: '21-0.21' },
})
const trusted = checkerVerifierFromAttestations([attest(H('a')), attest(H('9'))])

const one = (evidence: unknown[], p: FormalPolicy = policy) => evaluateFormalEvidence(evidence, p, { verifyChecker: trusted })

describe('formal verification evidence', () => {
  it('every fixture parses against the schema', () => {
    for (const name of ['proven-checked', 'counterexample-confirmed', 'unknown', 'timeout', 'unsupported', 'tool-error', 'invalid-evidence', 'model-proof', 'api-test']) {
      expect('evidence' in parseFormalEvidence(fixture(name))).toBe(true)
    }
    expect(FORMAL_STATUSES).toHaveLength(7)
  })

  it('a checked proof for the same contract and source passes', () => {
    const r = one([fixture('proven-checked')])
    expect(r.verdict).toBe('PASS')
    expect(r.properties[0]).toMatchObject({ outcome: 'proven', status: 'PROVEN_CHECKED', evidence_kind: 'source_proof', prover: 'OpenJML 21-0.21' })
  })

  it('truth table: only PROVEN_CHECKED passes; a counterexample or invalid evidence blocks; the rest is not proven', () => {
    const table: Record<string, string> = {
      'proven-checked': 'PASS',
      'counterexample-confirmed': 'BLOCK',
      'invalid-evidence': 'BLOCK',
      'unknown': 'ESCALATE_TO_REVIEWER',
      'timeout': 'ESCALATE_TO_REVIEWER',
      'unsupported': 'ESCALATE_TO_REVIEWER',
      'tool-error': 'ESCALATE_TO_REVIEWER',
    }
    for (const [name, verdict] of Object.entries(table)) expect([name, one([fixture(name)]).verdict]).toEqual([name, verdict])
    expect(one([]).verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(one([]).properties[0].status).toBe('MISSING')
  })

  it('a missing prover is not a failure and never a pass', () => {
    const r = one([])
    expect(r.verdict).not.toBe('PASS')
    expect(r.properties[0].reasons).toEqual(['no evidence for this property'])
  })

  it('a proof of different source or a different contract is invalid, not proof', () => {
    const stale = fixture('proven-checked'); stale.target.sha256 = H('0')
    const r = one([stale])
    expect(r.verdict).toBe('BLOCK')
    expect(r.properties[0].status).toBe('INVALID_EVIDENCE')
    expect(r.properties[0].reasons).toContain('source hash does not match the revision under review')
    const other = fixture('proven-checked'); other.contract.sha256 = H('1')
    expect(one([other]).properties[0].reasons).toContain('contract hash does not match the contract under review')
  })

  it('a proof no checker accepted does not count', () => {
    const unchecked = fixture('proven-checked'); unchecked.results[0].checker.accepted = false
    expect(one([unchecked]).verdict).toBe('BLOCK')
    const none = fixture('proven-checked'); delete none.results[0].checker
    expect(one([none]).properties[0].reasons).toContain('no independent checker accepted the proof')
  })

  it('forged or incomplete evidence is rejected whole', () => {
    const forged = fixture('proven-checked'); forged.schema = 'seal.formal-evidence/0'
    const incomplete = fixture('proven-checked'); delete incomplete.prover
    const outOfScope = fixture('proven-checked'); outOfScope.scope.properties = ['something-else']
    const r = one([forged, incomplete, outOfScope])
    expect(r.rejected_evidence.map(x => x.index)).toEqual([0, 1, 2])
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('a counterexample that was not replayed is invalid evidence', () => {
    const cx = fixture('counterexample-confirmed'); cx.results[0].counterexample.replayed = false
    expect(one([cx]).properties[0].status).toBe('INVALID_EVIDENCE')
  })

  it('a model proof never stands in for a source proof', () => {
    const p = { ...policy, model_sha256: H('9') }
    const r = one([fixture('model-proof')], p)
    expect(r.verdict).toBe('BLOCK')
    expect(r.properties[0].reasons).toContain('a model proof does not verify the implementation; this property requires a source proof')
    const modelOk = one([fixture('model-proof')], { ...p, required: [{ ...p.required[0], requires: 'model_proof' }] })
    expect(modelOk.verdict).toBe('PASS')
    expect(modelOk.properties[0].implementation_gap).toContain('refinement is unchecked')
    expect(formatFormalSummary(modelOk)).toContain('proven for the model only, not the implementation')
  })

  it('a model proof without a stated implementation gap is refused', () => {
    const m = fixture('model-proof'); delete m.trust_boundary
    expect(parseFormalEvidence(m)).toEqual({ error: 'a model proof must state its implementation gap' })
  })

  it('an API test is tested, never proven', () => {
    const r = one([fixture('api-test')])
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.tested_only).toEqual([{ property_id: 'withdraw-never-negative', evidence_kind: 'api_test', status: 'PROVEN_CHECKED' }])
    expect(formatFormalSummary(r)).toContain('Tested, not proven:')
  })

  it('a refutation from one run outranks a proof from another, and invalid evidence is not hidden', () => {
    expect(one([fixture('proven-checked'), fixture('counterexample-confirmed')]).verdict).toBe('BLOCK')
    expect(one([fixture('counterexample-confirmed'), fixture('proven-checked')]).verdict).toBe('BLOCK')
    expect(one([fixture('proven-checked'), fixture('invalid-evidence')]).verdict).toBe('BLOCK')
  })

  it('the report is deterministic and keeps counterexamples for replay', () => {
    const a = one([fixture('counterexample-confirmed')])
    const b = one([fixture('counterexample-confirmed')])
    expect(a.report_sha256).toBe(b.report_sha256)
    expect(a.artifacts).toEqual([{ ref: 'cex/withdraw-negative.json', sha256: H('b') }])
    expect(a.evidence_sha256).toHaveLength(1)
  })

  it('the summary says what was proven and under which assumptions', () => {
    const text = formatFormalSummary(one([fixture('proven-checked')]))
    expect(text).toContain('withdraw-never-negative: PROVEN')
    expect(text).toContain('proven for this source revision')
    expect(text).toContain('assuming: integer arithmetic is unbounded')
  })

  it('rejects a malformed policy', () => {
    expect(() => evaluateFormalEvidence([], { ...policy, source_sha256: 'abc' })).toThrow(TypeError)
    expect(() => evaluateFormalEvidence([], { ...policy, required: [policy.required[0], policy.required[0]] })).toThrow(TypeError)
  })
})

describe('checker acceptance comes from a trusted verifier, not the evidence', () => {
  it('without a verifier a claimed proof is not proven', () => {
    const r = evaluateFormalEvidence([fixture('proven-checked')], policy)
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.properties[0]).toMatchObject({ outcome: 'not_proven', status: 'CHECKER_UNVERIFIED' })
    expect(r.properties[0].reasons).toContain('no trusted checker verified the proof')
  })

  it('the verifier is asked about the policy hashes, the certificate and the evidence digest', () => {
    const seen: CheckerBinding[] = []
    const r = evaluateFormalEvidence([fixture('proven-checked')], policy, {
      verifyChecker: b => { seen.push(b); return { name: 'openjml-check', version: '21-0.21' } },
    })
    expect(r.verdict).toBe('PASS')
    expect(r.properties[0].checker).toEqual({ name: 'openjml-check', version: '21-0.21' })
    expect(seen).toHaveLength(1)
    expect(seen[0]).toMatchObject({
      property_id: 'withdraw-never-negative', contract_id: 'account-withdraw', contract_sha256: H('c'), target_sha256: H('a'),
      evidence_kind: 'source_proof', certificate_sha256: H('d'),
      prover: { name: 'OpenJML', version: '21-0.21', configuration_sha256: H('e') },
      claim: { name: 'openjml-check', version: '21-0.21' },
    })
    expect(seen[0].evidence_sha256).toBe(r.evidence_sha256[0])
  })

  it('a verifier that refuses, throws or answers badly leaves the proof unverified', () => {
    for (const verifyChecker of [() => null, () => undefined, () => { throw new Error('down') }, () => ({ name: '' }) as never, () => 'yes' as never]) {
      const r = evaluateFormalEvidence([fixture('proven-checked')], policy, { verifyChecker })
      expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
      expect(r.properties[0].status).toBe('CHECKER_UNVERIFIED')
    }
  })

  it('a verifier naming another checker than the evidence claims makes the evidence invalid', () => {
    const r = evaluateFormalEvidence([fixture('proven-checked')], policy, { verifyChecker: () => ({ name: 'other-check', version: '1' }) })
    expect(r.verdict).toBe('BLOCK')
    expect(r.properties[0].status).toBe('INVALID_EVIDENCE')
    expect(r.properties[0].reasons).toContain('the trusted verifier names a different checker than the evidence claims')
  })

  it('the verifier is not asked about evidence that already fails the policy', () => {
    let calls = 0
    const stale = fixture('proven-checked'); stale.target.sha256 = H('0')
    const r = evaluateFormalEvidence([stale], policy, { verifyChecker: () => { calls++; return { name: 'openjml-check', version: '21-0.21' } } })
    expect(r.properties[0].status).toBe('INVALID_EVIDENCE')
    expect(calls).toBe(0)
  })

  it('attestations match only the exact property, contract, target and certificate', () => {
    const otherCert = fixture('proven-checked'); otherCert.results[0].checker.certificate_sha256 = H('7')
    expect(one([otherCert]).properties[0].status).toBe('CHECKER_UNVERIFIED')
    const noCert = fixture('proven-checked'); delete noCert.results[0].checker.certificate_sha256
    expect(one([noCert]).properties[0].status).toBe('CHECKER_UNVERIFIED')
    const onlyModel = checkerVerifierFromAttestations([attest(H('9'))])
    expect(evaluateFormalEvidence([fixture('proven-checked')], policy, { verifyChecker: onlyModel }).verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('rejects malformed attestations', () => {
    expect(() => checkerVerifierFromAttestations({} as never)).toThrow(TypeError)
    expect(() => checkerVerifierFromAttestations([{ ...attest(H('a')), certificate_sha256: 'x' }])).toThrow(TypeError)
    expect(() => checkerVerifierFromAttestations([{ ...attest(H('a')), checker: { name: 'c' } } as never])).toThrow(TypeError)
  })
})
