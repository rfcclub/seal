import { describe, expect, it } from 'bun:test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import {
  FORMAL_STATUSES, checkerVerifierFromAttestations, evaluateFormalEvidence, formatFormalSummary, parseFormalEvidence, replayVerifierFromAttestations,
  type CheckerAttestation, type CheckerBinding, type FormalPolicy, type ReplayAttestation, type ReplayBinding,
} from '../../src/formal/index.js'
import { sha256Json } from '../../src/execution/index.js'

const fixture = (name: string) => JSON.parse(readFileSync(join(import.meta.dir, 'fixtures', `${name}.json`), 'utf8'))
const H = (c: string) => c.repeat(64)

const policy: FormalPolicy = {
  required: [{ property_id: 'withdraw-never-negative', contract_id: 'account-withdraw', contract_sha256: H('c'), requires: 'source_proof' }],
  source_sha256: H('a'),
}

// What the host's trusted checker and replay steps recorded for exactly this evidence.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function attestations(evidence: any[], p: FormalPolicy) {
  const checks: CheckerAttestation[] = [], replays: ReplayAttestation[] = []
  for (const e of evidence) {
    for (const r of e?.results ?? []) {
      const req = p.required.find(x => x.property_id === r.property_id)
      if (!req) continue
      const base = {
        property_id: r.property_id, contract_sha256: req.contract_sha256, evidence_sha256: sha256Json(e),
        target_sha256: (e.evidence_kind === 'model_proof' ? p.model_sha256 : p.source_sha256) ?? H('0'),
      }
      if (r.checker?.certificate_sha256) checks.push({ ...base, certificate_sha256: r.checker.certificate_sha256, checker: { name: r.checker.name, version: r.checker.version } })
      if (r.counterexample?.sha256) replays.push({ ...base, counterexample_sha256: r.counterexample.sha256, replayed: true })
    }
  }
  return { verifyChecker: checkerVerifierFromAttestations(checks), verifyReplay: replayVerifierFromAttestations(replays) }
}
const attest = (target: string, evidence: unknown = fixture('proven-checked')) => ({
  property_id: 'withdraw-never-negative', contract_sha256: H('c'), target_sha256: target, certificate_sha256: H('d'),
  evidence_sha256: sha256Json(evidence), checker: { name: 'openjml-check', version: '21-0.21' },
})
const trusted = checkerVerifierFromAttestations([attest(H('a'))])

const one = (evidence: unknown[], p: FormalPolicy = policy) => evaluateFormalEvidence(evidence, p, attestations(evidence, p))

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
    expect(r.verdict).toBe('BLOCK')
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
    const verdictWith = (e: unknown) => evaluateFormalEvidence([e], policy, { verifyChecker: trusted }).properties[0].status
    expect(verdictWith(fixture('proven-checked'))).toBe('PROVEN_CHECKED')
    const otherCert = fixture('proven-checked'); otherCert.results[0].checker.certificate_sha256 = H('7')
    expect(verdictWith(otherCert)).toBe('CHECKER_UNVERIFIED')
    const noCert = fixture('proven-checked'); delete noCert.results[0].checker.certificate_sha256
    expect(verdictWith(noCert)).toBe('CHECKER_UNVERIFIED')
    const onlyModel = checkerVerifierFromAttestations([attest(H('9'))])
    expect(evaluateFormalEvidence([fixture('proven-checked')], policy, { verifyChecker: onlyModel }).verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('an attestation binds the exact evidence: the same certificate with other assumptions or prover settings is not confirmed', () => {
    const verdictWith = (e: unknown) => evaluateFormalEvidence([e], policy, { verifyChecker: trusted }).properties[0].status
    const fewer = fixture('proven-checked'); fewer.assumptions = []
    expect(verdictWith(fewer)).toBe('CHECKER_UNVERIFIED')
    const config = fixture('proven-checked'); config.prover.configuration_sha256 = H('8')
    expect(verdictWith(config)).toBe('CHECKER_UNVERIFIED')
  })

  it('rejects malformed attestations', () => {
    expect(() => checkerVerifierFromAttestations({} as never)).toThrow(TypeError)
    expect(() => checkerVerifierFromAttestations([{ ...attest(H('a')), certificate_sha256: 'x' }])).toThrow(TypeError)
    expect(() => checkerVerifierFromAttestations([{ ...attest(H('a')), checker: { name: 'c' } } as never])).toThrow(TypeError)
    const { evidence_sha256: _, ...unbound } = attest(H('a'))
    expect(() => checkerVerifierFromAttestations([unbound as never])).toThrow(TypeError)
    expect(() => replayVerifierFromAttestations([{ property_id: 'p' } as never])).toThrow(TypeError)
  })
})

describe('a gate that cannot read its input does not pass', () => {
  it('rejected evidence blocks, even beside a valid proof', () => {
    const good = fixture('proven-checked')
    const r = evaluateFormalEvidence([good, { schema: 'nope' }], policy, attestations([good], policy))
    expect(r.properties[0].outcome).toBe('proven')
    expect(r.verdict).toBe('BLOCK')
  })

  it('refuses a policy that requires nothing', () => {
    expect(() => evaluateFormalEvidence([], { ...policy, required: [] })).toThrow(TypeError)
  })
})

describe('a counterexample is confirmed by a trusted replay, not by the producer', () => {
  const cx = () => fixture('counterexample-confirmed')

  it('a reported counterexample with no trusted replay is not a confirmed refutation, and still stops a pass', () => {
    const r = evaluateFormalEvidence([cx()], policy)
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.properties[0]).toMatchObject({ outcome: 'not_proven', status: 'REPLAY_UNVERIFIED' })
    expect(r.properties[0].reasons).toContain('no trusted replay confirmed the counterexample')
    const good = fixture('proven-checked')
    const both = evaluateFormalEvidence([good, cx()], policy, attestations([good], policy))
    expect(both.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('the replay verifier is asked about the policy hashes, the artifact and the evidence digest', () => {
    const seen: ReplayBinding[] = []
    const e = cx()
    const r = evaluateFormalEvidence([e], policy, { verifyReplay: b => { seen.push(b); return { replayed: true } } })
    expect(r.verdict).toBe('BLOCK')
    expect(r.properties[0].outcome).toBe('refuted')
    expect(seen[0]).toMatchObject({
      property_id: 'withdraw-never-negative', contract_id: 'account-withdraw', contract_sha256: H('c'), target_sha256: H('a'),
      evidence_kind: 'source_proof', counterexample: { artifact_ref: 'cex/withdraw-negative.json', sha256: H('b') }, evidence_sha256: sha256Json(e),
    })
  })

  it('a replay verifier that refuses, throws or answers badly leaves the counterexample unverified', () => {
    for (const verifyReplay of [() => null, () => { throw new Error('down') }, () => ({ replayed: 'yes' }) as never]) {
      expect(evaluateFormalEvidence([cx()], policy, { verifyReplay }).properties[0].status).toBe('REPLAY_UNVERIFIED')
    }
  })

  it('replay attestations match only the exact property, contract, target, evidence and artifact', () => {
    const e = cx()
    const rec = { property_id: 'withdraw-never-negative', contract_sha256: H('c'), target_sha256: H('a'), evidence_sha256: sha256Json(e), counterexample_sha256: H('b'), replayed: true as const }
    expect(evaluateFormalEvidence([e], policy, { verifyReplay: replayVerifierFromAttestations([rec]) }).verdict).toBe('BLOCK')
    expect(evaluateFormalEvidence([e], policy, { verifyReplay: replayVerifierFromAttestations([{ ...rec, counterexample_sha256: H('6') }]) }).verdict).toBe('ESCALATE_TO_REVIEWER')
    const edited = cx(); edited.results[0].detail = 'something else'
    expect(evaluateFormalEvidence([edited], policy, { verifyReplay: replayVerifierFromAttestations([rec]) }).verdict).toBe('ESCALATE_TO_REVIEWER')
  })
})
