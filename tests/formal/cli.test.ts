import { describe, expect, it } from 'bun:test'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { runFormalCommand } from '../../src/formal/index.js'
import { sha256Json } from '../../src/execution/index.js'

const fx = (n: string) => join(import.meta.dir, 'fixtures', `${n}.json`)
const dir = mkdtempSync(join(tmpdir(), 'seal-formal-'))
const policyPath = join(dir, 'policy.json')
writeFileSync(policyPath, JSON.stringify({
  required: [{ property_id: 'withdraw-never-negative', contract_id: 'account-withdraw', contract_sha256: 'c'.repeat(64), requires: 'source_proof' }],
  source_sha256: 'a'.repeat(64),
}))

const attestPath = join(dir, 'attestations.json')
writeFileSync(attestPath, JSON.stringify([{
  property_id: 'withdraw-never-negative', contract_sha256: 'c'.repeat(64), target_sha256: 'a'.repeat(64), certificate_sha256: 'd'.repeat(64),
  evidence_sha256: sha256Json(JSON.parse(readFileSync(fx('proven-checked'), 'utf8'))), checker: { name: 'openjml-check', version: '21-0.21' },
}]))
const replayPath = join(dir, 'replays.json')
writeFileSync(replayPath, JSON.stringify([{
  property_id: 'withdraw-never-negative', contract_sha256: 'c'.repeat(64), target_sha256: 'a'.repeat(64), counterexample_sha256: 'b'.repeat(64),
  evidence_sha256: sha256Json(JSON.parse(readFileSync(fx('counterexample-confirmed'), 'utf8'))), replayed: true,
}]))

function run(files: string[], flags: Record<string, string | boolean>) {
  const out: string[] = [], err: string[] = []
  const code = runFormalCommand(files, flags, { log: s => out.push(s), error: s => err.push(s) })
  return { code, out: out.join('\n'), err: err.join('\n') }
}

describe('seal formal', () => {
  it('exits 0 on a checked proof and prints what was proven', () => {
    const r = run([fx('proven-checked')], { policy: policyPath, 'checker-attestations': attestPath })
    expect(r.code).toBe(0)
    expect(r.out).toContain('Formal verification: PASS')
  })

  it('does not take a proof on the evidence\'s word without checker attestations', () => {
    const r = run([fx('proven-checked')], { policy: policyPath })
    expect(r.code).toBe(1)
    expect(r.out).toContain('no trusted checker verified the proof')
  })

  it('blocks on a counterexample a trusted replay confirmed, and escalates on one it did not', () => {
    const confirmed = run([fx('counterexample-confirmed')], { policy: policyPath, 'replay-attestations': replayPath })
    expect(confirmed.code).toBe(1)
    expect(confirmed.out).toContain('Formal verification: BLOCK')
    expect(run([fx('counterexample-confirmed')], { policy: policyPath }).out).toContain('Formal verification: ESCALATE_TO_REVIEWER')
    expect(run([fx('counterexample-confirmed')], { policy: policyPath, 'replay-attestations': true }).code).toBe(2)
  })

  it('exits 2 on unusable checker attestations', () => {
    writeFileSync(join(dir, 'bad-attest.json'), JSON.stringify([{ property_id: 'x' }]))
    expect(run([fx('proven-checked')], { policy: policyPath, 'checker-attestations': join(dir, 'bad-attest.json') }).code).toBe(2)
    expect(run([fx('proven-checked')], { policy: policyPath, 'checker-attestations': true }).code).toBe(2)
  })

  it('exits 1 when a property is not proven or refuted', () => {
    expect(run([fx('timeout')], { policy: policyPath }).code).toBe(1)
    expect(run([fx('counterexample-confirmed')], { policy: policyPath }).code).toBe(1)
  })

  it('prints the JSON report with --json', () => {
    const r = run([fx('api-test')], { policy: policyPath, json: true })
    expect(JSON.parse(r.out).tested_only).toHaveLength(1)
  })

  it('exits 2 when the policy or evidence cannot be used', () => {
    expect(run([fx('proven-checked')], {}).code).toBe(2)
    expect(run([], { policy: policyPath }).code).toBe(2)
    expect(run([join(dir, 'missing.json')], { policy: policyPath }).err).toContain('not found')
    writeFileSync(join(dir, 'bad.json'), '{')
    expect(run([join(dir, 'bad.json')], { policy: policyPath }).code).toBe(2)
  })
})
