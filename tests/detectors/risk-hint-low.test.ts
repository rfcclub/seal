/**
 * Issue #47: a LOW risk hint is honoured when no risk pattern matched. Matched patterns still win,
 * HIGH and CRITICAL hints still only raise the level, and with no hint the default stays MEDIUM.
 */
import { describe, it, expect } from 'bun:test'
import { spawnSync } from 'child_process'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { fileURLToPath } from 'url'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'
import { Seal } from '../../src/index.ts'
import type { RiskLevel } from '../../src/types.ts'

function classify(output: string, risk_hint: RiskLevel | null, diff = '') {
  return RiskClassifier.classify({ output, diff, risk_hint })
}

describe('Issue #47: risk_hint LOW', () => {
  it('LOW hint with no risk words gives LOW and no deduction', () => {
    const r = classify('Renamed a variable in the README example.', 'LOW')
    expect(r.risk_level).toBe('LOW')
    expect(r.trust_deduction).toBe(0)
  })

  it('no hint keeps the MEDIUM default', () => {
    expect(classify('Renamed a variable in the README example.', null).risk_level).toBe('MEDIUM')
  })

  it('MEDIUM words win over a LOW hint', () => {
    const r = classify('Rotated the session token.', 'LOW')
    expect(r.risk_level).toBe('MEDIUM')
    expect(r.matched_rules).toEqual(['RK-MEDIUM'])
  })

  it('HIGH words win over a LOW hint', () => {
    expect(classify('Added an admin check.', 'LOW').risk_level).toBe('HIGH')
  })

  it('CRITICAL words win over a LOW hint', () => {
    expect(classify('Ran DROP TABLE on staging.', 'LOW').risk_level).toBe('CRITICAL')
  })

  it('a HIGH hint still raises the level', () => {
    expect(classify('Renamed a variable.', 'HIGH').risk_level).toBe('HIGH')
  })

  it('Seal.review reports LOW for a LOW hint on plain text', async () => {
    const v = await Seal.review({ artifact_type: 'llm_response', output: 'Renamed a variable.', risk_hint: 'LOW' })
    expect(v.risk_level).toBe('LOW')
  })

  it('seal --risk low prints Risk: LOW', () => {
    const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
    const dir = mkdtempSync(join(tmpdir(), 'seal-47-'))
    const file = join(dir, 'a.md')
    writeFileSync(file, 'Renamed a variable.')
    const r = spawnSync('node', [cli, '--json', '--risk', 'low', 'code', file], { encoding: 'utf-8' })
    expect(JSON.parse(r.stdout).risk_level).toBe('LOW')
  })
})
