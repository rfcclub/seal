// Issue #38: --risk accepted upper case only (the help shows lower case), and a
// bad --risk or --artifact-type value exited 1 like a failing verdict.
import { describe, it, expect } from 'bun:test'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { parseArgs } from '../../src/cli.ts'

const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
const run = (...args: string[]) => spawnSync('node', [cli, ...args], { encoding: 'utf-8', env: { ...process.env, SEAL_LLM_BASE_URL: '', SEAL_LLM_MODEL: '', SEAL_LLM_KEY_ENV: '' } })

function sample(): string {
  const d = mkdtempSync(join(tmpdir(), 'seal-flags-'))
  const f = join(d, 'a.md')
  writeFileSync(f, 'hello')
  return f
}

describe('parseArgs: --risk and --artifact-type values', () => {
  it('accepts --risk in any case and upper-cases it', () => {
    for (const v of ['high', 'HIGH', 'High']) {
      const { parsed, errors } = parseArgs(['code', 'f', '--risk', v])
      expect([v, parsed.risk, errors]).toEqual([v, 'HIGH', []])
    }
  })

  it('reports an unknown --risk value', () => {
    const { errors } = parseArgs(['code', 'f', '--risk', 'severe'])
    expect(errors).toEqual(['--risk must be one of: low, medium, high, critical'])
  })

  it('reports an unknown --artifact-type value and keeps valid ones', () => {
    expect(parseArgs(['review', 'f', '--artifact-type', 'essay']).errors).toEqual([
      '--artifact-type must be one of: llm_response, code_diff, test_plan, design, migration, plan_review',
    ])
    expect(parseArgs(['review', 'f', '--artifact-type', 'design']).errors).toEqual([])
  })
})

describe('CLI: flag values', () => {
  it('--risk high reviews with risk HIGH', () => {
    const r = run('code', sample(), '--risk', 'high', '--json')
    expect(JSON.parse(r.stdout).risk_level).toBe('HIGH')
  })

  it('an unknown --risk or --artifact-type value exits 2 and reviews nothing', () => {
    for (const args of [['code', sample(), '--risk', 'severe'], ['review', sample(), '--artifact-type', 'essay']]) {
      const r = run(...args)
      expect([args.slice(2).join(' '), r.status, r.stderr.includes('must be one of'), r.stdout.includes('Verdict')])
        .toEqual([args.slice(2).join(' '), 2, true, false])
    }
  })
})
