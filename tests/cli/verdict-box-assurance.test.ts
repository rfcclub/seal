// Issue #22: the verdict box says what the verdict rests on.
import { it, expect } from 'bun:test'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'

const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
const run = (...args: string[]) => spawnSync('node', [cli, ...args], { encoding: 'utf-8', env: { ...process.env, SEAL_LLM_BASE_URL: '', SEAL_LLM_MODEL: '', SEAL_LLM_KEY_ENV: '' } })
const plain = (s: string) => s.replace(/\x1b\[[0-9;]*m/g, '')

function sample(): string {
  const dir = mkdtempSync(join(tmpdir(), 'seal-assurance-'))
  const f = join(dir, 'a.md')
  writeFileSync(f, 'hello')
  return f
}

it('verdict box: a review with no reviewer and no trusted evidence says the semantic review did not run', () => {
  const out = plain(run('code', sample()).stdout)
  expect(out).toContain('Assurance: no mandatory inventory · L2 not run')
})

it('json output carries the assurance report', () => {
  const v = JSON.parse(run('code', sample(), '--json').stdout)
  expect(v.assurance.schema_version).toBe('1')
  expect(v.assurance.coverage.inventory).toBe('UNKNOWN')
  expect(v.assurance.entries.find((e: { check: string }) => e.check === 'semantic-review').status).toBe('NOT_RUN')
})
