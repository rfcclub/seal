// Issue #35: the verdict box printed "[undefined]" for issues without a rule id.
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
  const dir = mkdtempSync(join(tmpdir(), 'seal-ruleid-'))
  const f = join(dir, 'a.md')
  writeFileSync(f, 'hello')
  return f
}

it('verdict box: an issue without a rule id prints no [undefined]', () => {
  const r = run('code', sample())
  const out = plain(r.stdout)
  expect(out).toContain('L2 unreviewed')
  expect(out).not.toContain('undefined')
  expect(out).toContain('⚠ L2 unreviewed — semantic issues may exist')
})

it('verdict box: an issue with a rule id keeps its bracket', () => {
  const out = plain(run('code', sample()).stdout)
  expect(out).toContain('✗ [TW201] Implementation artifact has no test evidence')
})

it('json output leaves rule_id out of the L2 note, as before', () => {
  const r = run('code', sample(), '--json')
  const v = JSON.parse(r.stdout)
  const note = v.non_blocking_issues.find((i: { evidence: string }) => i.evidence.startsWith('L2 unreviewed'))
  expect(note).toBeDefined()
  expect('rule_id' in note).toBe(false)
})
