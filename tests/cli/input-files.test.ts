// Issue #36: a missing --spec or --locked-criteria file, or criteria JSON that
// is not an array, was silently ignored, so the review ran without it.
import { it, expect } from 'bun:test'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'

const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
const run = (...args: string[]) => spawnSync('node', [cli, ...args], { encoding: 'utf-8', env: { ...process.env, SEAL_LLM_BASE_URL: '', SEAL_LLM_MODEL: '', SEAL_LLM_KEY_ENV: '' } })

function dir(): string {
  return mkdtempSync(join(tmpdir(), 'seal-inputs-'))
}
function file(d: string, name: string, text: string): string {
  const f = join(d, name)
  writeFileSync(f, text)
  return f
}

it('a missing --spec file stops with exit 2 and reviews nothing', () => {
  const d = dir()
  const a = file(d, 'a.md', 'hello')
  const r = run('code', a, '--spec', join(d, 'missing.md'))
  expect([r.status, r.stderr.includes('--spec'), r.stderr.includes('file not found'), r.stdout.includes('Verdict')]).toEqual([2, true, true, false])
})

it('a missing --locked-criteria file stops with exit 2 and reviews nothing', () => {
  const d = dir()
  const a = file(d, 'plan.md', '# Plan\n')
  const r = run('plan', a, '--locked-criteria', join(d, 'missing.json'))
  expect([r.status, r.stderr.includes('--locked-criteria'), r.stderr.includes('file not found'), r.stdout.includes('Verdict')]).toEqual([2, true, true, false])
})

it('criteria JSON that is not an array stops with exit 2', () => {
  const d = dir()
  const a = file(d, 'plan.md', '# Plan\n')
  const c = file(d, 'c.json', '{"id":"AC-1","text":"x"}')
  const r = run('plan', a, '--locked-criteria', c)
  expect([r.status, r.stderr.includes('array'), r.stdout.includes('Verdict')]).toEqual([2, true, false])
})

it('malformed criteria JSON stops with exit 2, not the verdict exit code 1', () => {
  const d = dir()
  const a = file(d, 'plan.md', '# Plan\n')
  const c = file(d, 'c.json', '[{"id": ')
  const r = run('plan', a, '--locked-criteria', c)
  expect([r.status, r.stderr.includes('--locked-criteria'), r.stdout.includes('Verdict')]).toEqual([2, true, false])
})

it('existing files still review, and an empty criteria array still runs the plan review', () => {
  const d = dir()
  const a = file(d, 'a.md', 'hello')
  const s = file(d, 'spec.md', '- says hello\n')
  const r1 = run('code', a, '--spec', s, '--json')
  expect(r1.status === 0 || r1.status === 1).toBe(true)
  expect(JSON.parse(r1.stdout).verdict).toBeDefined()
  const p = file(d, 'plan.md', '# Plan\n')
  const c = file(d, 'c.json', '[]')
  const r2 = run('plan', p, '--locked-criteria', c, '--json')
  expect(r2.status === 0 || r2.status === 1).toBe(true)
  expect(JSON.stringify(JSON.parse(r2.stdout))).toContain('PR002')
})
