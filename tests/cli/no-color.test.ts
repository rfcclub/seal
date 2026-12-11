// Issue #39: the human-readable output ignored NO_COLOR (https://no-color.org).
import { it, expect } from 'bun:test'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { mkdtempSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'

const cli = fileURLToPath(new URL('../../dist/cli.js', import.meta.url))
const ESC = '\x1b['

function run(noColor: string | undefined, ...args: string[]) {
  const env: Record<string, string | undefined> = { ...process.env, SEAL_LLM_BASE_URL: '', SEAL_LLM_MODEL: '', SEAL_LLM_KEY_ENV: '' }
  if (noColor === undefined) delete env.NO_COLOR
  else env.NO_COLOR = noColor
  return spawnSync('node', [cli, ...args], { encoding: 'utf-8', env })
}
function sample(): string {
  const d = mkdtempSync(join(tmpdir(), 'seal-color-'))
  const f = join(d, 'a.md')
  writeFileSync(f, 'hello')
  return f
}

it('NO_COLOR set: verdict box and help have no escape codes', () => {
  const r = run('1', 'code', sample())
  expect(r.stdout).toContain('Verdict')
  expect(r.stdout.includes(ESC)).toBe(false)
  const h = run('1', '--help')
  expect(h.stdout).toContain('USAGE')
  expect(h.stdout.includes(ESC)).toBe(false)
})

it('NO_COLOR unset or empty: output keeps its colours', () => {
  for (const v of [undefined, '']) {
    const r = run(v, 'code', sample())
    expect([v, r.stdout.includes(ESC)]).toEqual([v, true])
  }
})
