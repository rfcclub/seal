// Issue #36: a --spec or --locked-criteria file that was named but could not be
// used was dropped, so the review ran without it and printed a normal verdict.
// Each case must stop with exit 2 and print nothing to stdout, in both output modes.
import { it, expect } from 'bun:test'
import { spawnSync } from 'child_process'
import { fileURLToPath } from 'url'
import { mkdirSync, mkdtempSync, writeFileSync } from 'fs'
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

/** Runs the command with and without --json; each must exit 2, print nothing to stdout, and name the flag and reason on stderr. */
function expectStopped(args: string[], flag: string, reason: string) {
  for (const extra of [[], ['--json']]) {
    const r = run(...args, ...extra)
    expect({ args: [...args.slice(2), ...extra].join(' '), status: r.status, stdout: r.stdout, flag: r.stderr.includes(flag), reason: r.stderr.includes(reason) })
      .toEqual({ args: [...args.slice(2), ...extra].join(' '), status: 2, stdout: '', flag: true, reason: true })
  }
}

it('a missing --spec file stops the run', () => {
  const d = dir()
  expectStopped(['code', file(d, 'a.md', 'hello'), '--spec', join(d, 'missing.md')], '--spec', 'file not found')
})

it('a missing --locked-criteria file stops the run', () => {
  const d = dir()
  expectStopped(['plan', file(d, 'plan.md', '# Plan\n'), '--locked-criteria', join(d, 'missing.json')], '--locked-criteria', 'file not found')
})

it('an explicitly empty --spec or --locked-criteria path stops the run', () => {
  const d = dir()
  expectStopped(['code', file(d, 'a.md', 'hello'), '--spec', ''], '--spec', 'needs a file path')
  expectStopped(['plan', file(d, 'plan.md', '# Plan\n'), '--locked-criteria', ''], '--locked-criteria', 'needs a file path')
})

it('a directory given as --spec or --locked-criteria stops the run as unreadable', () => {
  const d = dir()
  const sub = join(d, 'sub')
  mkdirSync(sub)
  expectStopped(['code', file(d, 'a.md', 'hello'), '--spec', sub], '--spec', 'cannot be read')
  expectStopped(['plan', file(d, 'plan.md', '# Plan\n'), '--locked-criteria', sub], '--locked-criteria', 'cannot be read')
})

it('criteria JSON that is not an array stops the run', () => {
  const d = dir()
  expectStopped(['plan', file(d, 'plan.md', '# Plan\n'), '--locked-criteria', file(d, 'c.json', '{"id":"AC-1","text":"x"}')], '--locked-criteria', 'JSON array')
})

it('malformed criteria JSON stops the run with exit 2, not the verdict exit code 1', () => {
  const d = dir()
  expectStopped(['plan', file(d, 'plan.md', '# Plan\n'), '--locked-criteria', file(d, 'c.json', '[{"id": ')], '--locked-criteria', 'not valid JSON')
})

it('omitted flags, existing files and an empty criteria array still review', () => {
  const d = dir()
  const a = file(d, 'a.md', 'hello')
  for (const args of [['code', a], ['code', a, '--spec', file(d, 'spec.md', '- says hello\n')]]) {
    const r = run(...args, '--json')
    expect([args.length, r.status === 0 || r.status === 1, typeof JSON.parse(r.stdout).verdict]).toEqual([args.length, true, 'string'])
  }
  const r2 = run('plan', file(d, 'plan.md', '# Plan\n'), '--locked-criteria', file(d, 'c.json', '[]'), '--json')
  expect(r2.status === 0 || r2.status === 1).toBe(true)
  expect(JSON.stringify(JSON.parse(r2.stdout))).toContain('PR002')
})
