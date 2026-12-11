import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { changedText } from '../../src/detectors/diff-lines.ts'

// Issue #27: CL402 (hedging at HIGH risk) and the text trigger of AX503 (migration without
// rollback plan) matched their pattern against the whole output, so a unified diff carried in
// output contributed its unchanged context lines, removed lines and headers.

// A test log that satisfies TW205 (unauthorized) and TW202 (negative case).
const LOG = '14 pass 0 fail; unauthorized request rejected with 403; edge'

// An added auth line makes the review HIGH risk, so CL402 can fire.
function authDiff(contextLine: string, extra: string[] = []): string {
  return [
    'diff --git a/src/guard.ts b/src/guard.ts',
    '--- a/src/guard.ts',
    '+++ b/src/guard.ts',
    '@@ -1,3 +1,4 @@',
    ' ' + contextLine,
    '+const allow = auth.check(user)',
    ...extra,
    ' export { allow }',
    ' ',
  ].join('\n')
}

function plainDiff(contextLine: string, changed: [string, string] = ['const a = 1', 'const a = 2']): string {
  return [
    'diff --git a/src/util.ts b/src/util.ts',
    '--- a/src/util.ts',
    '+++ b/src/util.ts',
    '@@ -1,3 +1,3 @@',
    ' ' + contextLine,
    '-' + changed[0],
    '+' + changed[1],
    ' export { a }',
  ].join('\n')
}

async function review(output: string, diff: string, artifact_type: 'code_diff' | 'migration' = 'code_diff') {
  return Seal.review({
    artifact_type,
    output,
    evidence: { test_log: LOG, build_log: '', diff, references: [] },
    risk_hint: null,
  })
}

type Verdict = Awaited<ReturnType<typeof review>>
const all = (v: Verdict) => v.blocking_issues.concat(v.warnings ?? [])
const rule = (v: Verdict, id: string) => all(v).find(i => i.rule_id === id)

const MESSAGE = 'feat(guard): check the user before export\n\n'

describe('CL402 ignores diff context in output', () => {
  test('repro: a hedge only in an unchanged context line does not fire CL402', async () => {
    const diff = authDiff('// this seems ignored by older callers')
    const v = await review(MESSAGE + diff, diff)
    expect(v.risk_level).toBe('HIGH')
    expect(rule(v, 'CL402')).toBeUndefined()
  })

  test('control: the same hedge in an added line fires CL402', async () => {
    const diff = authDiff('// older callers', ['+// this seems ignored by older callers'])
    const v = await review(MESSAGE + diff, diff)
    expect(rule(v, 'CL402')).toBeDefined()
  })

  test('control: a hedge in the prose before the diff fires CL402', async () => {
    const diff = authDiff('// older callers')
    const v = await review('feat(guard): this should work for older callers\n\n' + diff, diff)
    expect(rule(v, 'CL402')).toBeDefined()
  })

  test('a hedge in a removed line does not fire CL402', async () => {
    const diff = authDiff('// older callers', ['-// this probably breaks older callers'])
      .replace('@@ -1,3 +1,4 @@', '@@ -1,4 +1,4 @@')
    const v = await review(MESSAGE + diff, diff)
    expect(rule(v, 'CL402')).toBeUndefined()
  })

  test('output that is not a unified diff (no hunk) is scanned whole', async () => {
    const out = 'diff --git a/src/guard.ts b/src/guard.ts\n const allow = auth.check(user) // seems fine'
    const v = await review(out, '')
    expect(rule(v, 'CL402')).toBeDefined()
  })
})

describe('AX503 ignores diff context in output', () => {
  test('repro: "migration" only in an unchanged context line does not fire AX503', async () => {
    const diff = plainDiff('const MEDIUM = /\\b(migration|rollback)\\b/i')
    const v = await review(MESSAGE + diff, diff)
    expect(rule(v, 'AX503')).toBeUndefined()
  })

  test('control: "migration" in an added line fires AX503', async () => {
    const diff = plainDiff('const a0 = 0', ['const a = 1', 'await runMigration("0042_add_users")  // migration'])
    const v = await review(MESSAGE + diff, diff)
    expect(rule(v, 'AX503')).toBeDefined()
  })

  test('control: "migration" in the prose fires AX503', async () => {
    const diff = plainDiff('const a0 = 0')
    const v = await review('This migration adds a column to users.\n\n' + diff, diff)
    expect(rule(v, 'AX503')).toBeDefined()
  })

  test('a removed migration line does not fire AX503', async () => {
    const diff = plainDiff('const a0 = 0', ['// old migration helper', 'const a = 2'])
    const v = await review(MESSAGE + diff, diff)
    expect(rule(v, 'AX503')).toBeUndefined()
  })

  test('artifact_type migration still fires AX503 with no migration word in the changed text', async () => {
    const diff = plainDiff('const a0 = 0')
    const v = await review(MESSAGE + diff, diff, 'migration')
    expect(rule(v, 'AX503')).toBeDefined()
  })
})

describe('changedText', () => {
  test('keeps prose and added lines, drops headers, context and removed lines', () => {
    const text = [
      'title line',
      '',
      'diff --git a/x.ts b/x.ts',
      'index 1111111..2222222 100644',
      '--- a/x.ts',
      '+++ b/x.ts',
      '@@ -1,3 +1,3 @@',
      ' context one',
      '-removed one',
      '+added one',
      ' context two',
      'trailing prose',
    ].join('\n')
    expect(changedText(text).split('\n')).toEqual(['title line', '', 'added one', 'trailing prose'])
  })

  test('an added line that starts with "++" is kept as an added line', () => {
    const text = ['--- a/x.c', '+++ b/x.c', '@@ -0,0 +1 @@', '++i;'].join('\n')
    expect(changedText(text)).toBe('+i;')
  })

  test('text with no hunk header is returned unchanged', () => {
    const text = 'diff --git a/x b/x\n seems like context'
    expect(changedText(text)).toBe(text)
  })
})
