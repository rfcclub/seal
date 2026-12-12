import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'

// Issue #60: an added comment-only line must not set RK-HIGH, the same as a removed comment-only
// line does not set RK-HIGH-REMOVED. Whether a line is a comment comes from the file's language;
// a file Seal does not know is read as code (fail closed).

function diffOf(file: string, added: string[], context: string[] = ['const a = 1']): string {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -1,${context.length} +1,${context.length + added.length} @@`,
    ...context.map(c => ' ' + c),
    ...added.map(a => '+' + a),
  ].join('\n')
}

const classify = (diff: string, output = 'change: reword a comment') =>
  RiskClassifier.classify({ output, diff, risk_hint: null })

const high = (diff: string, output?: string) => classify(diff, output).matched_rules.includes('RK-HIGH')

describe('issue #60 repro', () => {
  const d = (sign: string) =>
    'diff --git a/src/x.ts b/src/x.ts\n--- a/src/x.ts\n+++ b/src/x.ts\n@@ -1,2 +1,2 @@\n const a = 1\n' +
    sign + '// This module classifies words; it has nothing to do with auth.\n'
  const r = (sign: string) => Seal.review({
    artifact_type: 'code_diff',
    output: 'Refactor: reword a comment in src/x.ts.',
    evidence: { diff: d(sign), test_log: '$ bun test\n 12 pass\n 0 fail', build_log: '', references: [] },
    risk_hint: null,
    context: { scope_files: ['src/x.ts'] },
  })

  test('an added comment-only line no longer escalates (same as a removed one)', async () => {
    const added = await r('+')
    const removed = await r('-')
    const tw205 = (v: typeof added) => v.blocking_issues.concat(v.warnings ?? []).find(i => i.rule_id === 'TW205')
    expect(tw205(added)).toBeUndefined()
    expect(added.verdict).toBe(removed.verdict)
    expect(added.risk_level).toBe(removed.risk_level)
  })
})

describe('added comment-only lines do not set RK-HIGH', () => {
  test('a line comment in a TypeScript file', () => {
    expect(high(diffOf('src/x.ts', ['// only an admin may call this']))).toBe(false)
  })

  test('a doc comment block, continuation lines included (#31, #33)', () => {
    expect(high(diffOf('src/x.ts', ['/**', ' * Describes the auth rule: which lines set it.', ' */', 'export const x = 1']))).toBe(false)
  })

  test('a continuation line whose block opened in a context row', () => {
    expect(high(diffOf('src/x.ts', [' * The admin check lives elsewhere.'], ['const a = 1', '/**', ' * Helpers.']))).toBe(false)
  })

  test('a comment in a test file (#28)', () => {
    expect(high(diffOf('tests/a.test.ts', ['// An added auth line makes the review HIGH risk, so CL402 can fire.']))).toBe(false)
  })

  test('hash comments in Python and YAML, a dash comment in SQL', () => {
    expect(high(diffOf('tools/a.py', ['# only admin users reach this']))).toBe(false)
    expect(high(diffOf('ci/a.yml', ['# needs the admin token']))).toBe(false)
    expect(high(diffOf('db/a.sql', ['-- grant admin later']))).toBe(false)
  })

  test('a comment inside a diff carried by output after a description', () => {
    const output = 'Reword a comment.\n\n' + diffOf('src/x.ts', ['// nothing to do with auth'])
    expect(high('', output)).toBe(false)
  })
})

describe('code lines still set RK-HIGH', () => {
  test('an added auth code line', () => {
    expect(high(diffOf('src/x.ts', ['if (!user.admin) throw new Error("no")']))).toBe(true)
  })

  test('a comment next to real auth code still flags the code line', () => {
    const r = classify(diffOf('src/x.ts', ['// check the admin flag', 'if (!user.admin) deny()']))
    expect(r.matched_rules).toContain('RK-HIGH')
    expect(r.high_matches.map(m => m.line)).toEqual([3])
  })

  test('code after a closed block comment, and a trailing comment after code', () => {
    expect(high(diffOf('src/x.ts', ['/* note */ admin.grant()']))).toBe(true)
    expect(high(diffOf('src/x.ts', ['grant(user) // admin']))).toBe(true)
  })

  test('a "*" line with no open block above it is code (a generator method)', () => {
    expect(high(diffOf('src/x.ts', ['  *admin() {'], ['class A {']))).toBe(true)
    expect(high(diffOf('src/x.ts', [' * admin'], ['const a = 1']))).toBe(true)
  })

  test('"#" is code in TypeScript (a private field) and "//" is code in Python', () => {
    expect(high(diffOf('src/x.ts', ['  #admin = true'], ['class A {']))).toBe(true)
    expect(high(diffOf('tools/a.py', ['// admin']))).toBe(true)
  })

  test('a shebang line runs, so it is not a comment', () => {
    expect(high(diffOf('bin/run.sh', ['#!/usr/bin/sudo /bin/sh'], ['']))).toBe(true)
  })

  test('a file whose language Seal does not know is read as code (fail closed)', () => {
    expect(high(diffOf('src/x.unknownext', ['// admin']))).toBe(true)
    expect(high(diffOf('Makefile', ['# admin']))).toBe(true)
  })

  test('a line comment marker inside a block that never opened in the hunk does not hide a later "*" line', () => {
    expect(high(diffOf('src/x.ts', ['// see /* below', ' * admin()']))).toBe(true)
  })
})

describe('decision: a string literal in a test file still sets RK-HIGH (#56)', () => {
  // A test can run what a string holds (exec('sudo …'), a request with an admin token), and #32 keeps
  // test files under the risk rules because test code runs in CI. A pure data fixture is for the
  // adjudicator's "fixture" dismissal, which a reviewer can see and an operator must opt into.
  test("#56's line keeps the review HIGH risk", () => {
    const r = classify(diffOf('tests/risk.test.ts', ["expect(classify('Added an admin check.', null, true).risk_level).toBe('HIGH')"]))
    expect(r.matched_rules).toContain('RK-HIGH')
    expect(r.risk_level).toBe('HIGH')
  })
})
