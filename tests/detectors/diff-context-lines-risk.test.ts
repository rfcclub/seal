import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'

// Issue #30: after #12, #19 and #27, three places still read the unchanged context lines of a
// unified diff as part of the change: the AX502 trigger, the CRITICAL and MEDIUM risk patterns,
// and the auth flag (RK-HIGH, so TW205) when output carries a diff after a description.

/** A one-file diff with one context line, one removed line and one added line. */
function diff(file: string, contextLine: string, removed = 'const a = 1', added = 'const a = 2'): string {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    '@@ -1,3 +1,3 @@',
    ' ' + contextLine,
    '-' + removed,
    '+' + added,
    ' export { a }',
  ].join('\n')
}

const MESSAGE = 'fix(util): start the counter at two\n\n'

function classify(output: string, d = '', scope_files?: string[]) {
  return RiskClassifier.classify({ output, diff: d, risk_hint: null, scope_files })
}

// A log that satisfies TW205 (unauthorized) and TW202 (negative case).
const AUTH_LOG = '14 pass 0 fail; unauthorized request rejected with 403; edge'
// A log that does not, so TW205 fires whenever the auth flag is set.
const PLAIN_LOG = '14 pass 0 fail edge'

async function review(output: string, d: string, test_log = AUTH_LOG, context?: Record<string, unknown>) {
  return Seal.review({
    artifact_type: 'code_diff',
    output,
    evidence: { test_log, build_log: '', diff: d, references: [] },
    risk_hint: null,
    context,
  })
}

type Verdict = Awaited<ReturnType<typeof review>>
const all = (v: Verdict) => v.blocking_issues.concat(v.warnings ?? [])
const rule = (v: Verdict, id: string) => all(v).find(i => i.rule_id === id)

describe('RK-CRITICAL ignores unchanged diff context', () => {
  test('repro: "payment" only in a context line of evidence.diff is not CRITICAL', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// shared with the payment page'))
    expect(r.matched_rules).not.toContain('RK-CRITICAL')
    expect(r.risk_level).not.toBe('CRITICAL')
  })

  test('repro: "rm -rf" only in a context line of a diff carried in output is not CRITICAL', () => {
    const d = diff('docs/rules.md', '| AX501 | DROP TABLE or rm -rf without confirmation |')
    const r = classify(MESSAGE + d)
    expect(r.matched_rules).not.toContain('RK-CRITICAL')
  })

  test('control: "billing" in an added line is CRITICAL', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// util', 'const a = 1', 'const billing = 2'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
    expect(r.risk_level).toBe('CRITICAL')
  })

  test('control: "payment" in a removed code line is CRITICAL', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// util', 'const payment = charge(a)', 'const a = 2'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })

  // Review of PR #31: a comment-prefix check cannot tell a removed comment from removed code that
  // starts with the same character, so CRITICAL and MEDIUM keep every removed line (fail closed).
  test('a removed comment-only line still sets CRITICAL (removed lines are kept whole)', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// util', '// old payment note', 'const a = 2'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })

  test('a removed generator method named billing sets CRITICAL', () => {
    const r = classify(MESSAGE, diff('src/util.ts', 'class Account {', '  *billing() { yield 1 }', '  total() { return 1 }'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })

  test('a removed private field named session sets RK-MEDIUM', () => {
    const r = classify(MESSAGE, diff('src/util.ts', 'class Account {', '  #session = open()', '  total = 1'))
    expect(r.matched_rules).toContain('RK-MEDIUM')
  })

  test('control: "payment" in the prose before the diff is CRITICAL', () => {
    const r = classify('fix: payment retry\n\n' + diff('src/util.ts', '// util'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })

  test('fail closed: a diff with no @@ hunk header is scanned whole', () => {
    const r = classify(MESSAGE, 'src/util.ts changed near the payment page')
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })
})

// Review of PR #31: a hunk cut short (a truncated paste) followed by prose must not hide the
// prose as context. A hunk that ends before its declared line counts makes the text read whole.
function truncated(prose: string): string {
  return [
    'diff --git a/src/util.ts b/src/util.ts',
    '--- a/src/util.ts',
    '+++ b/src/util.ts',
    '@@ -1,8 +1,8 @@',
    ' const a = 1',
    '-const b = 1',
    '+const b = 2',
    '',
    prose,
  ].join('\n')
}

describe('a truncated hunk followed by prose is read whole', () => {
  test('"billing" in prose after a cut-short hunk sets CRITICAL', () => {
    const r = classify(MESSAGE, truncated('Next we change the billing export.'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })

  test('"billing" in prose after a cut-short hunk in output sets CRITICAL', () => {
    const r = classify(MESSAGE + truncated('Next we change the billing export.'))
    expect(r.matched_rules).toContain('RK-CRITICAL')
  })

  test('"admin" in prose after a cut-short hunk in output sets RK-HIGH', () => {
    const r = classify(MESSAGE + truncated('Next we change the admin export.'))
    expect(r.matched_rules).toContain('RK-HIGH')
  })

  test('"go live" in prose after a cut-short hunk in output fires AX502 at HIGH risk', async () => {
    const out = 'feat: admin export\n\n' + truncated('We go live after merge.')
    const v = await review(out, '')
    expect(rule(v, 'AX502')).toBeDefined()
  })

  test('a diff that ends exactly at its declared counts is still filtered', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// shared with the payment page') + '\n')
    expect(r.matched_rules).not.toContain('RK-CRITICAL')
  })
})

describe('RK-MEDIUM ignores unchanged diff context', () => {
  test('repro: "session" only in a context line does not set RK-MEDIUM', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// keeps the session alive'))
    expect(r.matched_rules).not.toContain('RK-MEDIUM')
  })

  test('control: "session" in an added line sets RK-MEDIUM', () => {
    const r = classify(MESSAGE, diff('src/util.ts', '// util', 'const a = 1', 'const session = 2'))
    expect(r.matched_rules).toContain('RK-MEDIUM')
  })
})

describe('auth flag from output that carries a diff after a description', () => {
  test('repro: auth only in a context line of the diff in output sets no RK-HIGH and no TW205', async () => {
    const out = MESSAGE + diff('src/util.ts', '// admin users may export every save slot')
    expect(classify(out).matched_rules).not.toContain('RK-HIGH')
    const v = await review(out, '', PLAIN_LOG)
    expect(rule(v, 'TW205')).toBeUndefined()
  })

  test('control: auth in an added line of the diff in output sets RK-HIGH and TW205', async () => {
    const out = MESSAGE + diff('src/util.ts', '// util', 'const a = 1', 'const ok = auth.check(user)')
    const r = classify(out)
    expect(r.matched_rules).toContain('RK-HIGH')
    expect(r.high_matches[0]).toMatchObject({ file: 'src/util.ts', line: 2, kind: 'added', source: 'output' })
    const v = await review(out, '', PLAIN_LOG)
    expect(rule(v, 'TW205')).toBeDefined()
  })

  test('control: auth in a removed code line of the diff in output sets RK-HIGH-REMOVED', () => {
    const out = MESSAGE + diff('src/util.ts', '// util', 'if (!user.admin) deny()', 'const a = 2')
    expect(classify(out).matched_rules).toContain('RK-HIGH-REMOVED')
  })

  test('control: auth in the prose before the diff still sets RK-HIGH', () => {
    const r = classify('feat: admin export\n\n' + diff('src/util.ts', '// util'))
    expect(r.matched_rules).toContain('RK-HIGH')
    expect(r.high_matches[0]).toMatchObject({ kind: 'text', line: 1, source: 'output' })
  })

  test('control: auth in prose after the diff still sets RK-HIGH', () => {
    const r = classify(MESSAGE + diff('src/util.ts', '// util') + '\n\nNote: admin export is unchanged.')
    expect(r.matched_rules).toContain('RK-HIGH')
  })

  test('the prose is not exempted like a doc line: "release authorization" in prose still counts', () => {
    const r = classify('docs: release authorization steps\n\n' + diff('docs/release.md', 'intro'))
    expect(r.matched_rules).toContain('RK-HIGH')
  })

  test('scope_files applies to the diff in output as it does to evidence.diff', () => {
    const out = MESSAGE + diff('src/other.ts', '// util', 'const a = 1', 'const ok = auth.check(user)')
    expect(classify(out, '', ['src/util.ts']).matched_rules).not.toContain('RK-HIGH')
    expect(classify(out, '', ['src/other.ts']).matched_rules).toContain('RK-HIGH')
  })

  test('control: output with no hunk header is still scanned whole as prose', () => {
    const r = classify('the admin export now includes the first slot')
    expect(r.matched_rules).toContain('RK-HIGH')
  })
})

describe('AX502 ignores unchanged diff context in output', () => {
  // An added auth line makes the review HIGH risk, so AX502 can fire.
  function authDiff(contextLine: string, extra = 'const ok = auth.check(user)'): string {
    return diff('src/guard.ts', contextLine, 'const ok = true', extra)
  }

  test('repro: "go live" only in a context line of the diff in output does not fire AX502', async () => {
    const d = authDiff('| AX502 | deploy to production or go live at HIGH risk |')
    const v = await review(MESSAGE + d, d)
    expect(v.risk_level).toBe('HIGH')
    expect(rule(v, 'AX502')).toBeUndefined()
  })

  test('control: "go live" in an added line of the diff fires AX502', async () => {
    const d = authDiff('// guard', 'const ok = auth.check(user) // go live after this')
    const v = await review(MESSAGE + d, d)
    expect(rule(v, 'AX502')).toBeDefined()
  })

  test('control: "deploy to production" in the prose before the diff fires AX502', async () => {
    const d = authDiff('// guard')
    const v = await review('fix(guard): deploy to production today\n\n' + d, d)
    expect(rule(v, 'AX502')).toBeDefined()
  })

  test('control: output with no diff still fires AX502 at HIGH risk', async () => {
    const v = await review('admin check added; push to production after merge', '')
    expect(rule(v, 'AX502')).toBeDefined()
  })
})

describe('repro: a commit message followed by its own diff (PR #28 shape)', () => {
  test('context-only docs rows naming rm -rf, auth and go live do not escalate', async () => {
    const d = [
      'diff --git a/docs/rules.md b/docs/rules.md',
      '--- a/docs/rules.md',
      '+++ b/docs/rules.md',
      '@@ -1,4 +1,4 @@',
      ' | AX501 | DROP TABLE or rm -rf without confirmation |',
      ' | CL-C01 | no test log mentioning security or auth |',
      '-| CL402 | old text |',
      '+| CL402 | new text |',
      ' | AX502 | deploy to production or go live at HIGH risk |',
    ].join('\n')
    const v = await review('docs(rules): reword CL402\n\n' + d, d, PLAIN_LOG)
    expect(v.risk_level).not.toBe('CRITICAL')
    expect(v.risk_level).not.toBe('HIGH')
    expect(rule(v, 'AX502')).toBeUndefined()
    expect(rule(v, 'TW205')).toBeUndefined()
    expect(v.verdict).not.toBe('ESCALATE_TO_REVIEWER')
  })
})
