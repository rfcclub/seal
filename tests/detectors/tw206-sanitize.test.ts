import { describe, expect, it } from 'bun:test'
import { Seal } from '../../src/index.js'

function makeDiff(file: string, addedLines: string[], contextBefore: string[] = [], contextAfter: string[] = []): string {
  const newCount = contextBefore.length + addedLines.length + contextAfter.length
  const oldCount = contextBefore.length + contextAfter.length
  const body = [
    ...contextBefore.map(l => ` ${l}`),
    ...addedLines.map(l => `+${l}`),
    ...contextAfter.map(l => ` ${l}`),
  ]
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    `@@ -1,${oldCount} +1,${newCount} @@`,
    ...body,
  ].join('\n')
}

async function reviewDiff(diff: string) {
  return Seal.review({
    artifact_type: 'code_diff',
    spec: null,
    output: diff,
    risk_hint: null,
    evidence: {
      test_log: '1 pass, 0 fail',
      build_log: '',
      diff,
      references: [],
    },
  })
}

describe('TW206 JS/TS comment and string-literal sanitization', () => {
  it('allows .only / fit / .skip in JS/TS when strictly inside comments, strings, templates, or regex literals', async () => {
    const cases: Array<[string, string, string[], string[]?, string[]?]> = [
      ['orca safe.test.ts fixture', 'safe.test.ts', ['// it.only("x", () => {})', 'const s = "it.only("', 'expect(s).toContain("only")']],
      ['single-line comments', 'tests/a.test.ts', ['// it.only("a", () => {})', '// fit("b", () => {})', '// it.skip("c", () => {})']],
      ['single and double quoted strings', 'tests/a.test.ts', ["const a = 'it.only('", 'const b = "fit(\'x\')"', 'const c = "test.skip(\'y\')"']],
      ['single-line block comment', 'tests/a.test.ts', ['/* it.only("a", () => {}) */']],
      ['multi-line block comment closed in hunk', 'tests/a.test.ts', ['/*', ' * it.only("a", () => {})', ' * test.skip("b", () => {})', ' */']],
      ['block comment opened and closed in context lines', 'tests/a.test.ts', [' * it.only("a", () => {})'], ['/*'], [' */']],
      ['single-line template literal', 'tests/a.test.ts', ['const s = `it.only("a", () => {})`']],
      ['multi-line template literal closed in hunk', 'tests/a.test.ts', ['const s = `', 'it.only("a", () => {})', '`']],
      ['escaped backtick in template literal', 'tests/a.test.ts', ['const s = `\\` it.only("a", () => {})`']],
      ['string containing // and /* without bypass after', 'tests/a.test.ts', ['const u = "https://example.org"', 'const c = "/* it.only("']],
      ['regex literal containing .only(', 'tests/a.test.ts', ['expect(s).toMatch(/it\\.only\\(/)']],
      ['regex literal with char class containing / and backtick', 'tests/a.test.ts', ['const r = /[/`]/g', 'const t = `it.only("x")`']],
      ['normal trimmed diff with trailing empty context line', 'tests/a.test.ts', ['// it.only("x", () => {})'], [], ['']],
    ]

    for (const [label, file, added, before, after] of cases) {
      const verdict = await reviewDiff(makeDiff(file, added, before, after))
      const tw206 = verdict.deterministic_findings.filter(f => f.rule_id === 'TW206')
      expect(tw206, label).toEqual([])
      expect(verdict.verdict, label).not.toBe('BLOCK')
    }
  })

  it('still blocks real .only / fit and flags .skip in JS/TS code', async () => {
    const blockCases: Array<[string, string, string[]]> = [
      ['direct it.only', 'tests/a.test.ts', ["it.only('a', () => {})"]],
      ['direct fit', 'tests/a.test.ts', ["fit('a', () => {})"]],
      ['after url string containing //', 'tests/a.test.ts', ["const url = 'https://example.org'; it.only('a', () => {})"]],
      ['after string containing /*', 'tests/a.test.ts', ['const s = "/*"; it.only(\'a\', () => {})']],
      ['after ordinary string on same line', 'tests/a.test.ts', ['const s = "ok"; fit(\'a\', () => {})']],
      ['after string with escaped quotes', 'tests/a.test.ts', ['const s = "a\\"b"; it.only(\'a\', () => {})']],
      ['after string with escaped double backslash', 'tests/a.test.ts', ['const s = "a\\\\"; it.only(\'a\', () => {})']],
      ['regex literal containing backtick (aria repro 1)', 'tests/a.test.ts', ['const b = /`/g', "it.only('x', f)", 'const t = `done`']],
      ['regex literal containing /* (aria repro 2)', 'tests/a.test.ts', ['const g = /src\\/*/', "it.only('x', f)", '/* end */']],
      ['regex literal with backtick after if condition', 'tests/a.test.ts', ['if (ok) /`/g', "it.only('x', f)", 'const t = `done`']],
      ['regex literal with char class containing ] escaped', 'tests/a.test.ts', ['const r = /[\\]/`]/g', "it.only('x', f)", 'const t = `done`']],
      ['after division expression', 'tests/a.test.ts', ['const x = a / b / c', "it.only('x', f)"]],
      ['after block comment on same line', 'tests/a.test.ts', ["/* comment */ it.only('a', () => {})"]],
      ['after line comment containing /* on previous line', 'tests/a.test.ts', ['// /* not a block comment', "it.only('a', () => {})"]],
      ['inside template literal interpolation', 'tests/a.test.ts', ["const s = `https://x /* ${it.only('a', () => {})}`"]],
      ['inside template literal after nested braces', 'tests/a.test.ts', ["const s = `${(() => { return 1 })()} ${fit('a', () => {})}`"]],
      ['inside multi-line template interpolation', 'tests/a.test.ts', ['const s = `line1', "${it.only('a', () => {})}", '`']],
    ]

    for (const [label, file, added] of blockCases) {
      const verdict = await reviewDiff(makeDiff(file, added))
      expect(verdict.verdict, label).toBe('BLOCK')
      expect(verdict.blocking_issues.some(f => f.rule_id === 'TW206'), label).toBe(true)
    }

    const skipCases: Array<[string, string, string[]]> = [
      ['direct it.skip', 'tests/a.test.ts', ["it.skip('a', () => {})"]],
      ['after multi-line block comment ends', 'tests/a.test.ts', ['/*', ' * note', " */ it.skip('a', () => {})"]],
      ['after url string containing //', 'tests/a.test.ts', ["const u = 'http://x'; test.skip('a', () => {})"]],
      ['python pytest skip (kept raw)', 'tests/test_a.py', ['@pytest.mark.skip']],
      ['python comment containing pytest skip (kept raw)', 'tests/test_a.py', ['# @pytest.mark.skip']],
      ['go raw string containing t.Skip (kept raw)', 'tests/a_test.go', ['s := `t.Skip()`']],
      ['rust ignore attribute (kept raw)', 'tests/a_test.rs', ['#[ignore]']],
    ]

    for (const [label, file, added] of skipCases) {
      const verdict = await reviewDiff(makeDiff(file, added))
      expect(verdict.deterministic_findings.some(f => f.rule_id === 'TW206'), label).toBe(true)
    }
  })

  it('fails closed on unparseable, ambiguous, truncated, and non-JS/TS inputs', async () => {
    const failClosedCases: Array<[string, string]> = [
      ['unterminated double quote before it.only', makeDiff('tests/a.test.ts', ['const s = "unterminated; it.only(\'a\', () => {})'])],
      ['unclosed block comment in hunk', makeDiff('tests/a.test.ts', ['/*', "it.only('a', () => {})"])],
      ['stray closing block comment before it.only', makeDiff('tests/a.test.ts', ["*/ it.only('a', () => {})"])],
      ['unclosed template literal in hunk', makeDiff('tests/a.test.ts', ['const s = `unclosed', "it.only('a', () => {})"])],
      ['unterminated quote inside template interpolation', makeDiff('tests/a.test.ts', ['const s = `', '${const x = "bad; it.only(\'a\', () => {})}', '`'])],
      ['unterminated regex literal before it.only', makeDiff('tests/a.test.ts', ["const r = /abc; it.only('a', () => {})"])],
      ['ambiguous slash after closing brace', makeDiff('tests/a.test.ts', ["const x = { a: 1 } / b; it.only('a', () => {})"])],
      ['ambiguous slash after postfix increment', makeDiff('tests/a.test.ts', ["const x = a++ / b; it.only('a', () => {})"])],
      ['unknown file extension', makeDiff('tests/a.unknown', ["// it.only('a', () => {})"])],
      ['diff without file header', ['@@ -0,0 +1,1 @@', "+// it.only('a', () => {})"].join('\n')],
      ['malformed hunk with trailing prose', ['diff --git a/tests/a.test.ts b/tests/a.test.ts', '--- a/tests/a.test.ts', '+++ b/tests/a.test.ts', '@@ -1,0 +1,3 @@', "+// it.only('a', () => {})", 'not a hunk line'].join('\n')],
      ['EOF-truncated hunk missing declared lines', ['diff --git a/tests/a.test.ts b/tests/a.test.ts', '--- a/tests/a.test.ts', '+++ b/tests/a.test.ts', '@@ -1,0 +1,3 @@', "+// it.only('a', () => {})"].join('\n')],
    ]

    for (const [label, diff] of failClosedCases) {
      const verdict = await reviewDiff(diff)
      expect(verdict.verdict, label).toBe('BLOCK')
      expect(verdict.blocking_issues.some(f => f.rule_id === 'TW206'), label).toBe(true)
    }
  })

  it('keeps TW207 raw so removed assertions inside string interpolation still escalate', async () => {
    const interpolationCases: Array<[string, string, string]> = [
      ['kotlin string template assertion', 'tests/ExampleTest.kt', 'val msg = "${assertTrue(ok)}"'],
      ['python f-string assertion', 'tests/test_example.py', 'msg = f"{assert(ok)}"'],
      ['c# interpolated string assertion', 'tests/ExampleTests.cs', 'var msg = $"{assert.True(ok)}";'],
      ['ruby interpolated string assertion', 'tests/example_spec.rb', 'msg = "#{expect(x).to eq(1)}"'],
    ]

    for (const [label, file, removedLine] of interpolationCases) {
      const diff = [
        `diff --git a/${file} b/${file}`,
        `--- a/${file}`,
        `+++ b/${file}`,
        '@@ -1,1 +1,0 @@',
        `-${removedLine}`,
      ].join('\n')
      const verdict = await reviewDiff(diff)
      expect(verdict.deterministic_findings.some(f => f.rule_id === 'TW207'), label).toBe(true)
      expect(verdict.verdict, label).toBe('ESCALATE_TO_REVIEWER')
    }
  })
})
