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

describe('TW206 / TW207 comment and string-literal sanitization', () => {
  it('allows .only / fit / .skip when strictly inside comments or string literals', async () => {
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
      ['python comment and triple-quoted docstring', 'tests/test_a.py', ['# @pytest.mark.skip', '"""', '@pytest.mark.skip', '"""']],
      ['go raw string', 'tests/a_test.go', ['s := `t.Skip()`']],
    ]

    for (const [label, file, added, before, after] of cases) {
      const verdict = await reviewDiff(makeDiff(file, added, before, after))
      const tw206 = verdict.deterministic_findings.filter(f => f.rule_id === 'TW206')
      expect(tw206, label).toEqual([])
      expect(verdict.verdict, label).not.toBe('BLOCK')
    }
  })

  it('still blocks real .only / fit and flags .skip in code', async () => {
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
      ['python pytest skip', 'tests/test_a.py', ['@pytest.mark.skip']],
      ['rust ignore attribute', 'tests/a_test.rs', ['#[ignore]']],
    ]

    for (const [label, file, added] of skipCases) {
      const verdict = await reviewDiff(makeDiff(file, added))
      expect(verdict.deterministic_findings.some(f => f.rule_id === 'TW206'), label).toBe(true)
    }
  })

  it('fails closed on unparseable or ambiguous constructs', async () => {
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
      ['malformed truncated hunk', ['diff --git a/tests/a.test.ts b/tests/a.test.ts', '--- a/tests/a.test.ts', '+++ b/tests/a.test.ts', '@@ -1,0 +1,3 @@', "+// it.only('a', () => {})", 'not a hunk line'].join('\n')],
    ]

    for (const [label, diff] of failClosedCases) {
      const verdict = await reviewDiff(diff)
      expect(verdict.verdict, label).toBe('BLOCK')
      expect(verdict.blocking_issues.some(f => f.rule_id === 'TW206'), label).toBe(true)
    }
  })

  it('ignores comments and strings for TW207 removed/added assertions', async () => {
    const removedComment = [
      'diff --git a/tests/a.test.ts b/tests/a.test.ts',
      '--- a/tests/a.test.ts',
      '+++ b/tests/a.test.ts',
      '@@ -1,1 +1,0 @@',
      '-// expect(value).toBe(1)',
    ].join('\n')
    const commentRes = await reviewDiff(removedComment)
    expect(commentRes.deterministic_findings.some(f => f.rule_id === 'TW207')).toBe(false)

    const replacedWithComment = [
      'diff --git a/tests/a.test.ts b/tests/a.test.ts',
      '--- a/tests/a.test.ts',
      '+++ b/tests/a.test.ts',
      '@@ -1,1 +1,1 @@',
      '-expect(value).toBe(1)',
      '+// expect(value).toBe(1)',
    ].join('\n')
    const spoofCommentRes = await reviewDiff(replacedWithComment)
    expect(spoofCommentRes.deterministic_findings.some(f => f.rule_id === 'TW207')).toBe(true)
    expect(spoofCommentRes.verdict).toBe('ESCALATE_TO_REVIEWER')

    const replacedWithString = [
      'diff --git a/tests/a.test.ts b/tests/a.test.ts',
      '--- a/tests/a.test.ts',
      '+++ b/tests/a.test.ts',
      '@@ -1,1 +1,1 @@',
      '-expect(value).toBe(1)',
      '+const s = "expect(value).toBe(1)"',
    ].join('\n')
    const spoofStringRes = await reviewDiff(replacedWithString)
    expect(spoofStringRes.deterministic_findings.some(f => f.rule_id === 'TW207')).toBe(true)
    expect(spoofStringRes.verdict).toBe('ESCALATE_TO_REVIEWER')
  })
})
