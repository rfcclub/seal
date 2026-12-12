import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'
import { isDocPath, isTestPath } from '../../src/detectors/file-kinds.ts'

// Issue #32: an added line in a documentation file or a test file set rules as if it were the
// change itself ("rm -rf" in a docs row, "seems" in a test fixture). Documentation lines are now
// read by no rule; test lines are skipped only by the wording rules (CL402, AX502).

function added(file: string, line: string): string {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    '@@ -1,1 +1,2 @@',
    ' first line',
    '+' + line,
  ].join('\n')
}

function removed(file: string, line: string): string {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    '@@ -1,2 +1,1 @@',
    ' first line',
    '-' + line,
  ].join('\n')
}

const MESSAGE = 'chore: update notes\n\n'
const LOG = '14 pass 0 fail; unauthorized request rejected with 403; edge'

/** A commit message followed by its diff in output, the same diff as evidence. */
async function review(d: string, risk_hint: 'HIGH' | null = 'HIGH', artifact_type: 'code_diff' | 'llm_response' = 'code_diff') {
  return Seal.review({
    artifact_type,
    output: MESSAGE + d,
    evidence: { test_log: LOG, build_log: '', diff: d, references: [] },
    risk_hint,
  })
}

type Verdict = Awaited<ReturnType<typeof review>>
const all = (v: Verdict) => v.blocking_issues.concat(v.warnings ?? [])
const rule = (v: Verdict, id: string) => all(v).find(i => i.rule_id === id)
const classify = (output: string, d = '') => RiskClassifier.classify({ output, diff: d, risk_hint: null })

describe('file kinds', () => {
  test.each([
    'docs/rules.md', 'README.md', 'CHANGELOG.md', 'docs/api.rst', 'notes/plan.adoc', 'LICENSE.txt',
    'tests/fixtures/sample.md',
  ])('%s is documentation', p => expect(isDocPath(p)).toBe(true))

  test.each([
    'src/index.ts', 'CLAUDE.md', 'AGENTS.md', 'GEMINI.md', 'skills/review/SKILL.md', '0_SOUL/SOUL.md', 'AXIOMS.md',
    '.claude/commands/ship.md', '.github/copilot-instructions.md', '.github/pull_request_template.md', '.cursor/rules/a.md',
    'docs/guide.mdx', 'requirements.txt', 'requirements-dev.txt', 'constraints.txt', 'CMakeLists.txt', 'docs/conf.py',
  ])('%s is not documentation', p => expect(isDocPath(p)).toBe(false))

  test.each([
    'tests/detectors/a.test.ts', 'src/drift/__tests__/baseline.test.ts', 'test/util.js', 'src/a.spec.tsx', 'lib/b.test.mjs',
    'test-fixtures/sample.json', 'pkg/run_test.go', 'tests_py/test_parse.py', 'app/parse_test.py', 'src/__fixtures__/x.ts',
  ])('%s is a test file', p => expect(isTestPath(p)).toBe(true))

  test.each([
    'src/spec/mutation-probe.ts', 'src/index.ts', 'src/testing.ts', 'src/contest/a.ts', 'latest/a.ts', 'src/test.ts',
  ])('%s is not a test file', p => expect(isTestPath(p)).toBe(false))
})

describe('documentation lines set no rule', () => {
  test('repro: "seems" and "go live" in an added docs line give no CL402 and no AX502', async () => {
    const v = await review(added('docs/rules.md', '| AX502 | seems safe to go live |'))
    expect(rule(v, 'CL402')).toBeUndefined()
    expect(rule(v, 'AX502')).toBeUndefined()
  })

  test('repro: "rm -rf" in an added docs line does not set RK-CRITICAL', () => {
    const d = added('docs/rules.md', '| AX501 | DROP TABLE or rm -rf without confirmation |')
    expect(classify(MESSAGE + d, d).matched_rules).not.toContain('RK-CRITICAL')
  })

  test('auth words in an added docs line set neither RK-HIGH nor TW205', async () => {
    const d = added('docs/security.md', 'Every request needs an Authorization header; admin routes check the role.')
    expect(classify(MESSAGE, d).matched_rules).not.toContain('RK-HIGH')
    const v = await review(d, null)
    expect(rule(v, 'TW205')).toBeUndefined()
  })

  test('a removed docs line with auth words does not set RK-HIGH-REMOVED', () => {
    expect(classify(MESSAGE, removed('docs/security.md', 'admin routes check the role')).matched_rules).not.toContain('RK-HIGH-REMOVED')
  })

  test('a removed docs line with "payment" does not set RK-CRITICAL', () => {
    expect(classify(MESSAGE, removed('docs/billing.md', 'payment retries are manual')).matched_rules).not.toContain('RK-CRITICAL')
  })

  test('"session token" in an added docs line does not set RK-MEDIUM', () => {
    expect(classify(MESSAGE, added('README.md', 'The session token lasts an hour.')).matched_rules).not.toContain('RK-MEDIUM')
  })

  test('"migration" in an added docs line does not trigger AX503', async () => {
    const v = await review(added('docs/upgrade.md', 'Run the migration before upgrading.'), null)
    expect(rule(v, 'AX503')).toBeUndefined()
  })

  test('the skip is visible: an advisory note names the documentation file', async () => {
    const v = await review(added('docs/rules.md', 'seems fine'))
    const note = (v.advisory_notes ?? []).find(n => n.includes('docs/rules.md'))
    expect(note).toBeDefined()
    expect(note).toContain('documentation')
    // The note names the skipped triggers and the reads that remain, not "any rule".
    for (const id of ['RK-CRITICAL', 'RK-HIGH', 'RK-MEDIUM', 'AX502', 'AX503', 'CL402']) expect(note).toContain(id)
    expect(note).toContain('AX501 still reads')
    expect(note).toContain('rollback evidence')
    expect(note).not.toContain('any rule')
  })
})

describe('test file lines skip only the wording rules', () => {
  test('repro: "seems" in an added test line gives no CL402', async () => {
    const v = await review(added('tests/detectors/a.test.ts', "const output = 'it seems to work'"))
    expect(rule(v, 'CL402')).toBeUndefined()
  })

  test('"go live" in an added test line gives no AX502', async () => {
    const v = await review(added('tests/engine/b.test.ts', "const output = 'ready to go live'"))
    expect(rule(v, 'AX502')).toBeUndefined()
  })

  test('"rm -rf" in an added test line still sets RK-CRITICAL', () => {
    const d = added('tests/cleanup.test.ts', "execSync('rm -rf ' + dir)")
    expect(classify(MESSAGE, d).matched_rules).toContain('RK-CRITICAL')
  })

  test('auth words in an added test line still set RK-HIGH', () => {
    expect(classify(MESSAGE, added('tests/auth.test.ts', 'const admin = login()')).matched_rules).toContain('RK-HIGH')
  })

  test('"migration" in an added test line still triggers AX503', async () => {
    const v = await review(added('tests/db.test.ts', 'await runMigration()  // migration'), null)
    expect(rule(v, 'AX503')).toBeDefined()
  })

  test('the skip is visible: an advisory note names the test file and the wording rules', async () => {
    const v = await review(added('tests/detectors/a.test.ts', "const output = 'it seems to work'"))
    const note = (v.advisory_notes ?? []).find(n => n.includes('tests/detectors/a.test.ts'))
    expect(note).toBeDefined()
    expect(note).toContain('CL402')
    expect(note).toContain('AX502')
    expect(note).toContain('RK-CRITICAL, RK-HIGH, RK-HIGH-REMOVED, RK-MEDIUM, AX501 (which escalates rather than blocks there) and AX503 still read them')
  })
})

describe('fail closed', () => {
  test('control: the same docs line in a source file sets CL402 and AX502', async () => {
    const v = await review(added('src/notes.ts', '// seems safe to go live'))
    expect(rule(v, 'CL402')).toBeDefined()
    expect(rule(v, 'AX502')).toBeDefined()
  })

  test('prose outside the diff is still read', async () => {
    const v = await Seal.review({
      artifact_type: 'code_diff',
      output: 'This seems safe to go live.\n\n' + added('docs/rules.md', 'notes'),
      evidence: { test_log: LOG, build_log: '', diff: '', references: [] },
      risk_hint: 'HIGH',
    })
    expect(rule(v, 'CL402')).toBeDefined()
    expect(rule(v, 'AX502')).toBeDefined()
  })

  test('a hunk with no file header is read', () => {
    const d = '@@ -1,1 +1,2 @@\n first\n+rm -rf /var/data'
    expect(classify(MESSAGE, d).matched_rules).toContain('RK-CRITICAL')
  })

  test('agent instruction files are not documentation: "rm -rf" added to CLAUDE.md sets RK-CRITICAL', () => {
    expect(classify(MESSAGE, added('CLAUDE.md', 'Clean up with rm -rf build/ before every run.')).matched_rules).toContain('RK-CRITICAL')
  })

  test('MDX is not documentation: an auth change in an .mdx file sets RK-HIGH', () => {
    const d = added('docs/login.mdx', "export const session = await auth.check(user)")
    expect(classify(MESSAGE, d).matched_rules).toContain('RK-HIGH')
  })

    test('requirements.txt is not documentation: "session" there sets RK-MEDIUM', () => {
    expect(classify(MESSAGE, added('requirements.txt', 'flask-session==0.8.0')).matched_rules).toContain('RK-MEDIUM')
  })

  test('a diff touching docs and source still reads the source lines', () => {
    const d = added('docs/rules.md', 'admin notes') + '\n' + added('src/auth.ts', 'export const admin = true')
    const r = classify(MESSAGE, d)
    expect(r.matched_rules).toContain('RK-HIGH')
    expect(r.high_matches.map(m => m.file)).toEqual(['src/auth.ts'])
  })

  test('a docs path in the diff header cannot hide a later source file', async () => {
    const d = added('docs/a.md', 'notes') + '\n' + added('src/deploy.ts', '// seems safe to go live')
    const v = await review(d)
    expect(rule(v, 'CL402')).toBeDefined()
    expect(rule(v, 'AX502')).toBeDefined()
  })
})
