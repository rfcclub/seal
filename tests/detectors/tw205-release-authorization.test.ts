import { describe, test, expect } from 'bun:test'
import { Seal } from '../../src/index.ts'
import { RiskClassifier } from '../../src/detectors/risk-classifier.ts'

// Issue #19: an added documentation line that uses "authorization" in the sense of release
// approval set the auth flag and escalated through TW205. These tests go through Seal.review,
// the entry point Orca's gate-code uses, with the same diff as output and evidence.diff.

const GREEN_LOG = '12 pass 0 fail edge'

function addedLine(file: string, line: string): string {
  return [
    `diff --git a/${file} b/${file}`,
    '--- /dev/null',
    `+++ b/${file}`,
    '@@ -0,0 +1 @@',
    '+' + line,
  ].join('\n')
}

function removedLine(file: string, line: string): string {
  return [
    `diff --git a/${file} b/${file}`,
    `--- a/${file}`,
    `+++ b/${file}`,
    '@@ -1,2 +1,1 @@',
    ' # Scope',
    '-' + line,
  ].join('\n')
}

async function review(diff: string) {
  return Seal.review({
    artifact_type: 'code_diff',
    output: diff,
    evidence: { test_log: GREEN_LOG, build_log: '', diff, references: [] },
    risk_hint: null,
  })
}

type Verdict = Awaited<ReturnType<typeof review>>
const all = (v: Verdict) => v.blocking_issues.concat(v.warnings ?? [])
const tw205 = (v: Verdict) => all(v).find(i => i.rule_id === 'TW205')

describe('issue #19 repro through Seal.review', () => {
  test('added docs line "No deployment or release authorization." gives PASS with no TW205', async () => {
    const v = await review(addedLine('docs/scope.md', '- No deployment or release authorization.'))
    expect(tw205(v)).toBeUndefined()
    expect(v.verdict).toBe('PASS')
  })

  test('one-word control: "approval" in place of "authorization" gives the same verdict', async () => {
    const repro = await review(addedLine('docs/scope.md', '- No deployment or release authorization.'))
    const control = await review(addedLine('docs/scope.md', '- No deployment or release approval.'))
    expect(control.verdict).toBe('PASS')
    expect(tw205(control)).toBeUndefined()
    expect(repro.verdict).toBe(control.verdict)
  })

  test('the exemption is visible: an advisory note names the word, file and line', async () => {
    const v = await review(addedLine('docs/scope.md', '- No deployment or release authorization.'))
    const note = v.advisory_notes.find(n => n.includes('TW205'))
    expect(note).toBeDefined()
    expect(note).toContain('docs/scope.md:1')
    expect(note).toContain('release authorization')
  })
})

describe('genuine auth changes still escalate', () => {
  test('positive control: auth call added to a TypeScript source file', async () => {
    const v = await review(addedLine('src/guard.ts', 'const allow = auth.check(user);'))
    expect(tw205(v)).toBeDefined()
    expect(v.verdict).not.toBe('PASS')
  })

  test('security-relevant documentation: Authorization header and admin role', async () => {
    const v = await review(addedLine('docs/security.md', 'Every request needs an Authorization header; admin routes check the role.'))
    expect(tw205(v)).toBeDefined()
    expect(v.verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  test('documentation about skipping authorization checks for releases', async () => {
    const v = await review(addedLine('docs/release.md', 'Release builds skip authorization checks.'))
    expect(tw205(v)).toBeDefined()
  })

  test('"release authorization" followed by a security noun is not exempt', async () => {
    const v = await review(addedLine('docs/release.md', 'The release authorization token is checked by the gateway.'))
    expect(tw205(v)).toBeDefined()
  })

  test('a docs line with release authorization and another auth word still escalates', async () => {
    const v = await review(addedLine('docs/scope.md', 'No release authorization; admin access is unchanged.'))
    expect(tw205(v)).toBeDefined()
    expect(tw205(v)!.evidence).toContain('admin')
  })

  test('the same sentence in a source file is not exempt (documentation files only)', async () => {
    const v = await review(addedLine('src/scope.ts', '// No deployment or release authorization.'))
    expect(tw205(v)).toBeDefined()
  })

  test('verb use "deploy authorization" in docs is not exempt', async () => {
    const v = await review(addedLine('docs/ops.md', 'We deploy authorization as a separate service.'))
    expect(tw205(v)).toBeDefined()
  })
})

describe('RiskClassifier', () => {
  const classify = (diff: string) =>
    RiskClassifier.classify({ output: 'docs: scope', diff, risk_hint: null })

  test('release authorization in an added docs line does not set RK-HIGH and is reported as exempt', () => {
    const r = classify(addedLine('docs/scope.md', '- No deployment or release authorization.'))
    expect(r.matched_rules).not.toContain('RK-HIGH')
    expect(r.exempt_matches).toHaveLength(1)
    expect(r.exempt_matches[0]).toMatchObject({ token: 'authorization', file: 'docs/scope.md', line: 1, kind: 'added' })
  })

  test('a removed docs line about release authorization does not set RK-HIGH-REMOVED', () => {
    const r = classify(removedLine('docs/scope.md', 'Budget authorization is handled by finance.'))
    expect(r.matched_rules).not.toContain('RK-HIGH-REMOVED')
    expect(r.exempt_matches).toHaveLength(1)
  })

  test('prose output with no diff is still scanned whole (fail closed)', () => {
    const r = RiskClassifier.classify({ output: 'No deployment or release authorization.', diff: '', risk_hint: null })
    expect(r.matched_rules).toContain('RK-HIGH')
  })
})
