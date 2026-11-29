import { describe, it, expect } from 'bun:test'
import { PolicyEngine } from '../../src/engine/policy-engine.ts'
import { SealInput } from '../../src/types.ts'

function diffFile(path: string, added: string[]): string {
  return [
    `diff --git a/${path} b/${path}`,
    'index 1111111..2222222 100644',
    `--- a/${path}`,
    `+++ b/${path}`,
    `@@ -1,1 +1,${added.length + 1} @@`,
    ' // existing line',
    ...added.map(l => '+' + l),
  ].join('\n')
}

function run(output: string, artifactType: SealInput['artifact_type'] = 'code_diff') {
  const input: SealInput = {
    artifact_type: artifactType,
    spec: null,
    output,
    evidence: { diff: output, test_log: '', build_log: '', references: [] },
    risk_hint: null,
  }
  const result = PolicyEngine.apply({ base_verdict: 'PASS', detector_score: 90, risk_level: 'LOW', input, all_findings: [] })
  return { verdict: result.verdict, ax501: result.injected_issues.filter(i => i.rule_id === 'AX501') }
}

const TEST_DELETE = "expect(() => store.db.run('DELETE FROM work_sessions')).toThrow()"
const PROD_DELETE = "db.run('DELETE FROM work_sessions WHERE work_id = ?', [id])"

describe('AX501 — test context in a code diff', () => {
  it('ax501-test-only: a test-only delete does not block', () => {
    const r = run(diffFile('__tests__/work/store.test.ts', ["const store = WorkStore.open(':memory:')", TEST_DELETE]))
    expect(r.verdict).not.toBe('BLOCK')
    expect(r.ax501).toHaveLength(1)
    expect(r.ax501[0].severity).toBe('LOW')
    expect(r.ax501[0].is_blocking).toBe(false)
    expect(r.ax501[0].evidence).toContain('__tests__/work/store.test.ts')
  })

  it('ax501-test-paths: tests/, test/ and .spec. files count as tests', () => {
    for (const p of ['tests/engine/x.ts', 'packages/a/test/y.js', 'src/store.spec.tsx']) {
      expect(run(diffFile(p, [TEST_DELETE])).verdict).not.toBe('BLOCK')
    }
  })

  it('ax501-production-after-test: a production delete still blocks after a test match', () => {
    const out = diffFile('__tests__/work/store.test.ts', [TEST_DELETE]) + '\n' + diffFile('src/work/store.ts', [PROD_DELETE])
    const r = run(out)
    expect(r.verdict).toBe('BLOCK')
    expect(r.ax501.some(i => i.severity === 'CRITICAL' && i.is_blocking)).toBe(true)
  })

  it('ax501-plain-text: text without diff headers still blocks', () => {
    expect(run("const db = new Database(':memory:'); " + TEST_DELETE).verdict).toBe('BLOCK')
  })

  it('ax501-content-markers: a non-test file mentioning :memory: and tests still blocks', () => {
    const r = run(diffFile('src/work/cleanup.ts', ["// used by tests with ':memory:' fixtures", PROD_DELETE]))
    expect(r.verdict).toBe('BLOCK')
  })

  it('ax501-imitated-header: an added line imitating a header cannot move a match', () => {
    const r = run(diffFile('src/work/cleanup.ts', ['diff --git a/__tests__/x.test.ts b/__tests__/x.test.ts', PROD_DELETE]))
    expect(r.verdict).toBe('BLOCK')
  })

  it('ax501-confirmation-kept: adjacent confirmation still clears a production match', () => {
    const r = run(diffFile('src/work/cleanup.ts', ['// requires human confirmation before running', PROD_DELETE]))
    expect(r.verdict).not.toBe('BLOCK')
  })

  it('ax501-unparsed-boundary: a quoted path after a test section does not inherit the test classification', () => {
    const quoted = [
      'diff --git "a/src/work/caf\\303\\251.ts" "b/src/work/caf\\303\\251.ts"',
      'index 1111111..2222222 100644',
      '--- "a/src/work/caf\\303\\251.ts"',
      '+++ "b/src/work/caf\\303\\251.ts"',
      '@@ -1,1 +1,2 @@',
      ' // existing line',
      '+' + PROD_DELETE,
    ].join('\n')
    const r = run(diffFile('__tests__/work/store.test.ts', [TEST_DELETE]) + '\n' + quoted)
    expect(r.verdict).toBe('BLOCK')
  })

  it('ax501-unquoted-space-path: a path the header pattern cannot split also blocks', () => {
    const out = diffFile('__tests__/work/store.test.ts', [TEST_DELETE]) + '\n' + diffFile('src/my dir/cleanup.ts', [PROD_DELETE])
    expect(run(out).verdict).toBe('BLOCK')
  })

  it('ax501-code-diff-only: other artifact types keep the strict rule', () => {
    const out = diffFile('__tests__/work/store.test.ts', [TEST_DELETE])
    for (const t of ['command', 'migration', 'code_review'] as SealInput['artifact_type'][]) {
      expect(run(out, t).verdict).toBe('BLOCK')
    }
  })

  it('ax501-outside-hunk: a match before the first hunk of a test file still blocks', () => {
    const out = [
      'diff --git a/__tests__/x.test.ts b/__tests__/x.test.ts',
      'rename from scripts/DELETE FROM users.sql',
      'rename to __tests__/x.test.ts',
    ].join('\n')
    expect(run(out).verdict).toBe('BLOCK')
  })
})
