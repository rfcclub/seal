// Issue #13. The cases come from open PR #14 (same file name); the verdict for a test-only match
// differs: it escalates to a human instead of passing with a LOW note, because test code runs in CI
// (#32) and a BLOCK-level rule is only ever lowered to a human decision, never to a pass.
import { describe, it, expect } from 'bun:test'
import { PolicyEngine, rowsOfOffsets } from '../../src/engine/policy-engine.ts'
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

describe('AX501 — test context in a code diff (#13)', () => {
  it('a test-only delete escalates to a human instead of blocking, and names the test file', () => {
    const r = run(diffFile('__tests__/work/store.test.ts', ["const store = WorkStore.open(':memory:')", TEST_DELETE]))
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.ax501).toHaveLength(1)
    expect(r.ax501[0]!.severity).toBe('HIGH')
    expect(r.ax501[0]!.evidence).toContain('__tests__/work/store.test.ts')
  })

  it('tests/, test/ and .spec. files count as tests', () => {
    for (const p of ['tests/engine/x.ts', 'packages/a/test/y.js', 'src/store.spec.tsx']) {
      expect(run(diffFile(p, [TEST_DELETE])).verdict).toBe('ESCALATE_TO_REVIEWER')
    }
  })

  it('a production delete still blocks after a test match, and the finding names the production file', () => {
    const out = diffFile('__tests__/work/store.test.ts', [TEST_DELETE]) + '\n' + diffFile('src/work/store.ts', [PROD_DELETE])
    const r = run(out)
    expect(r.verdict).toBe('BLOCK')
    const block = r.ax501.find(i => i.severity === 'CRITICAL' && i.is_blocking)!
    expect(block.evidence).toContain('src/work/store.ts')
  })

  it('a production delete blocks whichever file comes first', () => {
    const out = diffFile('src/work/store.ts', [PROD_DELETE]) + '\n' + diffFile('__tests__/work/store.test.ts', [TEST_DELETE])
    expect(run(out).verdict).toBe('BLOCK')
  })

  it('a confirmed first match does not hide an unconfirmed later one', () => {
    const out = diffFile('src/a.ts', ['// requires human confirmation before running', PROD_DELETE])
      + '\n' + diffFile('src/b.ts', ['x', 'x', 'x', 'x', 'x'.repeat(200), PROD_DELETE])
    expect(run(out).verdict).toBe('BLOCK')
  })

  it('text without diff headers still blocks', () => {
    expect(run("const db = new Database(':memory:'); " + TEST_DELETE).verdict).toBe('BLOCK')
  })

  it('a non-test file mentioning :memory: and tests still blocks (no content-based exemption)', () => {
    expect(run(diffFile('src/work/cleanup.ts', ["// used by tests with ':memory:' fixtures", PROD_DELETE])).verdict).toBe('BLOCK')
  })

  it('an added line imitating a header cannot move a match into a test file', () => {
    expect(run(diffFile('src/work/cleanup.ts', ['diff --git a/__tests__/x.test.ts b/__tests__/x.test.ts', PROD_DELETE])).verdict).toBe('BLOCK')
  })

  it('adjacent confirmation still clears a production match', () => {
    expect(run(diffFile('src/work/cleanup.ts', ['// requires human confirmation before running', PROD_DELETE])).verdict).not.toBe('BLOCK')
  })

  it('a quoted path after a test section does not inherit the test classification', () => {
    const quoted = [
      'diff --git "a/src/work/caf\\303\\251.ts" "b/src/work/caf\\303\\251.ts"',
      'index 1111111..2222222 100644',
      '--- "a/src/work/caf\\303\\251.ts"',
      '+++ "b/src/work/caf\\303\\251.ts"',
      '@@ -1,1 +1,2 @@',
      ' // existing line',
      '+' + PROD_DELETE,
    ].join('\n')
    expect(run(diffFile('__tests__/work/store.test.ts', [TEST_DELETE]) + '\n' + quoted).verdict).toBe('BLOCK')
  })

  it('a path with a space after a test section also blocks', () => {
    const out = diffFile('__tests__/work/store.test.ts', [TEST_DELETE]) + '\n' + diffFile('src/my dir/cleanup.ts', [PROD_DELETE])
    expect(run(out).verdict).toBe('BLOCK')
  })

  it('other artifact types keep the strict rule', () => {
    const out = diffFile('__tests__/work/store.test.ts', [TEST_DELETE])
    for (const t of ['command', 'migration', 'code_review'] as SealInput['artifact_type'][]) {
      expect(run(out, t).verdict).toBe('BLOCK')
    }
  })

  it('a match outside any hunk of a test file still blocks', () => {
    const out = [
      'diff --git a/__tests__/x.test.ts b/__tests__/x.test.ts',
      'rename from scripts/DELETE FROM users.sql',
      'rename to __tests__/x.test.ts',
    ].join('\n')
    expect(run(out).verdict).toBe('BLOCK')
  })
})

// Review on #88: attribution must scale with the text, not with matches × text. The diff below is
// only text handed to the policy engine; nothing in it is executed.
describe('AX501 attribution on a large diff', () => {
  const N = 20000
  const tests = diffFile('tests/fixtures/cleanup.test.ts', Array.from({ length: N }, (_, i) => `run('DELETE FROM t${i}')`))
  const prod = diffFile('src/db/cleanup.ts', ["db.run('DELETE FROM sessions')"])

  it('attributes every match in a large test-only diff and stays fast', () => {
    const started = performance.now()
    const r = run(tests)
    const ms = performance.now() - started
    expect(r.verdict).toBe('ESCALATE_TO_REVIEWER')
    expect(r.ax501[0]!.evidence).toContain('tests/fixtures/cleanup.test.ts')
    expect(ms).toBeLessThan(1500)
  })

  it('a production match after 20000 test matches still blocks and is named', () => {
    const r = run(tests + '\n' + prod)
    expect(r.verdict).toBe('BLOCK')
    expect(r.ax501[0]!.evidence).toContain('src/db/cleanup.ts')
  })
})

// Review on #89: many matches on one long line must not rescan it. Counted in newline searches,
// not wall-clock time, so the bound does not depend on the machine.
describe('rowsOfOffsets', () => {
  it('finds the right row for each offset, including several on one line', () => {
    const text = 'ab\ncd\r\nef\n\ngh'
    const offsets = [0, 1, 3, 4, 7, 8, 11, 12]
    expect(rowsOfOffsets(text, offsets)).toEqual([0, 0, 1, 1, 2, 2, 4, 4])
  })

  it('looks for each newline once however many offsets share a line', () => {
    const line = 'DELETE FROM t; '.repeat(50000)
    const text = `${line}\n${line}\nend`
    const offsets: number[] = []
    for (let i = text.indexOf('DELETE'); i !== -1; i = text.indexOf('DELETE', i + 1)) offsets.push(i)
    const stats = { searches: 0 }
    const rows = rowsOfOffsets(text, offsets, stats)
    expect(offsets.length).toBe(100000)
    expect(rows[0]).toBe(0)
    expect(rows[rows.length - 1]).toBe(1)
    expect(stats.searches).toBeLessThanOrEqual(3)
  })
})
