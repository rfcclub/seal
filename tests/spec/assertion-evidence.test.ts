import { describe, it, expect } from 'bun:test'
import { mkdtempSync, readFileSync, writeFileSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { bunFailures, checkTestPinsBehavior } from '../../src/spec/mutation-probe.ts'

// Each source below has one mutation that runs (`true` -> `false`) besides the arrow-function
// mutations that break the syntax. Under the gate, the test fails in a way that is not its own
// assertion; output-text evidence counts each of these as a kill.
const bun = process.argv0.includes('bun') ? process.execPath : 'bun'

function probe(name: string, source: string, extra: Record<string, unknown> = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'seal-assert-ev-'))
  const testFile = join(dir, name)
  writeFileSync(testFile, source)
  return { dir, testFile, run: () => checkTestPinsBehavior({ test_file: testFile, run_command: [bun, ['test', testFile]], workdir: dir, ...extra }) }
}

describe('mutation probe: kills come from the test\'s own assertions (bun)', () => {
  it('an assertion failure inside a tool the test runs is not a kill', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-assert-ev-'))
    const compiler = join(dir, 'compiler.mjs')
    writeFileSync(compiler, "import assert from 'node:assert'\nassert.fail('compiler internal invariant violation')\n")
    const testFile = join(dir, 'build.test.ts')
    const source = `import { test } from 'bun:test'
import { spawnSync } from 'node:child_process'
const gate = true
test('builds', () => {
  if (gate) return
  const r = spawnSync(process.execPath, [${JSON.stringify(compiler)}], { encoding: 'utf8' })
  process.stderr.write(r.stderr)
  throw new Error('compiler crashed')
})
`
    writeFileSync(testFile, source)
    const res = await checkTestPinsBehavior({ test_file: testFile, run_command: [bun, ['test', testFile]], workdir: dir })
    expect(res).toMatchObject({ skipped: true })
    expect(readFileSync(testFile, 'utf-8')).toBe(source)
  }, 30_000)

  it('assertion text printed only on the mutated path is not a kill', async () => {
    const { run } = probe('prints.test.ts', "import { test } from 'bun:test'\nconst gate = true\ntest('prints', () => { if (gate) return; console.error('AssertionError: expected one to be zero'); throw new Error('later') })\n")
    expect(await run()).toMatchObject({ skipped: true })
  }, 30_000)

  it('a non-assertion error whose message starts with AssertionError is not a kill', async () => {
    const { run } = probe('named.test.ts', "import { test } from 'bun:test'\nconst gate = true\ntest('named', () => { if (gate) return; throw new Error('AssertionError: not really') })\n")
    expect(await run()).toMatchObject({ skipped: true })
  }, 30_000)

  it('an assertion the test catches and prints, before failing on something else, is not a kill', async () => {
    const { run } = probe('caught.test.ts', "import { test, expect } from 'bun:test'\nconst gate = true\ntest('caught', () => { if (gate) return; try { expect(1).toStrictEqual(0) } catch (e) { console.error(e) } throw new Error('boom') })\n")
    expect(await run()).toMatchObject({ skipped: true })
  }, 30_000)

  it('a failing expect of the test itself pins, also through .not and .resolves', async () => {
    const { run } = probe('own.test.ts', "import { test, expect } from 'bun:test'\ntest('own', async () => { expect(1 + 2).toBe(3); expect(5).not.toBe(4); await expect(Promise.resolve('ok')).resolves.toBe('ok') })\n")
    expect(await run()).toEqual({ pinned: true, survivors: [] })
  }, 30_000)

  it('an error evaluating an expectation, such as matcher misuse, is not a kill', async () => {
    const { run } = probe('misuse.test.ts', "import { test, expect } from 'bun:test'\nconst gate = true\ntest('misuse', () => { if (gate) return; expect(1).toHaveLength(1) })\n")
    expect(await run()).toMatchObject({ skipped: true })
  }, 30_000)

  it('a custom matcher that throws is not a kill; one that reports a failed check is', async () => {
    const explode = "expect.extend({ toExplode() { throw new Error('matcher infrastructure failed') } })\n"
    const extend = "expect.extend({ toBeOk(x) { return { pass: x === 'ok', message: () => 'not ok' } } })\n"
    const throws = probe('explode.test.ts', "import { test, expect } from 'bun:test'\n" + explode + "const gate = true\ntest('explode', () => { if (gate) return; expect(1).toExplode() })\n")
    expect(await throws.run()).toMatchObject({ skipped: true })
    const fails = probe('ok.test.ts', "import { test, expect } from 'bun:test'\n" + extend + "const gate = true\ntest('ok', () => { expect(gate ? 'ok' : 'no').toBeOk() })\n")
    // Newer Bun puts extended matchers where the preload can wrap them, so their failed checks count;
    // where it cannot (Bun 1.3 in CI), they stay unmarked and the probe is inconclusive, never a false kill.
    const res = await fails.run()
    if ('skipped' in res) expect(res.reason).toContain('no failed test failed on its own assertion')
    else expect(res).toEqual({ pinned: true, survivors: [] })
  }, 30_000)

  it('in a run of several files, a failed check in another file does not credit the probed file', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-assert-ev-'))
    const target = join(dir, 'target.test.ts')
    const other = join(dir, 'other.test.ts')
    // The target never checks gate itself; the other file fails its own expect whenever the target is mutated.
    writeFileSync(target, "import { test } from 'bun:test'\nconst gate = true\ntest('target', () => { if (gate) return; throw new Error('not an assertion') })\n")
    writeFileSync(other, `import { test, expect } from 'bun:test'\nimport { readFileSync } from 'node:fs'\ntest('other', () => { expect(readFileSync(${JSON.stringify(target)}, 'utf8').includes('const gate = true')).toBe(true) })\n`)
    const res = await checkTestPinsBehavior({ test_file: target, run_command: [bun, ['test', other, target]], workdir: dir })
    expect(res).toMatchObject({ skipped: true })
    expect((res as { reason: string }).reason).toContain('another test file')
  }, 30_000)

  it('in a run of several files, a failed check in the probed file still pins', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-assert-ev-'))
    const target = join(dir, 'target.test.ts')
    const other = join(dir, 'other.test.ts')
    writeFileSync(target, "import { test, expect } from 'bun:test'\ntest('target', () => { expect(1 + 2).toBe(3) })\n")
    writeFileSync(other, "import { test, expect } from 'bun:test'\ntest('other', () => { expect(1).toBe(1) })\n")
    const res = await checkTestPinsBehavior({ test_file: target, run_command: [bun, ['test', other, target]], workdir: dir })
    expect(res).toEqual({ pinned: true, survivors: [] })
  }, 30_000)

  it('output-text evidence can still be asked for, and keeps its known limitation', async () => {
    const { run } = probe('named.test.ts', "import { test } from 'bun:test'\nconst gate = true\ntest('named', () => { if (gate) return; throw new Error('AssertionError: not really') })\n", { assertion_evidence: 'output-text' })
    expect(await run()).toEqual({ pinned: true, survivors: [] })
  }, 30_000)

  it('bun evidence with a runner that is not bun test is inconclusive', async () => {
    const { dir, testFile } = probe('x.test.ts', "const gate = true\n")
    const res = await checkTestPinsBehavior({ test_file: testFile, run_command: [bun, ['run', testFile]], workdir: dir, assertion_evidence: 'bun' })
    expect(res).toMatchObject({ skipped: true })
  })

  it('a runner that never reports a marked failure gives no kill', async () => {
    const { dir, testFile } = probe('fake.test.ts', 'expect(add(1, 2)).toBe(3) // guard')
    const original = readFileSync(testFile, 'utf-8')
    const res = await checkTestPinsBehavior({
      test_file: testFile, run_command: ['bun', ['test', testFile]], workdir: dir,
      _runTest: async (_d, _c, args) => {
        expect(args[1]).toBe('--preload')
        return readFileSync(testFile, 'utf-8') === original
          ? { exit_code: 0, output: '(pass) adds' }
          : { exit_code: 1, output: 'error: expect(received).toBe(expected)\n(fail) adds' }
      },
    })
    expect(res).toMatchObject({ skipped: true })
  })
})

describe('bunFailures', () => {
  const mark = 'SEAL-ASSERT-test'
  it('takes the last error line before each (fail) line as that test\'s error, under the file Bun names', () => {
    const out = [
      'a.test.ts:',
      `error: ${mark} target expect(received).toBe(expected)`,
      'error: boom',
      '(fail) caught [0.1ms]',
      `error: ${mark} target expect(received).toBe(expected)`,
      '',
      'Expected: 2',
      '(fail) own [0.1ms]',
      'error: left over',
      '(pass) fine',
      '(fail) no error line',
      'sub/b.test.ts:',
      `error: ${mark} elsewhere expect(received).toBe(expected)`,
      '(fail) other [0.1ms]',
    ].join('\n')
    expect(bunFailures(out, mark)).toEqual([
      { test: 'caught', file: 'a.test.ts', error: 'boom', own_assertion: false, in_target: false },
      { test: 'own', file: 'a.test.ts', error: `${mark} target expect(received).toBe(expected)`, own_assertion: true, in_target: true },
      { test: 'no error line', file: 'a.test.ts', error: '', own_assertion: false, in_target: false },
      { test: 'other', file: 'sub/b.test.ts', error: `${mark} elsewhere expect(received).toBe(expected)`, own_assertion: true, in_target: false },
    ])
  })
})
