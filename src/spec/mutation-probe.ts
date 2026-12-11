import { existsSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'fs'
import { execFile } from 'child_process'
import { randomUUID } from 'crypto'
import { tmpdir } from 'os'
import { basename, join, resolve } from 'path'
import { promisify } from 'util'

const execFileAsync = promisify(execFile)

/**
 * test_exercises() Level 2b — mutation probe.
 *
 * A test that still passes after a single-point mutation of its own source does not
 * actually pin the behavior it claims to cover. We breed each mutation in isolation,
 * rerun the test, and if any mutation survives (test still green) we report the test as
 * unpinned → SPEC_UNTESTED during spec coverage.
 *
 * This is the "mutation-survives => test does not pin behavior" rule from the debug/harness
 * design. It is deliberately static, single-point, and fast (≤ a handful per task).
 */

export type MutationResult =
  | { pinned: true; survivors: string[] }
  | { pinned: false; survivors: string[] }

export type MutationProbeOutcome =
  | MutationResult
  | { skipped: true; reason: string }

export interface MutationProbeOpts {
  /** absolute path to the test source file to probe */
  test_file: string
  /** command + args that run just this one test, e.g. ['bun', ['test', 'tests/x.test.ts']] */
  run_command: [string, string[]]
  /** cwd for the command */
  workdir: string
  /** optional: stop after this many surviving mutations (0 = report all) */
  cap?: number
  /** optional: per-run timeout for the default runner (default 60s) */
  timeout_ms?: number
  /** optional: output that proves a failing run was an assertion failure (default: DEFAULT_FAILURE_PATTERN); only used for `output-text` evidence */
  failure_pattern?: RegExp
  /**
   * optional: how a failing mutation run is shown to be an assertion failure of the test itself.
   * `bun` loads a preload that marks failures of the test's own `expect` matchers with a fresh
   * nonce for every run, and counts a kill only when Bun reports a failed test whose error is such
   * a marked failure. `output-text` reads the output for `failure_pattern`. The default, `auto`, is
   * `bun` when `run_command` is `bun test …` and `output-text` otherwise.
   */
  assertion_evidence?: AssertionEvidence
  /** override exec for tests (inject a fake runTest); `error` marks a runner failure, not a test failure */
  _runTest?: (workdir: string, cmd: string, args: string[]) => Promise<RunResult>
}

export type AssertionEvidence = 'auto' | 'bun' | 'output-text'

interface RunResult { exit_code: number; output: string; error?: string }

// eslint-disable-next-line no-control-regex
const stripAnsi = (text: string) => text.replace(/\x1b\[[0-9;]*m/g, '')

/**
 * Limitation: this is evidence read from output text, so it shows that *an* assertion failed, not
 * whose. A failing mutation run counts as a kill if any line matches, including assertion text the
 * test prints only on the mutated path and assertion failures inside a tool the test runs (a child
 * process whose own `AssertionError` is forwarded to the output). Exact attribution needs a
 * structured per-assertion report from the runner; for `bun test` the probe gets one from its
 * preload (`assertion_evidence: 'bun'`, the default there), see `bunAssertionPreload`.
 *
 * A diagnostic line of a failed assertion: node:assert and Vitest print `AssertionError: …`,
 * Bun prints `error: expect(received)…` and Jest `expect(received)…`. Anchored to the line start,
 * so the same words in a test name (`(fail) …`, `× …`, `FAIL … > …`) or in a source excerpt
 * (`2| …`) are not evidence; neither is a runner's generic failure line such as Bun's `(fail)`.
 */
export const DEFAULT_FAILURE_PATTERN = /^\s*(?:error: )?(?:AssertionError\b|expect\(received\))/m

/**
 * Source of the Bun preload the probe loads in `bun` mode. It wraps every matcher of `expect(x)`
 * and `expect(x).not` (and through them `.resolves` and `.rejects`, and matchers added later with
 * `expect.extend`) so that a failed check's message starts with `mark`, then `target` when the
 * failing expect was called from `target` (by the error's stack) or `elsewhere`. Errors evaluating a
 * check, such as matcher misuse or an error a custom matcher throws, are left unmarked. The mark is a fresh nonce for every run and appears nowhere but in
 * this file, which lives in a temporary directory that is removed after the run, so a child process
 * the test starts, or text the test prints, cannot produce it unless an `expect` of this test process
 * failed.
 */
export function bunAssertionPreload(mark: string, target?: string): string {
  return `import { expect } from 'bun:test';
const mark = ${JSON.stringify(mark)};
const target = ${JSON.stringify(target ?? null)};
// Only an evaluated expectation that failed is marked: Bun words those \`expect(received)…\`, built-in
// and custom matchers alike. Misuse (a value without a length, a non-function for toThrow) and an
// error a custom matcher throws are errors evaluating the check, not a failed check, and stay unmarked.
// The mark says whether the failing expect was called from the probed file, by the error's own stack.
const tag = error => {
  if (!(error instanceof Error)) return;
  const message = String(error.message);
  if (message.startsWith(mark) || !message.startsWith('expect(')) return;
  const where = target !== null && String(error.stack).includes(target) ? 'target' : 'elsewhere';
  error.message = mark + ' ' + where + ' ' + message;
};
const wrapped = Symbol('seal-assert');
const wrap = proto => {
  if (!proto) return;
  for (const key of Object.getOwnPropertyNames(proto)) {
    const d = Object.getOwnPropertyDescriptor(proto, key);
    if (!d || typeof d.value !== 'function' || key === 'constructor' || d.value[wrapped]) continue;
    const matcher = d.value;
    const value = function (...args) {
      try {
        const out = Reflect.apply(matcher, this, args);
        return out && typeof out.then === 'function' ? out.then(v => v, e => { tag(e); throw e; }) : out;
      } catch (e) { tag(e); throw e; }
    };
    value[wrapped] = true;
    Object.defineProperty(proto, key, { ...d, value });
  }
};
const wrapAll = () => { const probe = expect(0); wrap(Object.getPrototypeOf(probe)); wrap(Object.getPrototypeOf(probe.not)); };
wrapAll();
// Matchers added by expect.extend are wrapped too, so their failed checks count like built-in ones.
const extend = expect.extend.bind(expect);
expect.extend = matchers => { const out = extend(matchers); wrapAll(); return out; };
`
}

export interface BunFailure {
  test: string
  /** The test file Bun names above the failure, as Bun prints it (relative to the run's directory). */
  file?: string
  error: string
  /** The reported error is a marked failed check of this run. */
  own_assertion: boolean
  /** ...and the failing expect was called from the probed file, by the error's stack. */
  in_target: boolean
}

/**
 * Reads the failed tests of a `bun test` run from its output. Bun prints each failing test's error
 * after everything the test printed, and then the test's `(fail) name` line, so the last `error:`
 * line before a `(fail)` line is the error that failed that test. The failure is the test's own
 * assertion only if that line starts with the run's mark. A marked error the test caught and printed
 * comes earlier in the block, so it is not mistaken for the reason the test failed.
 */
export function bunFailures(output: string, mark: string): BunFailure[] {
  const failures: BunFailure[] = []
  let lastError: string | undefined
  let file: string | undefined
  for (const raw of stripAnsi(output).split('\n')) {
    const line = raw.replace(/\r$/, '')
    // Bun names each test file on a line of its own before that file's results.
    const header = /^(\S+\.(?:test|spec|_test|_spec)\.[cm]?[jt]sx?):$/.exec(line) ?? /^(\S+\.[cm]?[jt]sx?):$/.exec(line)
    if (header) { file = header[1]; lastError = undefined; continue }
    if (line.startsWith('error: ')) { lastError = line.slice('error: '.length); continue }
    const result = /^\((pass|fail|skip|todo)\) (.*?)(?: \[[\d.]+m?s\])?$/.exec(line)
    if (!result) continue
    if (result[1] === 'fail') {
      const error = lastError ?? ''
      failures.push({
        test: result[2], ...(file !== undefined ? { file } : {}), error,
        own_assertion: error.startsWith(`${mark} `), in_target: error.startsWith(`${mark} target `),
      })
    }
    lastError = undefined
  }
  return failures
}

const realpathOr = (p: string) => { try { return realpathSync(p) } catch { return p } }

const isBunTest = (cmd: string, args: string[]) => /^bun(?:\.exe)?$/i.test(basename(cmd)) && args[0] === 'test'

/** Single-point mutation operators. Each returns a list of mutated sources. */
export function breedMutations(source: string): string[] {
  const mutations: string[] = []

  // 1. expect(a).toBe(b)  ⇄  expect(a).not.toBe(b)
  //    plus other toXxx assertions flipped to their negation.
  const assertFlip = source.replace(
    /expect\(((?:[^()]|\([^()]*\))*)\)\.(to(?:Be|Equal|Match|Contain|BeDefined|BeTruthy|BeFalsy))\(([^)]*)\)/g,
    (_m, expr, method, arg) => `expect(${expr}).not.${method}(${arg})`,
  )
  if (assertFlip !== source) mutations.push(assertFlip)

  // 2. ===  ⇄  !==
  const notEquals = source.replace(/([^\s!<>])\s*===\s*([^\s,;()]+)/g, '$1 !== $2')
  if (notEquals !== source) mutations.push(notEquals)
  const equals = source.replace(/([^\s!<>])\s*!==\s*([^\s,;()]+)/g, '$1 === $2')
  if (equals !== source) mutations.push(equals)

  // 3. boolean literal true ⇄ false
  const trueToFalse = source.replace(/\btrue\b/g, 'false')
  if (trueToFalse !== source) mutations.push(trueToFalse)
  const falseToTrue = source.replace(/\bfalse\b/g, 'true')
  if (falseToTrue !== source) mutations.push(falseToTrue)

  // 4. numeric literal +1 (first integer ≥ 0, excluding 0 and 1 to avoid trivial)
  const numMatch = source.match(/\b([2-9]|\d{2,})\b/)
  if (numMatch) {
    const n = parseInt(numMatch[1], 10)
    mutations.push(source.replace(numMatch[1], String(n + 1)))
  }

  // 5. relational operator >  ⇄  <=  ; <  ⇄  >=
  const ltReverse = source.replace(/([^\s!<>])\s*<\s*=\s*([^\s,;()]+)/g, '$1 > $2')
  if (ltReverse !== source) mutations.push(ltReverse)
  const gtToLt = source.replace(/([^\s!<>])\s*>\s*([^\s,;()]+)/g, '$1 < $2')
  if (gtToLt !== source) mutations.push(gtToLt)

  // de-dup
  return [...new Set(mutations)]
}

async function defaultRunTest(
  workdir: string,
  cmd: string,
  args: string[],
  timeoutMs = 60_000,
  env?: NodeJS.ProcessEnv,
): Promise<RunResult> {
  try {
    const { stdout, stderr } = await execFileAsync(cmd, args, { cwd: workdir, timeout: timeoutMs, env })
    return { exit_code: 0, output: `${stdout}\n${stderr}` }
  } catch (e) {
    const err = e as { code?: number | string; killed?: boolean; signal?: string | null; stdout?: string; stderr?: string; message?: string }
    const output = `${err.stdout ?? ''}\n${err.stderr ?? ''}`
    // A numeric exit code is the test failing — a "killed" mutation. A string code (ENOENT),
    // a kill (how a timeout ends) or no code means the runner itself failed.
    if (typeof err.code === 'number' && !err.killed && !err.signal) return { exit_code: err.code, output }
    return { exit_code: 1, output, error: err.killed || err.signal ? `runner timed out or was killed (${err.signal ?? 'killed'})` : `runner failed: ${err.message ?? err.code}` }
  }
}

/**
 * Probe whether the test truly pins behavior. Unpinned (any surviving mutation) ⇒ a
 * candidate for SPEC_UNTESTED during spec coverage.
 *
 * Approach: temporarily swap the on-disk test source with each mutation, run the test
 * command (which points at the REAL test path so relative imports stay valid), then
 * restore the original in `finally`. On any error the restore still runs — we never leave
 * a mutated file behind.
 */
export async function checkTestPinsBehavior(opts: MutationProbeOpts): Promise<MutationProbeOutcome> {
  const { test_file, run_command, workdir, cap, _runTest } = opts

  if (!test_file || !existsSync(test_file)) {
    return { skipped: true, reason: `test file does not exist: ${test_file}` }
  }
  if (!run_command || run_command.length !== 2 || !run_command[0]) {
    return { skipped: true, reason: 'no run_command provided' }
  }
  if (!existsSync(workdir)) {
    return { skipped: true, reason: `workdir does not exist: ${workdir}` }
  }

  const [cmd, args] = run_command
  const mode = opts.assertion_evidence ?? 'auto'
  if (mode !== 'auto' && mode !== 'bun' && mode !== 'output-text') {
    return { skipped: true, reason: `unknown assertion_evidence: ${String(mode)}` }
  }
  const bunMode = mode === 'bun' || (mode === 'auto' && isBunTest(cmd, args))
  if (bunMode && args[0] !== 'test') {
    return { skipped: true, reason: "assertion_evidence 'bun' needs run_command to be bun test …" }
  }
  // Bun's GitHub Actions annotations change its output, so they are turned off for the probe's runs.
  const bunEnv = { ...process.env, GITHUB_ACTIONS: undefined }
  const runTest = _runTest ?? ((dir: string, c: string, a: string[]) => defaultRunTest(dir, c, a, opts.timeout_ms, bunMode ? bunEnv : undefined))
  const original = readFileSync(test_file, 'utf-8')
  const mutations = breedMutations(original)

  if (mutations.length === 0) {
    return { skipped: true, reason: 'no mutation operators applied to this test source' }
  }

  // The probed file as Bun names it in stacks (its real path) and above its results (relative to workdir).
  const targetPath = realpathOr(resolve(workdir, test_file))
  const isTarget = (file: string | undefined) => file !== undefined && realpathOr(resolve(workdir, file)) === targetPath
  // In bun mode every run gets its own preload and nonce, in a directory removed right after it.
  const run = async (): Promise<RunResult & { mark?: string }> => {
    if (!bunMode) return runTest(workdir, cmd, args)
    const temp = mkdtempSync(join(tmpdir(), 'seal-assert-'))
    const mark = `SEAL-ASSERT-${randomUUID()}`
    const preload = join(temp, 'seal-assert-preload.js')
    writeFileSync(preload, bunAssertionPreload(mark, targetPath), 'utf-8')
    try {
      return { ...(await runTest(workdir, cmd, [args[0], '--preload', preload, ...args.slice(1)])), mark }
    } finally {
      rmSync(temp, { recursive: true, force: true })
    }
  }

  // A kill only means something if the unmutated test runs and passes.
  const baseline = await run()
  if (baseline.error) return { skipped: true, reason: `inconclusive: baseline ${baseline.error}` }
  if (baseline.exit_code !== 0) {
    return { skipped: true, reason: `inconclusive: baseline test fails unmutated (exit ${baseline.exit_code})` }
  }
  // If the passing test already prints text that looks like an assertion failure, that text in a
  // failing mutation run proves nothing: the probe cannot tell a kill from logged output.
  const failurePattern = opts.failure_pattern ?? DEFAULT_FAILURE_PATTERN
  if (!bunMode && failurePattern.test(stripAnsi(baseline.output))) {
    return { skipped: true, reason: 'inconclusive: the passing baseline already prints assertion-failure text' }
  }

  const survivors: string[] = []
  const unproven: string[] = []
  let kills = 0

  for (const mutated of mutations) {
    writeFileSync(test_file, mutated, 'utf-8') // swap in the mutation
    let probe: RunResult & { mark?: string }
    try {
      probe = await run()
    } finally {
      writeFileSync(test_file, original, 'utf-8') // always restore, even on throw
    }
    if (probe.error) return { skipped: true, reason: `inconclusive: mutation run ${probe.error}` }
    if (probe.exit_code === 0) {
      survivors.push(mutated)
      if (cap && survivors.length >= cap) break
      continue
    }
    // A failing run is a kill only if it looks like a failed assertion. A missing tool, a crash
    // or a mutation that breaks the syntax also exits nonzero; such runs are not counted.
    if (bunMode) {
      // A kill needs a failed test of the probed file, by Bun's file line and by the failing expect's
      // stack, whose own reported error is a marked failed check. A marked failure anywhere else in a
      // run of several files does not credit this file.
      const failed = probe.exit_code === 1 ? bunFailures(probe.output, probe.mark!) : []
      if (failed.some(f => f.own_assertion && f.in_target && isTarget(f.file))) kills++
      else if (failed.some(f => f.own_assertion)) unproven.push(`exit ${probe.exit_code}, a failed check came only from another test file`)
      else unproven.push(failed.length > 0 ? `exit ${probe.exit_code}, no failed test failed on its own assertion` : `exit ${probe.exit_code}`)
      continue
    }
    if (probe.exit_code === 1 && failurePattern.test(stripAnsi(probe.output))) kills++
    else unproven.push(`exit ${probe.exit_code}`)
  }

  if (survivors.length > 0) return { pinned: false, survivors }
  if (kills === 0) {
    return { skipped: true, reason: `inconclusive: no mutation run failed with assertion-failure evidence (${unproven.join(', ')})` }
  }
  return { pinned: true, survivors: [] }
}

/** Format surviving mutations as an evidence snippet for SPEC_UNTESTED. */
export function mutationSurvivorEvidence(survivors: string[]): string {
  if (survivors.length === 0) return ''
  const first = survivors[0].trim()
  // collapse whitespace for compact evidence
  const compact = first.replace(/\s+/g, ' ').slice(0, 160)
  return `mutation survived (test still passed after flipping an assertion): ${compact}`
}