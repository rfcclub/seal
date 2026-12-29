import { describe, expect, it } from 'bun:test'
import { sha256Json } from '../../src/execution/receipt.js'
import { sha256Bytes, runVerifier, type VerifierIO, type VerifierJob } from '../../src/formal/adapter.js'
import { gdpWiredAdapter, type GdpWiredOptions } from '../../src/formal/adapters/gdp-wired.js'

const bytes = (s: string) => new TextEncoder().encode(s)
const source = '/project/Counter.kt'
const harness = '/operator/Replay.kt'
const witness = ['increment(2)']
const property = 'never_over_cap'
const files = new Map([[source, bytes('class Counter')], [harness, bytes('fun main() {}')],
  ['/operator/kotlinc', bytes('compiler')], ['/operator/java', bytes('runtime')], ['/host/replay.jar', bytes('jar')]])
const digest = (path: string) => sha256Bytes(files.get(path)!)
const job: VerifierJob = {
  contract: { id: 'counter', sha256: 'a'.repeat(64) },
  target: { revision: 'test', language: 'kotlin', files: [{ path: source, sha256: digest(source) }] },
  properties: [property], limits: { timeout_ms: 10000 }, cwd: '/project',
}
const config = {
  targetSha256: digest(source), propertyId: property, witnessSha256: sha256Json(witness),
  harnessPath: harness, harnessSha256: digest(harness), compiler: '/operator/kotlinc',
  java: '/operator/java', compilerSha256: digest('/operator/kotlinc'), javaSha256: digest('/operator/java'),
  mainClass: 'ReplayKt', forbiddenObservation: 'count=2',
}
async function scenario(over: {
  config?: Partial<typeof config>; uncontained?: boolean; output?: string; compileFails?: boolean;
  timeout?: boolean; omitConfig?: boolean; fakeReplayed?: boolean; changed?: boolean;
  staleJar?: boolean; cwd?: string;
} = {}) {
  const calls: string[] = []
  const io: VerifierIO = {
    containment: { filesystem: over.uncontained ? 'shared' : 'isolated', network: 'none' },
    now: () => 0, workdir: () => '/work/replay',
    readFile: p => {
      if (over.changed && p === source && calls.includes(config.java)) return bytes('changed')
      if (over.staleJar && p === '/work/replay/kotlin-replay-0.jar') return bytes('stale jar')
      const value = p === '/project/Replay.kt' ? files.get(harness) : files.get(p)
      if (!value) throw Object.assign(Error('missing'), { code: 'ENOENT' })
      return value
    },
    snapshotFile: () => ({ path: '/host/replay.jar', sha256: digest('/host/replay.jar') }),
    exec: async (command, args, opts) => {
      calls.push(command)
      expect(opts.timeout_ms).toBeGreaterThan(0)
      let stdout = '', exit_code = 0
      if (command === 'gdp-wired-check') exit_code = 2
      else if (command === 'gdp-wired' && args[0] !== 'help') {
        exit_code = 1
        stdout = JSON.stringify({ rules: [{ file: source, ok: true, laws: [{
          name: property, verdict: 'broken', run: witness, ...(over.fakeReplayed ? { replayed: 'claimed' } : {}),
        }] }] })
      } else if (command === config.compiler) {
        expect(args).toContain(source)
        expect(args).toContain(over.config?.harnessPath ?? harness)
        exit_code = over.compileFails ? 1 : 0
      } else if (command === config.java) {
        expect(args).toEqual(['-cp', '/host/replay.jar', 'ReplayKt'])
        stdout = over.output ?? 'count=2'
      }
      return { command, args, stdout, stderr: '', exit_code, timed_out: command === config.java && !!over.timeout, duration_ms: 1 }
    },
  }
  const options: GdpWiredOptions = { version: '0.73.0', kotlinReplay: over.omitConfig ? [] : [{ ...config, ...over.config }] }
  const result = await runVerifier(gdpWiredAdapter(options), { ...job, cwd: over.cwd ?? job.cwd }, io, { allow_uncontained: true })
  if (result.status !== 'ran') throw Error(JSON.stringify(result))
  return { result: result.evidence.results[0], calls, artifacts: result.evidence.reproducibility.artifacts }
}
describe('operator-pinned Kotlin replay', () => {
  it('confirms only after compile and observed violation, with bound artifact', async () => {
    const { result, calls, artifacts } = await scenario()
    expect(calls.slice(-2)).toEqual([config.compiler, config.java])
    expect(result.status).toBe('COUNTEREXAMPLE_CONFIRMED')
    expect(result.counterexample?.sha256).toBe(artifacts?.find(a => a.ref === result.counterexample?.artifact_ref)?.sha256)
  })
  it('keeps a corrected observation, bare success, timeout and compile failure unknown', async () => {
    for (const over of [{ output: 'count=1' }, { output: 'true' }, { timeout: true }, { compileFails: true }]) {
      expect((await scenario(over)).result.status).toBe('UNKNOWN')
    }
  })
  it('refuses mismatched pins, missing config, or uncontained execution without starting Kotlin', async () => {
    for (const over of [{ uncontained: true }, { omitConfig: true }, { config: { witnessSha256: 'b'.repeat(64) } },
      { config: { harnessSha256: 'b'.repeat(64) } }, { config: { targetSha256: 'b'.repeat(64) } },
      { config: { propertyId: 'other' } }, { config: { harnessPath: '/project/Replay.kt' } }]) {
      const { result, calls } = await scenario(over)
      expect(result.status).toBe('UNKNOWN')
      expect(calls).not.toContain(config.compiler)
    }
  })
  it('refuses a pre-existing replay jar before compiling', async () => {
    const { result, calls } = await scenario({ staleJar: true })
    expect(result.status).toBe('UNKNOWN')
    expect(calls).not.toContain(config.compiler)
    expect(calls).not.toContain(config.java)
  })
  it('refuses a harness beside the target even when the working directory is elsewhere', async () => {
    const { result, calls } = await scenario({ cwd: '/unrelated', config: { harnessPath: '/project/Replay.kt' } })
    expect(result.status).toBe('UNKNOWN')
    expect(calls).not.toContain(config.compiler)
    expect(calls).not.toContain(config.java)
  })
  it('does not accept an upstream replay claim as a substitute for configured Kotlin replay', async () => {
    expect((await scenario({ omitConfig: true, fakeReplayed: true })).result.status).toBe('UNKNOWN')
  })
  it('invalidates positive evidence when the target changes during the run', async () => {
    expect((await scenario({ changed: true })).result.status).toBe('INVALID_EVIDENCE')
  })
})

// Opt-in integration: only execute through an operator-supplied contained executor.
// The executor is responsible for immutable inputs, isolation, and process cleanup.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { nodeVerifierIO } from '../../src/formal/adapter.js'

const sandbox = process.env.SEAL_KOTLIN_CONTAINED_EXECUTOR
const kotlinc = process.env.SEAL_KOTLINC
const jvm = process.env.SEAL_JAVA
it.skipIf(!sandbox || !kotlinc || !jvm)('runs the typed witness on actual broken and corrected Kotlin targets', async () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'seal-kotlin-')))
  const project = join(root, 'project'), operator = join(root, 'operator')
  mkdirSync(project)
  mkdirSync(operator)
  const target = join(project, 'Counter.kt'), harnessPath = join(operator, 'Replay.kt')
  writeFileSync(harnessPath, 'fun main() { val counter = Counter(); counter.add(2); println("count=" + counter.count) }')
  const host = nodeVerifierIO()
  try {
    for (const broken of [true, false]) {
      writeFileSync(target, 'class Counter { var count = 0; fun add(n: Int) { ' +
        (broken ? 'count += n' : 'if (count + n <= 1) count += n') + ' } }')
      const work = join(root, broken ? 'broken' : 'corrected')
      mkdirSync(work)
      const io: VerifierIO = {
        ...host, containment: { filesystem: 'isolated', network: 'none' }, workdir: () => work,
        exec: async (command, args, opts) => {
          if (command === kotlinc || command === jvm) return host.exec(sandbox!, [root, command, ...args], opts)
          const stdout = command === 'gdp-wired' && args[0] !== 'help' ? JSON.stringify({
            rules: [{ file: target, ok: true, laws: [{ name: property, verdict: 'broken', run: witness }] }],
          }) : ''
          return { command, args, stdout, stderr: '', exit_code: command === 'gdp-wired-check' ? 2 : stdout ? 1 : 0, timed_out: false, duration_ms: 1 }
        },
      }
      const hash = (path: string) => sha256Bytes(host.readFile(path))
      const adapter = gdpWiredAdapter({ version: '0.73.0', kotlinReplay: [{
        ...config, targetSha256: hash(target), harnessPath, harnessSha256: hash(harnessPath),
        compiler: kotlinc!, compilerSha256: hash(kotlinc!), java: jvm!, javaSha256: hash(jvm!),
      }] })
      const result = await runVerifier(adapter, { ...job, cwd: project, limits: { timeout_ms: 60000 },
        target: { ...job.target, files: [{ path: target, sha256: hash(target) }] } }, io)
      expect(result.status).toBe('ran')
      if (result.status !== 'ran') throw Error(JSON.stringify(result))
      if (result.runs.at(-1)?.exit_code !== 0) throw Error(JSON.stringify(result.runs.at(-1)))
      expect(result.runs.at(-1)?.stdout.trim()).toBe(broken ? 'count=2' : 'count=0')
      expect(result.evidence.results[0].status).toBe(broken ? 'COUNTEREXAMPLE_CONFIRMED' : 'UNKNOWN')
    }
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
}, 120000)
