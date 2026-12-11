import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { chmodSync, closeSync, constants, fstatSync, lstatSync, mkdtempSync, openSync, readFileSync, realpathSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path'
import { sha256Json } from '../execution/receipt.js'
import {
  FORMAL_EVIDENCE_SCHEMA, FORMAL_STATUSES, parseFormalEvidence,
  type FormalEvidenceKind, type FormalPropertyResult, type FormalVerificationEvidence,
} from './evidence.js'

/**
 * What an adapter can honestly claim. Seal reads this to label evidence, never to trust it:
 * an adapter is an untrusted evidence producer, and only the formal gate's checks
 * (an independent checker, a replayed counterexample, the policy's hashes) decide.
 */
export interface VerifierCapability {
  adapter_id: string
  /** The external tool's name, as it goes into the evidence's prover field. */
  tool: string
  /** source_proof only when the tool proves the code itself; a proof about a rule or model read from the code is model_proof. */
  evidence_kind: FormalEvidenceKind
  languages: string[]
  /** external: works when the user installs the tool. prototype: partial. unsupported: listed so nobody assumes it works. */
  status: 'external' | 'prototype' | 'unsupported'
  /** Whether a proof the tool finds is checked by something other than the search that found it. */
  proof_checking: 'independent_checker' | 'proof_search_only' | 'none'
  supported_constructs: string[]
  unsupported_constructs: string[]
  /** Standing limits of the tool; every piece of evidence it produces carries them as assumptions. */
  limitations: string[]
  /** Required for model_proof: what separates what was proven from the code. */
  implementation_gap?: string
}

export interface VerifierJob {
  contract: { id: string; sha256: string }
  target: { revision: string; language: string; files: Array<{ path: string; sha256: string }> }
  /** Property ids the contract requires; the adapter maps each to a tool result. */
  properties: string[]
  /** A bound on the whole run, every tool call included. */
  limits: { timeout_ms: number; max_output_bytes?: number }
  /** Adapter options. They are part of the configuration hash, so a change shows in the evidence. */
  options?: Record<string, string | number | boolean>
  cwd?: string
}

export interface ToolRun {
  command: string
  args: string[]
  exit_code: number | null
  stdout: string
  stderr: string
  timed_out: boolean
  duration_ms: number
  /** Set when the tool could not be started, or its output passed the cap. */
  error?: string
}

export interface ExecOptions {
  timeout_ms: number
  max_output_bytes: number
  cwd?: string
  /** Aborted when the job ends: the tool and everything it started must stop. runVerifier always sets it. */
  signal?: AbortSignal
}

/**
 * The sandbox the host runs tools in, as the host declares it. Seal cannot check it, so only the
 * host's own executor states it; an adapter never does. Without an isolated filesystem and no
 * network, a producer can read or write outside its job, and its output is not contained.
 */
export interface Containment { filesystem: 'isolated' | 'shared'; network: 'none' | 'open' }

export interface RunVerifierOptions {
  /** Run a producer through an executor that does not isolate it. The evidence then says so in its assumptions. */
  allow_uncontained?: boolean
}

/** How an adapter reaches the outside world. Tests pass a fake; nothing else is touched. */
export interface VerifierIO {
  exec(command: string, args: string[], opts: ExecOptions): Promise<ToolRun>
  readFile(path: string): Uint8Array
  /** A fresh directory for this run's certificates and counterexamples. */
  workdir(): string
  now(): number
  /**
   * Copies one regular file that lies inside root to a read-only place the producer cannot reach,
   * and returns that copy's path and the digest of its bytes. Throws for a link, a directory, a
   * file outside root, or one that changes while it is copied. Checkers are given the copy.
   */
  snapshotFile(path: string, root: string): { path: string; sha256: string }
  /** What isolation the host gives the tools it runs. Missing means none. */
  containment?: Containment
}

export interface AdapterContext {
  job: VerifierJob
  version: string
  workdir: string
  io: VerifierIO
  /** Milliseconds left in the job's bound. Adapters pass it to every tool call. */
  remaining(): number
  max_output_bytes: number
}

export interface AdapterOutput {
  results: FormalPropertyResult[]
  invocation: { command: string; args: string[] }
  assumptions?: string[]
  artifacts?: Array<{ ref: string; sha256: string }>
  runs: ToolRun[]
}

export type Discovery = { available: true; version: string } | { available: false; reason: string }

export interface VerifierAdapter {
  capability: VerifierCapability
  /** Whether the tool is installed, and the version that goes into the evidence. */
  discover(io: VerifierIO): Promise<Discovery>
  verify(ctx: AdapterContext): Promise<AdapterOutput>
}

export type VerifierRunResult =
  | { status: 'ran'; adapter: string; evidence: FormalVerificationEvidence; runs: ToolRun[]; workdir: string }
  /** The tool is optional and not installed, or the adapter is listed as unsupported. No evidence is made. */
  | { status: 'skipped'; adapter: string; reason: string }
  /** The job itself is wrong. */
  | { status: 'error'; adapter: string; reason: string }

const HEX64 = /^[0-9a-f]{64}$/
const MAX_TIMEOUT_MS = 3_600_000
const MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024

const contained = (c: Containment | undefined): boolean => c?.filesystem === 'isolated' && c?.network === 'none'

/** Settles with the promise's value, or with timeout() once ms have passed. The promise itself is abandoned, not stopped. */
function within<T>(p: Promise<T>, ms: number, timeout: () => T): Promise<T> {
  return new Promise<T>((res, rej) => {
    const timer = setTimeout(() => res(timeout()), Math.max(0, ms))
    p.then(v => { clearTimeout(timer); res(v) }, e => { clearTimeout(timer); rej(e) })
  })
}
const DEFAULT_MAX_OUTPUT = 8 * 1024 * 1024

/** The digest that goes into target.sha256: every file of the target, by path, so a policy can name it. */
export function targetDigest(files: ReadonlyArray<{ path: string; sha256: string }>): string {
  return sha256Json([...files].map(f => ({ path: f.path, sha256: f.sha256 })).sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0)))
}

export function sha256Bytes(bytes: Uint8Array | string): string {
  return createHash('sha256').update(bytes).digest('hex')
}

export function validateJob(job: VerifierJob): string | undefined {
  const s = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
  if (!job || typeof job !== 'object') return 'job is not an object'
  if (!s(job.contract?.id) || !HEX64.test(String(job.contract?.sha256))) return 'contract needs id and a SHA-256 hex digest'
  if (!s(job.target?.revision) || !s(job.target?.language)) return 'target needs revision and language'
  if (!Array.isArray(job.target.files) || job.target.files.length === 0) return 'target needs at least one file'
  for (const f of job.target.files) if (!s(f?.path) || !HEX64.test(String(f?.sha256))) return 'each target file needs a path and a SHA-256 hex digest'
  if (new Set(job.target.files.map(f => f.path)).size !== job.target.files.length) return 'a target file is listed twice'
  if (!Array.isArray(job.properties) || job.properties.length === 0 || !job.properties.every(s)) return 'properties must be non-empty strings'
  if (new Set(job.properties).size !== job.properties.length) return 'a property is listed twice'
  const t = job.limits?.timeout_ms
  if (!Number.isInteger(t) || t < 1 || t > MAX_TIMEOUT_MS) return `limits.timeout_ms must be an integer from 1 to ${MAX_TIMEOUT_MS}`
  const m = job.limits.max_output_bytes
  if (m !== undefined && (!Number.isInteger(m) || m < 1024)) return 'limits.max_output_bytes must be an integer of at least 1024'
  if (job.options !== undefined) {
    if (!job.options || typeof job.options !== 'object' || Array.isArray(job.options)) return 'options must be an object'
    for (const v of Object.values(job.options)) if (!['string', 'number', 'boolean'].includes(typeof v)) return 'option values must be strings, numbers or booleans'
  }
  return undefined
}

const known = (s: unknown): boolean => (FORMAL_STATUSES as readonly unknown[]).includes(s)

/** Hashes every target file as the run sees it. Returns why the target cannot be used, if it cannot. */
function measureTarget(job: VerifierJob, io: VerifierIO): string | undefined {
  for (const f of job.target.files) {
    const path = job.cwd && !isAbsolute(f.path) ? resolve(job.cwd, f.path) : f.path
    let bytes: Uint8Array
    try { bytes = io.readFile(path) } catch (e) { return `target file ${f.path} could not be read: ${msg(e)}` }
    if (sha256Bytes(bytes) !== f.sha256) return `target file ${f.path} does not match its declared hash`
  }
  return undefined
}

/** One result per property. A refutation wins; any other disagreement is a tool error, never the first answer. */
function pickResult(property_id: string, found: FormalPropertyResult[]): FormalPropertyResult | undefined {
  if (found.length === 0) return undefined
  const refuted = found.find(r => r.status === 'COUNTEREXAMPLE_CONFIRMED')
  if (refuted) return refuted
  if (found.some(r => sha256Json(r) !== sha256Json(found[0]))) {
    return { property_id, status: 'TOOL_ERROR', detail: `the adapter reported conflicting results: ${found.map(r => String(r.status)).join(', ')}` }
  }
  return found[0]
}

/**
 * Runs one adapter on one job and bundles what it reports as formal-verification evidence.
 * The run is bounded by the job's timeout; a tool that is not installed is skipped, never
 * an error, so external tools stay optional. Every required property gets exactly one
 * result: what the adapter said, or UNKNOWN / TIMEOUT / TOOL_ERROR when it said nothing usable.
 */
export async function runVerifier(adapter: VerifierAdapter, job: VerifierJob, io: VerifierIO = nodeVerifierIO(), opts: RunVerifierOptions = {}): Promise<VerifierRunResult> {
  const cap = adapter.capability
  const id = cap.adapter_id
  const bad = validateJob(job)
  if (bad) return { status: 'error', adapter: id, reason: bad }
  if (cap.status === 'unsupported') return { status: 'skipped', adapter: id, reason: `${id} is listed as unsupported` }
  if (!cap.languages.includes(job.target.language)) return { status: 'error', adapter: id, reason: `${id} does not support ${job.target.language}` }
  if (cap.evidence_kind === 'model_proof' && !cap.implementation_gap) return { status: 'error', adapter: id, reason: `${id} makes model proofs but states no implementation gap` }
  const isContained = contained(io.containment)
  if (!isContained && !opts.allow_uncontained) {
    return { status: 'error', adapter: id, reason: 'the executor does not isolate the verifier\'s filesystem and network; run it in a contained executor, or pass allow_uncontained to accept that risk' }
  }

  const started = io.now()
  const deadline = started + job.limits.timeout_ms
  const remaining = () => Math.max(0, deadline - io.now())
  const max_output_bytes = job.limits.max_output_bytes ?? DEFAULT_MAX_OUTPUT
  // One bound for the whole job, enforced here and not by the adapter: every tool call gets at most the
  // time left, and when the job ends, for any reason, every tool it started through this IO is stopped.
  const stop = new AbortController()
  const guarded: VerifierIO = {
    ...io,
    exec: (command, args, o) => {
      const left = remaining()
      if (left <= 0 || stop.signal.aborted) {
        return Promise.resolve({ command, args: [...args], exit_code: null, stdout: '', stderr: '', timed_out: true, duration_ms: 0, error: 'the job\'s bound had passed' })
      }
      return io.exec(command, args, { ...o, timeout_ms: Math.max(1, Math.min(o.timeout_ms, left)), signal: stop.signal })
    },
  }
  try {
    let found: Discovery
    const late = Symbol('late')
    try {
      const d = await within<Discovery | typeof late>(adapter.discover(guarded), remaining(), () => late)
      if (d === late) return { status: 'error', adapter: id, reason: `discovery passed the job bound of ${job.limits.timeout_ms} ms` }
      found = d
    } catch (e) { found = { available: false, reason: `discovery failed: ${msg(e)}` } }
    if (!found.available) return { status: 'skipped', adapter: id, reason: found.reason }
    // The declared hashes name the target in the evidence, so they must be the bytes the tool reads.
    const unusable = measureTarget(job, io)
    if (unusable) return { status: 'error', adapter: id, reason: unusable }
    return await finishRun(adapter, job, io, guarded, found.version, { deadline, remaining, max_output_bytes, isContained })
  } finally {
    stop.abort()
  }
}

async function finishRun(
  adapter: VerifierAdapter, job: VerifierJob, io: VerifierIO, guarded: VerifierIO, version: string,
  b: { deadline: number; remaining: () => number; max_output_bytes: number; isContained: boolean },
): Promise<VerifierRunResult> {
  const cap = adapter.capability
  const id = cap.adapter_id
  const { deadline, max_output_bytes } = b
  const found = { version }
  const workdir = io.workdir()
  let out: AdapterOutput
  let failure: string | undefined
  let cutOff = false
  const late = Symbol('late')
  try {
    const v = await within<AdapterOutput | typeof late>(
      adapter.verify({ job, version, workdir, io: guarded, max_output_bytes, remaining: b.remaining }), b.remaining(), () => late)
    if (v === late) { cutOff = true; out = { results: [], invocation: { command: cap.tool, args: [] }, runs: [] } } else out = v
  } catch (e) {
    failure = msg(e)
    out = { results: [], invocation: { command: cap.tool, args: [] }, runs: [] }
  }
  const timedOut = cutOff || out.runs.some(r => r.timed_out) || io.now() > deadline
  const changed = measureTarget(job, io)

  const results: FormalPropertyResult[] = job.properties.map(property_id => {
    if (failure) return { property_id, status: 'TOOL_ERROR', detail: `the adapter failed: ${failure}` }
    const r = pickResult(property_id, out.results.filter(x => x && x.property_id === property_id))
    if (cutOff) return { property_id, status: 'TIMEOUT', detail: `the adapter did not finish within the job's ${job.limits.timeout_ms} ms bound` }
    if (!r) return timedOut
      ? { property_id, status: 'TIMEOUT', detail: `the run passed its ${job.limits.timeout_ms} ms bound` }
      : { property_id, status: 'UNKNOWN', detail: 'the tool reported nothing for this property' }
    if (!known(r.status)) return { property_id, status: 'TOOL_ERROR', detail: `the adapter reported an unknown status: ${String(r.status)}` }
    if (changed && (r.status === 'PROVEN_CHECKED' || r.status === 'COUNTEREXAMPLE_CONFIRMED')) {
      return { property_id, status: 'INVALID_EVIDENCE', detail: `the target changed while the verifier ran (${changed})` }
    }
    return structuredClone(r)
  })

  const assumptions = [...new Set([
    ...cap.limitations, ...(out.assumptions ?? []),
    ...(b.isContained ? [] : ['the verifier ran without an isolated filesystem or network, so its output is not contained and counts only once a trusted checker confirms it']),
  ])]
  const evidence: FormalVerificationEvidence = {
    schema: FORMAL_EVIDENCE_SCHEMA,
    evidence_kind: cap.evidence_kind,
    contract: { id: job.contract.id, sha256: job.contract.sha256 },
    target: { revision: job.target.revision, sha256: targetDigest(job.target.files), language: job.target.language },
    prover: {
      name: cap.tool,
      version: found.version,
      configuration_sha256: sha256Json({ adapter: id, options: job.options ?? {}, limits: { timeout_ms: job.limits.timeout_ms, max_output_bytes } }),
    },
    invocation: { command: out.invocation.command, args: [...out.invocation.args], timeout_ms: job.limits.timeout_ms },
    assumptions,
    scope: { properties: [...job.properties], files: job.target.files.map(f => f.path) },
    results,
    reproducibility: {
      replay_command: [out.invocation.command, ...out.invocation.args].join(' '),
      environment_sha256: sha256Json({ adapter: id, tool: cap.tool, version: found.version, language: job.target.language }),
      artifacts: [...(out.artifacts ?? [])].sort((a, b) => (a.ref < b.ref ? -1 : a.ref > b.ref ? 1 : 0)),
    },
    ...(cap.evidence_kind === 'model_proof' ? { trust_boundary: { implementation_gap: cap.implementation_gap! } } : {}),
  }
  const check = parseFormalEvidence(evidence)
  if ('error' in check) return { status: 'error', adapter: id, reason: `the adapter's output is not valid evidence: ${check.error}` }
  return { status: 'ran', adapter: id, evidence: check.evidence, runs: out.runs, workdir }
}

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e))

/**
 * Real processes: no shell, a hard kill of the tool and everything it started at the bound, and a cap
 * on what is read back. It gives no filesystem or network sandbox and says so, so runVerifier refuses
 * it unless the caller accepts that; a host with a real sandbox supplies its own VerifierIO.
 */
export function nodeVerifierIO(): VerifierIO {
  return {
    exec: spawnBounded,
    readFile: p => readFileSync(p),
    workdir: () => mkdtempSync(join(tmpdir(), 'seal-verifier-')),
    now: () => Date.now(),
    snapshotFile: snapshotRegularFile,
    containment: { filesystem: 'shared', network: 'open' },
  }
}

/** Copies one regular file inside root, opened without following links, to a fresh read-only directory. */
export function snapshotRegularFile(path: string, root: string): { path: string; sha256: string } {
  // The directory must be this run's own: a link at its place could point at an earlier run's certificates.
  const rootStat = lstatSync(root)
  if (rootStat.isSymbolicLink()) throw new Error(`${root} is a link, not this run's own directory`)
  if (!rootStat.isDirectory()) throw new Error(`${root} is not a directory`)
  const realRoot = realpathSync(root)
  if (realRoot !== join(realpathSync(dirname(resolve(root))), basename(resolve(root)))) throw new Error(`${root} resolves through a link to ${realRoot}`)
  const before = lstatSync(path)
  if (!before.isFile()) throw new Error(`${path} is not a regular file`)
  const real = realpathSync(path)
  const rel = relative(realRoot, real)
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) throw new Error(`${path} is outside ${root}`)
  if (before.size > MAX_SNAPSHOT_BYTES) throw new Error(`${path} is larger than ${MAX_SNAPSHOT_BYTES} bytes`)
  const fd = openSync(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0))
  let bytes: Buffer
  try {
    const opened = fstatSync(fd)
    if (!opened.isFile() || opened.ino !== before.ino || opened.dev !== before.dev) throw new Error(`${path} was replaced while it was opened`)
    bytes = readFileSync(fd)
    const after = fstatSync(fd)
    if (after.size !== bytes.length || after.mtimeMs !== opened.mtimeMs) throw new Error(`${path} changed while it was copied`)
  } finally {
    closeSync(fd)
  }
  const rootAfter = lstatSync(root)
  if (rootAfter.isSymbolicLink() || rootAfter.ino !== rootStat.ino || rootAfter.dev !== rootStat.dev) throw new Error(`${root} was replaced while the certificate was copied`)
  const dir = mkdtempSync(join(tmpdir(), 'seal-snapshot-'))
  const copy = join(dir, 'snapshot')
  writeFileSync(copy, bytes, { mode: 0o400, flag: 'wx' })
  chmodSync(copy, 0o400)
  chmodSync(dir, 0o500)
  return { path: copy, sha256: sha256Bytes(bytes) }
}

export function spawnBounded(command: string, args: string[], opts: ExecOptions): Promise<ToolRun> {
  const start = Date.now()
  return new Promise(resolve => {
    const run: ToolRun = { command, args: [...args], exit_code: null, stdout: '', stderr: '', timed_out: false, duration_ms: 0 }
    let bytes = 0
    let done = false
    let child: ReturnType<typeof spawn> | undefined
    let timer: ReturnType<typeof setTimeout> | undefined
    // The tool runs in its own process group, so a kill reaches whatever it started too.
    const killAll = () => {
      const pid = child?.pid
      if (pid === undefined) return
      try { process.kill(-pid, 'SIGKILL') } catch { try { child!.kill('SIGKILL') } catch { /* already gone */ } }
    }
    const onAbort = () => { if (!run.error) run.error = 'aborted: the job ended'; killAll() }
    const finish = () => {
      if (done) return
      done = true
      if (timer) clearTimeout(timer)
      opts.signal?.removeEventListener('abort', onAbort)
      killAll() // what the tool left running when it exited
      run.duration_ms = Date.now() - start
      resolve(run)
    }
    if (opts.signal?.aborted) {
      run.error = 'aborted: the job ended'
      finish()
      return
    }
    try {
      child = spawn(command, args, { cwd: opts.cwd, shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (e) {
      run.error = `could not start ${command}: ${msg(e)}`
      finish()
      return
    }
    opts.signal?.addEventListener('abort', onAbort, { once: true })
    timer = setTimeout(() => { run.timed_out = true; killAll() }, Math.max(1, opts.timeout_ms))
    const take = (key: 'stdout' | 'stderr') => (chunk: Buffer) => {
      bytes += chunk.length
      if (bytes > opts.max_output_bytes) {
        if (!run.error) run.error = `output passed ${opts.max_output_bytes} bytes`
        killAll()
        return
      }
      run[key] += chunk.toString('utf8')
    }
    const c = child
    c.stdout?.on('data', take('stdout'))
    c.stderr?.on('data', take('stderr'))
    c.on('error', e => { run.error = `could not start ${command}: ${msg(e)}`; finish() })
    c.on('close', code => { if (!done) run.exit_code = code; finish() })
  })
}
