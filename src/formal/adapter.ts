import { spawn } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join, resolve } from 'node:path'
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

export interface ExecOptions { timeout_ms: number; max_output_bytes: number; cwd?: string }

/** How an adapter reaches the outside world. Tests pass a fake; nothing else is touched. */
export interface VerifierIO {
  exec(command: string, args: string[], opts: ExecOptions): Promise<ToolRun>
  readFile(path: string): Uint8Array
  /** A fresh directory for this run's certificates and counterexamples. */
  workdir(): string
  now(): number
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
export async function runVerifier(adapter: VerifierAdapter, job: VerifierJob, io: VerifierIO = nodeVerifierIO()): Promise<VerifierRunResult> {
  const cap = adapter.capability
  const id = cap.adapter_id
  const bad = validateJob(job)
  if (bad) return { status: 'error', adapter: id, reason: bad }
  if (cap.status === 'unsupported') return { status: 'skipped', adapter: id, reason: `${id} is listed as unsupported` }
  if (!cap.languages.includes(job.target.language)) return { status: 'error', adapter: id, reason: `${id} does not support ${job.target.language}` }
  if (cap.evidence_kind === 'model_proof' && !cap.implementation_gap) return { status: 'error', adapter: id, reason: `${id} makes model proofs but states no implementation gap` }

  const started = io.now()
  const deadline = started + job.limits.timeout_ms
  const max_output_bytes = job.limits.max_output_bytes ?? DEFAULT_MAX_OUTPUT
  let found: Discovery
  try { found = await adapter.discover(io) } catch (e) { found = { available: false, reason: `discovery failed: ${msg(e)}` } }
  if (!found.available) return { status: 'skipped', adapter: id, reason: found.reason }
  // The declared hashes name the target in the evidence, so they must be the bytes the tool reads.
  const unusable = measureTarget(job, io)
  if (unusable) return { status: 'error', adapter: id, reason: unusable }

  const workdir = io.workdir()
  let out: AdapterOutput
  let failure: string | undefined
  try {
    out = await adapter.verify({ job, version: found.version, workdir, io, max_output_bytes, remaining: () => Math.max(0, deadline - io.now()) })
  } catch (e) {
    failure = msg(e)
    out = { results: [], invocation: { command: cap.tool, args: [] }, runs: [] }
  }
  const timedOut = out.runs.some(r => r.timed_out) || io.now() > deadline
  const changed = measureTarget(job, io)

  const results: FormalPropertyResult[] = job.properties.map(property_id => {
    if (failure) return { property_id, status: 'TOOL_ERROR', detail: `the adapter failed: ${failure}` }
    const r = pickResult(property_id, out.results.filter(x => x && x.property_id === property_id))
    if (!r) return timedOut
      ? { property_id, status: 'TIMEOUT', detail: `the run passed its ${job.limits.timeout_ms} ms bound` }
      : { property_id, status: 'UNKNOWN', detail: 'the tool reported nothing for this property' }
    if (!known(r.status)) return { property_id, status: 'TOOL_ERROR', detail: `the adapter reported an unknown status: ${String(r.status)}` }
    if (changed && (r.status === 'PROVEN_CHECKED' || r.status === 'COUNTEREXAMPLE_CONFIRMED')) {
      return { property_id, status: 'INVALID_EVIDENCE', detail: `the target changed while the verifier ran (${changed})` }
    }
    return structuredClone(r)
  })

  const assumptions = [...new Set([...cap.limitations, ...(out.assumptions ?? [])])]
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

/** Real processes: no shell, a hard kill at the bound, and a cap on what is read back. */
export function nodeVerifierIO(): VerifierIO {
  return {
    exec: spawnBounded,
    readFile: p => readFileSync(p),
    workdir: () => mkdtempSync(join(tmpdir(), 'seal-verifier-')),
    now: () => Date.now(),
  }
}

export function spawnBounded(command: string, args: string[], opts: ExecOptions): Promise<ToolRun> {
  const start = Date.now()
  return new Promise(resolve => {
    const run: ToolRun = { command, args: [...args], exit_code: null, stdout: '', stderr: '', timed_out: false, duration_ms: 0 }
    let bytes = 0
    let done = false
    const finish = () => {
      if (done) return
      done = true
      clearTimeout(timer)
      run.duration_ms = Date.now() - start
      resolve(run)
    }
    let child: ReturnType<typeof spawn>
    try {
      child = spawn(command, args, { cwd: opts.cwd, shell: false, stdio: ['ignore', 'pipe', 'pipe'] })
    } catch (e) {
      run.error = `could not start ${command}: ${msg(e)}`
      finish()
      return
    }
    const timer = setTimeout(() => { run.timed_out = true; child.kill('SIGKILL') }, Math.max(1, opts.timeout_ms))
    const take = (key: 'stdout' | 'stderr') => (chunk: Buffer) => {
      bytes += chunk.length
      if (bytes > opts.max_output_bytes) {
        if (!run.error) run.error = `output passed ${opts.max_output_bytes} bytes`
        child.kill('SIGKILL')
        return
      }
      run[key] += chunk.toString('utf8')
    }
    child.stdout?.on('data', take('stdout'))
    child.stderr?.on('data', take('stderr'))
    child.on('error', e => { run.error = `could not start ${command}: ${msg(e)}`; finish() })
    child.on('close', code => { if (!done) run.exit_code = code; finish() })
  })
}
