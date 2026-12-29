import { join, relative, resolve, isAbsolute, extname, dirname } from 'node:path'
import { sha256Json } from '../../execution/receipt.js'
import type { FormalPropertyResult } from '../evidence.js'
import { sha256Bytes, type AdapterContext, type AdapterOutput, type ToolRun, type VerifierAdapter, type VerifierCapability, type VerifierIO } from '../adapter.js'

/**
 * gdp-wired (https://github.com/monotykamary/gdp-wired) as an external, optional verifier.
 * Seal does not vendor or rewrite it: the user installs it, pins its version, and Seal
 * runs its CLI and maps its JSON. The shapes read here are those of gdp-wired 0.66's
 * `check --json` (core/cli.ts: RuleOut, LawOut) and `gdp-wired-check --json`
 * (interchange/check.ts: Report).
 */
export interface GdpWiredOptions {
  /** The pinned gdp-wired version. The CLI prints none, so the evidence carries this one. */
  version: string
  /** Command that runs `gdp-wired`, e.g. `npx` with binArgs ['gdp-wired'], or the path to the bin. */
  bin?: string
  binArgs?: string[]
  /** Command that runs the kernel-only certificate checker `gdp-wired-check`. */
  checkBin?: string
  checkBinArgs?: string[]
  /** Supplied by the trusted host, never discovered in a reviewed repository. */
  kotlinReplay?: KotlinReplayConfig[]
}

/** A trusted harness encodes the exact typed witness and prints its observed result. */
export interface KotlinReplayConfig {
  targetSha256: string
  propertyId: string
  witnessSha256: string
  harnessPath: string
  harnessSha256: string
  compiler: string
  compilerSha256: string
  java: string
  javaSha256: string
  mainClass: string
  forbiddenObservation: string
}

export const GDP_WIRED_CAPABILITY: VerifierCapability = {
  adapter_id: 'gdp-wired',
  tool: 'gdp-wired',
  evidence_kind: 'model_proof',
  languages: ['typescript', 'java', 'kotlin', 'python', 'ruby', 'elixir', 'go', 'rust', 'swift', 'c', 'cpp'],
  status: 'external',
  proof_checking: 'independent_checker',
  supported_constructs: [
    'stateful rules read from a class, service or state machine (budgets, caps, windows, workflows, permissions)',
    'laws stated as gdp: law comments over the code\'s own names, including old(x), result and failed',
    'certificates checked again by the kernel alone (gdp-wired-check)',
  ],
  unsupported_constructs: [
    'code the extractor refuses; it names the reason and Seal reports UNSUPPORTED',
    'heap structure and aliasing outside the rule\'s state',
    'concurrency between steps',
  ],
  limitations: [
    'gdp-wired proves laws of the rule it reads from the code; the rule is checked against the code by running both, not proven equal to it',
    'numbers follow the rule\'s model; floating point and machine-integer overflow are outside it unless the rule states them',
    'library calls the extractor answers or leaves out are assumptions of the rule',
  ],
  implementation_gap: 'the proof is about the rule gdp-wired reads from the source; the rule is tested against the code by running both, not proven equivalent',
}

interface LawOut {
  name: string
  verdict: 'proven' | 'broken' | 'unknown' | 'not read'
  run?: string[]
  replayed?: string
  why?: string
  assumes?: string[]
  cert?: string
  stopped?: true
  termination?: { kind: 'wall-deadline' | 'work-exhausted'; phase: string }
}
interface AssumptionLedgerOut {
  reachability?: { inferredAssumes?: string[] }
  unprovedFnFacts?: string[]
  environment?: string[]
}
interface RuleOut {
  file: string
  entry?: string
  ok: boolean
  refusals: Array<{ where: string; what: string }>
  laws: LawOut[]
  assumptions?: AssumptionLedgerOut
}
interface CheckReport { kind?: string; accepted: boolean; claims: Array<{ name: string; accepted: boolean; why?: string }>; malformed?: string }

const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v)
const stringList = (v: unknown): string[] => Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x.trim() !== '') : []

function readCheckOutput(stdout: string): RuleOut[] | undefined {
  let doc: unknown
  try { doc = JSON.parse(stdout) } catch { return undefined }
  if (!isObj(doc) || !Array.isArray(doc.rules)) return undefined
  const rules: RuleOut[] = []
  for (const r of doc.rules) {
    if (!isObj(r) || !Array.isArray(r.laws)) return undefined
    const laws = r.laws.filter((l): l is LawOut => isObj(l) && typeof l.name === 'string' && typeof l.verdict === 'string')
    const ledger = isObj(r.assumptions)
      ? {
          reachability: isObj(r.assumptions.reachability)
            ? { inferredAssumes: stringList(r.assumptions.reachability.inferredAssumes) }
            : undefined,
          unprovedFnFacts: stringList(r.assumptions.unprovedFnFacts),
          environment: stringList(r.assumptions.environment),
        }
      : undefined
    rules.push({
      file: String(r.file ?? ''),
      ...(typeof r.entry === 'string' ? { entry: r.entry } : {}),
      ok: r.ok === true,
      refusals: Array.isArray(r.refusals) ? r.refusals.filter(isObj).map(x => ({ where: String(x.where ?? ''), what: String(x.what ?? '') })) : [],
      laws,
      ...(ledger ? { assumptions: ledger } : {}),
    })
  }
  return rules
}

function isCheckReport(v: unknown): v is CheckReport {
  return isObj(v) && typeof v.accepted === 'boolean' && Array.isArray(v.claims)
}

/**
 * Supports both gdp-wired 0.66's single Report object and gdp-wired 0.73+'s array of
 * `{ file, report }` entries emitted by `gdp-wired-check --json <cert...>`.
 */
function readCertReport(stdout: string, targetFile?: string): CheckReport | undefined {
  let doc: unknown
  try { doc = JSON.parse(stdout) } catch { return undefined }
  if (isCheckReport(doc)) return doc
  if (!Array.isArray(doc) || doc.length === 0) return undefined
  const entries = doc.filter((item): item is { file?: unknown; report: CheckReport } => isObj(item) && isCheckReport(item.report))
  if (entries.length === 0) return undefined
  if (targetFile) {
    const match = entries.find(e => typeof e.file === 'string' && resolve(e.file) === resolve(targetFile))
    if (match) return match.report
  }
  return entries.length === 1 ? entries[0].report : undefined
}

const excerpt = (s: string) => s.trim().slice(0, 300)
const failedRun = (r: ToolRun) => r.error ?? (excerpt(r.stderr) || `exit code ${String(r.exit_code)}`)

export function gdpWiredAdapter(options: GdpWiredOptions): VerifierAdapter {
  const bin = options.bin ?? 'gdp-wired'
  const binArgs = options.binArgs ?? []
  const checkBin = options.checkBin ?? 'gdp-wired-check'
  const checkBinArgs = options.checkBinArgs ?? []

  return {
    capability: GDP_WIRED_CAPABILITY,

    async discover(io: VerifierIO) {
      if (typeof options.version !== 'string' || options.version.trim() === '') {
        return { available: false, reason: 'gdp-wired needs a pinned version; its CLI prints none' }
      }
      const probe = await io.exec(bin, [...binArgs, 'help'], { timeout_ms: 30_000, max_output_bytes: 1024 * 1024 })
      if (probe.error || probe.timed_out || probe.exit_code !== 0) return { available: false, reason: `gdp-wired is not installed or did not start: ${failedRun(probe)}` }
      const checker = await io.exec(checkBin, [...checkBinArgs], { timeout_ms: 30_000, max_output_bytes: 1024 * 1024 })
      // With no files the checker prints its usage and exits 2; anything else means it is missing.
      if (checker.error || checker.timed_out || checker.exit_code !== 2) return { available: false, reason: `gdp-wired-check is not installed or did not start: ${failedRun(checker)}` }
      return { available: true, version: options.version }
    },

    async verify(ctx: AdapterContext): Promise<AdapterOutput> {
      const { job, io } = ctx
      const certDir = join(ctx.workdir, 'certificates')
      const perLawMs = Math.max(1, Math.min(Number(job.options?.law_ms ?? 10_000), ctx.remaining()))
      const args = [...binArgs, 'check', ...job.target.files.map(f => f.path), '--json', '--no-propose', '--ms', String(perLawMs), '--cert', certDir]
      if (typeof job.options?.entry === 'string') args.push('--entry', job.options.entry)
      const invocation = { command: bin, args }
      const runs: ToolRun[] = []
      const main = await io.exec(bin, args, { timeout_ms: ctx.remaining(), max_output_bytes: ctx.max_output_bytes, cwd: job.cwd })
      runs.push(main)
      if (main.timed_out) {
        return { invocation, runs, results: job.properties.map(property_id => ({ property_id, status: 'TIMEOUT', detail: `gdp-wired passed the ${job.limits.timeout_ms} ms bound` })) }
      }
      const rules = main.error ? undefined : readCheckOutput(main.stdout)
      if (!rules) {
        return { invocation, runs, results: job.properties.map(property_id => ({ property_id, status: 'TOOL_ERROR', detail: `gdp-wired gave no readable result: ${failedRun(main)}` })) }
      }

      const assumptions: string[] = []
      const artifacts: Array<{ ref: string; sha256: string }> = []
      for (const r of rules) {
        for (const x of r.refusals) assumptions.push(`left out by the extractor in ${r.file}: ${x.where}: ${x.what}`)
        for (const a of r.assumptions?.reachability?.inferredAssumes ?? []) assumptions.push(`${r.file}: reachability assumes ${a}`)
        for (const f of r.assumptions?.unprovedFnFacts ?? []) assumptions.push(`${r.file}: unproved fn fact ${f}`)
        for (const envA of r.assumptions?.environment ?? []) assumptions.push(`${r.file}: environment assumes ${envA}`)
      }

      const results: FormalPropertyResult[] = []
      for (const property_id of job.properties) {
        const laws = rules.flatMap(r => r.laws.filter(l => l.name === property_id).map(law => ({ law, file: r.file })))
        if (laws.length === 0) {
          results.push({ property_id, status: 'UNKNOWN', detail: 'the code states no law with this name; the contract and the code do not match' })
          continue
        }
        if (laws.length > 1) {
          results.push({ property_id, status: 'UNKNOWN', detail: `${laws.length} laws share this name, so the result cannot be attributed` })
          continue
        }
        const { law, file } = laws[0]
        for (const a of law.assumes ?? []) assumptions.push(`${property_id}: ${a}`)
        results.push(await judgeLaw(property_id, law, file, ctx, runs, artifacts))
      }
      return { invocation, runs, results, assumptions, artifacts }
    },
  }

  async function judgeLaw(property_id: string, law: LawOut, file: string, ctx: AdapterContext, runs: ToolRun[], artifacts: Array<{ ref: string; sha256: string }>): Promise<FormalPropertyResult> {
    switch (law.verdict) {
      case 'proven': {
        if (typeof law.cert !== 'string' || law.cert === '') {
          return { property_id, status: 'UNKNOWN', detail: 'gdp-wired reports it proven but wrote no certificate to check' }
        }
        // Only a certificate this run wrote counts: keep original lexical certDir/certPath identity
        // intact so snapshotFile's lstatSync checks can reject symlink roots or symlink leaves.
        const certDir = resolve(ctx.workdir, 'certificates')
        const certPath = resolve(certDir, law.cert)
        const rel = relative(certDir, certPath)
        if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
          return { property_id, status: 'INVALID_EVIDENCE', detail: `the certificate is outside this run's certificate directory: ${law.cert}` }
        }
        if (ctx.remaining() <= 0) return { property_id, status: 'TIMEOUT', detail: 'no time was left to check the certificate' }
        // The producer has exited and its process group is gone. The host copies the certificate, a regular
        // file opened without following links, to a read-only place the producer never had, and the kernel
        // checks that copy: the digest in the evidence is of the bytes the kernel read, not of a pathname.
        let snap: { path: string; sha256: string }
        try { snap = ctx.io.snapshotFile(certPath, certDir) } catch (e) {
          return { property_id, status: 'INVALID_EVIDENCE', detail: `the certificate could not be snapshotted: ${e instanceof Error ? e.message : String(e)}` }
        }
        const certificate_sha256 = snap.sha256
        const check = await ctx.io.exec(checkBin, [...checkBinArgs, '--json', snap.path], { timeout_ms: ctx.remaining(), max_output_bytes: ctx.max_output_bytes, cwd: ctx.job.cwd })
        runs.push(check)
        if (check.timed_out) return { property_id, status: 'TIMEOUT', detail: 'the certificate check passed the bound' }
        const report = check.error ? undefined : readCertReport(check.stdout, snap.path)
        if (!report) return { property_id, status: 'TOOL_ERROR', detail: `gdp-wired-check gave no readable result: ${failedRun(check)}` }
        let after: string
        try { after = sha256Bytes(ctx.io.readFile(snap.path)) } catch { after = '' }
        if (after !== certificate_sha256) return { property_id, status: 'INVALID_EVIDENCE', detail: 'the certificate changed while it was checked' }
        artifacts.push({ ref: `gdp-wired:certificate:${property_id}`, sha256: certificate_sha256 })
        const refused = report.claims.filter(c => !c.accepted)
        if (!report.accepted || refused.length > 0 || report.claims.length === 0) {
          const why = report.malformed ?? (refused.map(c => `${c.name}: ${c.why ?? 'refused'}`).join('; ') || 'no claim was checked')
          return { property_id, status: 'INVALID_EVIDENCE', detail: `the kernel refused the certificate: ${why}` }
        }
        if (check.exit_code !== 0) {
          return { property_id, status: 'INVALID_EVIDENCE', detail: `gdp-wired-check exited non-zero (${String(check.exit_code)}): ${failedRun(check)}` }
        }
        if (!report.claims.some(c => c.name === law.name && c.accepted === true)) {
          return { property_id, status: 'INVALID_EVIDENCE', detail: `the certificate does not cover this law; the kernel accepted: ${report.claims.map(c => c.name).join('; ')}` }
        }
        return {
          property_id, status: 'PROVEN_CHECKED',
          checker: { name: 'gdp-wired-check', version: options.version, accepted: true, certificate_sha256 },
        }
      }
      case 'broken': {
        if (!Array.isArray(law.run) || law.run.length === 0 || law.run.some(step => typeof step !== 'string')) return { property_id, status: 'UNKNOWN', detail: 'gdp-wired reports it broken but gave no run' }
        if (ctx.job.target.language === 'kotlin') {
          const replay = await replayKotlin(file, property_id, law.run, ctx, runs, options.kotlinReplay ?? [])
          if (!replay) return { property_id, status: 'UNKNOWN', detail: 'the Kotlin witness was not confirmed by the configured contained replay' }
          const ref = `gdp-wired:counterexample:${property_id}`
          artifacts.push({ ref, sha256: replay })
          return { property_id, status: 'COUNTEREXAMPLE_CONFIRMED', counterexample: { artifact_ref: ref, sha256: replay, replayed: true }, detail: 'the operator-pinned Kotlin replay reproduced the forbidden observation' }
        }
        const sha256 = sha256Json(law.run)
        if (typeof law.replayed !== 'string' || law.replayed === '') {
          return { property_id, status: 'UNKNOWN', detail: `a run breaks the rule but was not replayed on the code: ${law.run.join(' / ')}` }
        }
        const ref = `gdp-wired:counterexample:${property_id}`
        artifacts.push({ ref, sha256 })
        return { property_id, status: 'COUNTEREXAMPLE_CONFIRMED', counterexample: { artifact_ref: ref, sha256, replayed: true }, detail: `${law.run.join(' / ')}; ${law.replayed}` }
      }
      case 'not read':
        return { property_id, status: 'UNSUPPORTED', detail: law.why ?? 'gdp-wired could not read the law' }
      default: {
        if (law.stopped && law.termination) {
          const why = law.termination.kind === 'wall-deadline' ? 'wall deadline reached' : 'counted work exhausted'
          return { property_id, status: 'TIMEOUT', detail: `${why} (${law.termination.phase})` }
        }
        return { property_id, status: 'UNKNOWN', detail: law.why ?? 'gdp-wired could neither prove nor break it' }
      }
    }
  }
}

/** The host must protect the configured compiler, runtime and harness from the reviewed code,
 * and expose the target and harness as immutable inputs while compiling and executing.
 * The harness is trusted to evaluate the pinned typed witness and print its observation.
 */
async function replayKotlin(
  file: string, propertyId: string, witness: string[], ctx: AdapterContext, runs: ToolRun[],
  configs: KotlinReplayConfig[],
): Promise<string | undefined> {
  const { io, job } = ctx
  if (io.containment?.filesystem !== 'isolated' || io.containment.network !== 'none' || !job.cwd) return undefined
  const source = resolve(job.cwd, file)
  const target = job.target.files.find(f => resolve(job.cwd!, f.path) === source)
  const witnessSha256 = sha256Json(witness)
  if (!target || extname(source) !== '.kt') return undefined
  const matching = configs.filter(c => c.targetSha256 === target.sha256 && c.propertyId === propertyId && c.witnessSha256 === witnessSha256)
  if (matching.length !== 1) return undefined
  const config = matching[0]
  const { harnessPath, harnessSha256, compiler, compilerSha256, java, javaSha256, mainClass, forbiddenObservation } = config
  const outside = (path: string) => {
    if (!isAbsolute(path)) return false
    return [job.cwd!, dirname(source)].every(root => {
      const rel = relative(root, path)
      return rel.startsWith('../') || rel === '..'
    })
  }
  if (![harnessPath, compiler, java].every(outside) || extname(harnessPath) !== '.kt' ||
      !/^[A-Za-z_][A-Za-z0-9_.]*$/.test(mainClass) ||
      typeof forbiddenObservation !== 'string' || !forbiddenObservation.trim() ||
      /^(true|false|ok|success|0|1)$/i.test(forbiddenObservation.trim())) return undefined
  try {
    if (sha256Bytes(io.readFile(harnessPath)) !== harnessSha256 ||
        sha256Bytes(io.readFile(source)) !== target.sha256 ||
        sha256Bytes(io.readFile(compiler)) !== compilerSha256 ||
        sha256Bytes(io.readFile(java)) !== javaSha256) return undefined
    const jar = join(ctx.workdir, `kotlin-replay-${runs.filter(r => r.command === compiler).length}.jar`)
    // A successful compiler exit must not let a stale artifact from another run count.
    try {
      io.readFile(jar)
      return undefined
    } catch (error) {
      if ((error as NodeJS.ErrnoException)?.code !== 'ENOENT') return undefined
    }
    const exec = async (command: string, args: string[]) => {
      const run = await io.exec(command, args, { cwd: ctx.workdir, timeout_ms: ctx.remaining(), max_output_bytes: ctx.max_output_bytes })
      runs.push(run)
      return run
    }
    const compiled = await exec(compiler, [source, harnessPath, '-include-runtime', '-d', jar])
    if (compiled.error || compiled.timed_out || compiled.exit_code !== 0 || ctx.remaining() <= 0) return undefined
    const snap = io.snapshotFile(jar, ctx.workdir)
    const replay = await exec(java, ['-cp', snap.path, mainClass])
    if (replay.error || replay.timed_out || replay.exit_code !== 0 || replay.stdout.trim() !== forbiddenObservation) return undefined
    if (sha256Bytes(io.readFile(harnessPath)) !== harnessSha256 ||
        sha256Bytes(io.readFile(snap.path)) !== snap.sha256) return undefined
    return sha256Json({ config, witness, compiledSha256: snap.sha256, observation: replay.stdout.trim() })
  } catch {
    return undefined
  }
}
