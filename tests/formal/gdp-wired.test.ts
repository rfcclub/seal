import { describe, expect, it } from 'bun:test'
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  GDP_WIRED_CAPABILITY, checkerVerifierFromAttestations, evaluateFormalEvidence, gdpWiredAdapter, nodeVerifierIO, replayVerifierFromAttestations, runVerifier, targetDigest,
  type FormalPolicy, type ToolRun, type VerifierIO, type VerifierJob,
} from '../../src/formal/index.js'
import { sha256Json } from '../../src/execution/index.js'

const FIX = join(import.meta.dir, 'fixtures')
const recorded = JSON.parse(readFileSync(join(FIX, 'gdp-wired', 'recorded.json'), 'utf8'))
const LAW = recorded.laws as { counted: string; cap: string }
const H = (c: string) => c.repeat(64)
const sha = (b: Uint8Array | string) => createHash('sha256').update(b).digest('hex')
const WORK = '/work/run-1'
const CERT = `${WORK}/certificates`
/** Where the host's executor keeps its read-only copies, out of the producer's reach. */
const SNAP = '/host/snapshots'

type Scenario = { check: { exit: number; stdout: unknown }; certs: Record<string, { exit: number; stdout: unknown }> }

/** Plays one recorded scenario back as the gdp-wired and gdp-wired-check processes. */
function replayIO(name: string, over: { timeout?: boolean; garbage?: boolean; missing?: boolean; swapCert?: boolean; swapSnapshot?: boolean; unsnapshottable?: boolean; certPath?: string; claims?: unknown[] } = {}) {
  const reads: Record<string, number> = {}
  const sc = recorded.scenarios[name] as Scenario
  const calls: Array<{ command: string; args: string[] }> = []
  const run = (command: string, args: string[], exit_code: number | null, stdout: string, extra: Partial<ToolRun> = {}): ToolRun =>
    ({ command, args, exit_code, stdout, stderr: '', timed_out: false, duration_ms: 1, ...extra })
  const snapReads: Record<string, number> = {}
  const io: VerifierIO & { calls: typeof calls } = {
    calls,
    now: () => 0,
    workdir: () => WORK,
    containment: { filesystem: 'isolated', network: 'none' },
    snapshotFile: (p: string, root: string) => {
      if (root !== CERT || !p.startsWith(`${CERT}/`)) throw new Error('outside the directory')
      if (over.unsnapshottable) throw new Error('not a regular file')
      const base = p.slice(CERT.length + 1)
      return { path: `${SNAP}/${base}`, sha256: sha(io.readFile(p)) }
    },
    readFile: (p: string) => {
      if (p.startsWith(`${SNAP}/`)) {
        const base = p.slice(SNAP.length + 1)
        snapReads[base] = (snapReads[base] ?? 0) + 1
        return new TextEncoder().encode(over.swapSnapshot ? `another certificate ${base}` : `certificate ${base}`)
      }
      if (!p.startsWith(`${CERT}/`)) return readFileSync(p) // the target's own files
      const base = p.slice(CERT.length + 1)
      if (!(base in sc.certs)) throw new Error(`no such file ${p}`)
      reads[base] = (reads[base] ?? 0) + 1
      return new TextEncoder().encode(over.swapCert && reads[base] > 1 ? `another certificate ${base}` : `certificate ${base}`)
    },
    exec: async (command, args) => {
      calls.push({ command, args })
      if (over.missing) return run(command, args, null, '', { error: `could not start ${command}: ENOENT` })
      if (command === 'gdp-wired' && args[0] === 'help') return run(command, args, 0, 'usage')
      if (command === 'gdp-wired-check' && args.length === 0) return run(command, args, 2, '')
      if (command === 'gdp-wired') {
        if (over.timeout) return run(command, args, null, '', { timed_out: true })
        if (over.garbage) return run(command, args, 2, 'not json', { stderr: 'gdp-wired: Counter.java: cannot parse' })
        return run(command, args, sc.check.exit, JSON.stringify(sc.check.stdout).replaceAll('{CERT}', over.certPath ?? CERT))
      }
      const path = args[args.length - 1]
      if (!path.startsWith(`${SNAP}/`)) throw new Error(`the kernel was given the producer's path ${path}`)
      const cert = path.slice(SNAP.length + 1)
      const c = sc.certs[cert]
      return run(command, args, c.exit, JSON.stringify(over.claims ? { ...(c.stdout as object), claims: over.claims } : c.stdout))
    },
  }
  return io
}

const job = (over: Partial<VerifierJob> = {}): VerifierJob => ({
  contract: { id: 'counter', sha256: H('c') },
  target: { revision: 'abc123', language: 'java', files: [{ path: 'tests/formal/fixtures/java/Counter.java', sha256: sha(readFileSync(join(FIX, 'java', 'Counter.java'))) }] },
  properties: [LAW.counted, LAW.cap],
  limits: { timeout_ms: 60_000 },
  ...over,
})

const adapter = gdpWiredAdapter({ version: '0.66.0' })

async function evidenceFor(name: string, j = job(), over = {}) {
  const r = await runVerifier(adapter, j, replayIO(name, over))
  if (r.status !== 'ran') throw new Error(JSON.stringify(r))
  return r.evidence
}

const policyFor = (j: VerifierJob, requires: 'model_proof' | 'source_proof' = 'model_proof'): FormalPolicy => ({
  required: j.properties.map(property_id => ({ property_id, contract_id: 'counter', contract_sha256: H('c'), requires })),
  source_sha256: H('f'),
  model_sha256: targetDigest(j.target.files),
})

describe('gdp-wired adapter', () => {
  it('is an external model-proof producer with an independent checker', () => {
    expect(GDP_WIRED_CAPABILITY).toMatchObject({ adapter_id: 'gdp-wired', evidence_kind: 'model_proof', proof_checking: 'independent_checker', status: 'external' })
    expect(GDP_WIRED_CAPABILITY.languages).toContain('java')
    expect(GDP_WIRED_CAPABILITY.implementation_gap).toContain('not proven equivalent')
  })

  it('is skipped, not failed, when gdp-wired is not installed or no version is pinned', async () => {
    const missing = await runVerifier(adapter, job(), replayIO('proven', { missing: true }))
    expect(missing.status).toBe('skipped')
    const unpinned = await runVerifier(gdpWiredAdapter({ version: '' }), job(), replayIO('proven'))
    expect(unpinned).toMatchObject({ status: 'skipped', reason: 'gdp-wired needs a pinned version; its CLI prints none' })
  })

  it('runs check with JSON output, no proposals, bounded time and a certificate directory, then checks each certificate with the kernel alone', async () => {
    const io = replayIO('proven')
    await runVerifier(adapter, job({ options: { law_ms: 5_000, entry: 'Counter' } }), io)
    const check = io.calls.find(c => c.args[0] === 'check')!
    expect(check.args).toEqual(['check', 'tests/formal/fixtures/java/Counter.java', '--json', '--no-propose', '--ms', '5000', '--cert', CERT, '--entry', 'Counter'])
    const certChecks = io.calls.filter(c => c.command === 'gdp-wired-check' && c.args.length > 0)
    expect(certChecks.map(c => c.args[0])).toEqual(['--json', '--json'])
    expect(certChecks).toHaveLength(2)
  })

  it('a law proven and accepted by the kernel is PROVEN_CHECKED, and the gate passes it as a model proof', async () => {
    const e = await evidenceFor('proven')
    expect(e.evidence_kind).toBe('model_proof')
    expect(e.prover).toMatchObject({ name: 'gdp-wired', version: '0.66.0' })
    expect(e.results.map(r => r.status)).toEqual(['PROVEN_CHECKED', 'PROVEN_CHECKED'])
    expect(e.results[1].checker).toEqual({
      name: 'gdp-wired-check', version: '0.66.0', accepted: true,
      certificate_sha256: sha('certificate Counter.used-never-passes-the-cap.json'),
    })
    expect(e.assumptions).toContain(`${LAW.counted}: amount is a 32-bit int read as an integer`)
    expect(e.trust_boundary?.implementation_gap).toContain('rule')
    // What the host's own run of gdp-wired-check recorded for each law's certificate in this evidence.
    const p = policyFor(job())
    const verifyChecker = checkerVerifierFromAttestations([LAW.counted, LAW.cap].map(law => ({
      property_id: law, contract_sha256: H('c'), target_sha256: p.model_sha256!, evidence_sha256: sha256Json(e),
      certificate_sha256: sha(`certificate Counter.${law.replaceAll(" ", "-")}.json`), checker: { name: 'gdp-wired-check', version: '0.66.0' },
    })))
    expect(evaluateFormalEvidence([e], p).verdict).toBe('ESCALATE_TO_REVIEWER')
    const report = evaluateFormalEvidence([e], p, { verifyChecker })
    expect(report.verdict).toBe('PASS')
    expect(report.properties.every(p => p.implementation_gap)).toBe(true)
  })

  it('checks only certificates written to this run\'s own certificate directory', async () => {
    const io = replayIO('proven', { certPath: '/elsewhere/old-certificates' })
    const r = await runVerifier(adapter, job(), io)
    if (r.status !== 'ran') throw new Error(JSON.stringify(r))
    expect(r.evidence.results.map(x => x.status)).toEqual(['INVALID_EVIDENCE', 'INVALID_EVIDENCE'])
    expect(r.evidence.results[0].detail).toContain('outside this run\'s certificate directory')
    expect(io.calls.some(c => c.command === 'gdp-wired-check' && c.args.includes('--json'))).toBe(false)
    const sneaky = await runVerifier(adapter, job(), replayIO('proven', { certPath: `${CERT}/../../elsewhere` }))
    if (sneaky.status !== 'ran') throw new Error('expected a run')
    expect(sneaky.evidence.results[0].status).toBe('INVALID_EVIDENCE')
  })

  it('the kernel checks the host\'s read-only snapshot of the certificate, so a swap of the producer\'s file changes nothing', async () => {
    const io = replayIO('proven', { swapCert: true })
    const r = await runVerifier(adapter, job(), io)
    if (r.status !== 'ran') throw new Error(JSON.stringify(r))
    const certChecks = io.calls.filter(c => c.command === 'gdp-wired-check' && c.args.length > 0)
    expect(certChecks.every(c => c.args[c.args.length - 1].startsWith(`${SNAP}/`))).toBe(true)
    expect(r.evidence.results.map(x => x.status)).toEqual(['PROVEN_CHECKED', 'PROVEN_CHECKED'])
    expect(r.evidence.results[1].checker?.certificate_sha256).toBe(sha('certificate Counter.used-never-passes-the-cap.json'))
  })

  it('a certificate the executor will not snapshot (a link, a directory) is invalid and never checked', async () => {
    const io = replayIO('proven', { unsnapshottable: true })
    const r = await runVerifier(adapter, job(), io)
    if (r.status !== 'ran') throw new Error(JSON.stringify(r))
    expect(r.evidence.results.map(x => x.status)).toEqual(['INVALID_EVIDENCE', 'INVALID_EVIDENCE'])
    expect(r.evidence.results[0].detail).toContain('could not be snapshotted')
    expect(io.calls.some(c => c.command === 'gdp-wired-check' && c.args.includes('--json'))).toBe(false)
  })

  it('a snapshot that changes while it is checked is invalid', async () => {
    const e = await evidenceFor('proven', job(), { swapSnapshot: true })
    expect(e.results.map(r => r.status)).toEqual(['INVALID_EVIDENCE', 'INVALID_EVIDENCE'])
    expect(e.results[0].detail).toContain('changed while it was checked')
  })

  it('a certificate the kernel accepts for another law does not prove this one', async () => {
    const e = await evidenceFor('proven', job(), { claims: [{ name: 'some easier law', accepted: true }] })
    expect(e.results.map(r => r.status)).toEqual(['INVALID_EVIDENCE', 'INVALID_EVIDENCE'])
    expect(e.results[0].detail).toContain('does not cover this law')
  })

  it('never lets a gdp-wired proof stand in for a proof of the source itself', async () => {
    const e = await evidenceFor('proven')
    const report = evaluateFormalEvidence([e], policyFor(job(), 'source_proof'))
    expect(report.verdict).toBe('BLOCK')
    expect(report.properties[0].reasons.join(' ')).toContain('model proof does not verify the implementation')
  })

  it('the violating mutation is rejected: a replayed counterexample is confirmed and the gate blocks', async () => {
    const j = job({ target: { revision: 'abc124', language: 'java', files: [{ path: 'tests/formal/fixtures/java/CounterBroken.java', sha256: sha(readFileSync(join(FIX, 'java', 'CounterBroken.java'))) }] } })
    const e = await evidenceFor('broken', j)
    const cap = e.results.find(r => r.property_id === LAW.cap)!
    expect(cap.status).toBe('COUNTEREXAMPLE_CONFIRMED')
    expect(cap.counterexample).toEqual({
      artifact_ref: `gdp-wired:counterexample:${LAW.cap}`,
      sha256: sha('["made with cap = 1","add(amount=2)"]'),
      replayed: true,
    })
    // The adapter's replay is its own report; the gate needs the host's replay to call it a refutation.
    expect(evaluateFormalEvidence([e], policyFor(j)).verdict).toBe('ESCALATE_TO_REVIEWER')
    const verifyReplay = replayVerifierFromAttestations([{
      property_id: LAW.cap, contract_sha256: H('c'), target_sha256: policyFor(j).model_sha256!, evidence_sha256: sha256Json(e),
      counterexample_sha256: cap.counterexample!.sha256, replayed: true,
    }])
    const report = evaluateFormalEvidence([e], policyFor(j), { verifyReplay })
    expect(report.verdict).toBe('BLOCK')
    expect(report.artifacts.map(a => a.ref)).toContain(`gdp-wired:counterexample:${LAW.cap}`)
  })

  it('a run that breaks the rule but was not replayed on the code is not a confirmed counterexample', async () => {
    const e = await evidenceFor('not_replayed', job({ properties: [LAW.cap] }))
    expect(e.results[0]).toMatchObject({ status: 'UNKNOWN' })
    expect(e.results[0].detail).toContain('not replayed')
  })

  it('a certificate the kernel refuses is INVALID_EVIDENCE, and the gate blocks', async () => {
    const j = job({ properties: [LAW.cap] })
    const e = await evidenceFor('invalid_certificate', j)
    expect(e.results[0].status).toBe('INVALID_EVIDENCE')
    expect(e.results[0].detail).toContain('the tree for the step goal does not check')
    expect(evaluateFormalEvidence([e], policyFor(j)).verdict).toBe('BLOCK')
  })

  it('a search stopped at its deadline is TIMEOUT, and a run killed at the job bound times out every property', async () => {
    const e = await evidenceFor('timeout', job({ properties: [LAW.cap] }))
    expect(e.results[0]).toMatchObject({ status: 'TIMEOUT', detail: 'wall deadline reached (induction)' })
    const killed = await evidenceFor('proven', job(), { timeout: true })
    expect(killed.results.map(r => r.status)).toEqual(['TIMEOUT', 'TIMEOUT'])
  })

  it('a law the extractor cannot read is UNSUPPORTED, and what it left out becomes an assumption', async () => {
    const e = await evidenceFor('unsupported', job({ properties: [LAW.cap] }))
    expect(e.results[0]).toMatchObject({ status: 'UNSUPPORTED', detail: 'the law reads limit, which the rule does not have' })
    expect(e.assumptions).toContain('left out by the extractor in Counter.java: Counter.java:14: a call to a method of another class the rule cannot answer')
  })

  it('a contract property the code does not state is not proven (contract/code mismatch)', async () => {
    const e = await evidenceFor('proven', job({ properties: [LAW.cap, 'used is never negative'] }))
    expect(e.results[1]).toMatchObject({ property_id: 'used is never negative', status: 'UNKNOWN' })
    expect(e.results[1].detail).toContain('do not match')
    expect(evaluateFormalEvidence([e], policyFor(job({ properties: [LAW.cap, 'used is never negative'] }))).verdict).toBe('ESCALATE_TO_REVIEWER')
  })

  it('refuses GDScript and C# targets rather than claiming a result for them', async () => {
    for (const language of ['gdscript', 'csharp']) {
      const r = await runVerifier(adapter, job({ target: { revision: 'r', language, files: [{ path: 'x', sha256: H('a') }] } }), replayIO('proven'))
      expect(r).toEqual({ status: 'error', adapter: 'gdp-wired', reason: `gdp-wired does not support ${language}` })
    }
  })

  it('unreadable tool output is TOOL_ERROR with the tool\'s own message', async () => {
    const e = await evidenceFor('proven', job(), { garbage: true })
    expect(e.results.map(r => r.status)).toEqual(['TOOL_ERROR', 'TOOL_ERROR'])
    expect(e.results[0].detail).toContain('cannot parse')
  })
})

const hasJava = spawnSync('javac', ['-version']).status === 0 && spawnSync('java', ['-version']).status === 0

describe('Java fixtures', () => {
  it.skipIf(!hasJava)('the recorded counterexample really breaks the mutation and not the original', () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-java-'))
    writeFileSync(join(dir, 'Replay.java'), `
      import java.lang.reflect.*;
      public class Replay {
        public static void main(String[] a) throws Exception {
          Class<?> c = Class.forName(a[0]);
          Object o = c.getConstructor(int.class).newInstance(1);
          Object ok = c.getMethod("add", int.class).invoke(o, 2);
          Field used = c.getDeclaredField("used"), cap = c.getDeclaredField("cap");
          used.setAccessible(true); cap.setAccessible(true);
          System.out.print(ok + " " + used.getInt(o) + " " + cap.getInt(o));
        }
      }`)
    execFileSync('javac', ['-d', dir, join(FIX, 'java', 'Counter.java'), join(FIX, 'java', 'CounterBroken.java'), join(dir, 'Replay.java')], { stdio: 'pipe' })
    const replay = (cls: string) => execFileSync('java', ['-cp', dir, 'Replay', cls], { stdio: ['ignore', 'pipe', 'ignore'] }).toString()
    // made with cap = 1, add(amount=2): the original refuses it; the mutation counts it and passes the cap.
    expect(replay('Counter')).toBe('false 0 1')
    expect(replay('CounterBroken')).toBe('true 2 1')
  }, 60_000)
})

const live = process.env.GDP_WIRED_BIN

describe('gdp-wired live run', () => {
  it.skipIf(!live)('proves the counter and rejects the mutation with the installed gdp-wired', async () => {
    const real = gdpWiredAdapter({ version: process.env.GDP_WIRED_VERSION ?? 'unpinned', bin: live, checkBin: process.env.GDP_WIRED_CHECK_BIN ?? 'gdp-wired-check' })
    const file = (name: string) => {
      const path = join(FIX, 'java', name)
      return { path, sha256: sha(readFileSync(path)) }
    }
    const good = await runVerifier(real, job({ target: { revision: 'live', language: 'java', files: [file('Counter.java')] } }), nodeVerifierIO(), { allow_uncontained: true })
    const bad = await runVerifier(real, job({ target: { revision: 'live', language: 'java', files: [file('CounterBroken.java')] } }), nodeVerifierIO(), { allow_uncontained: true })
    if (good.status !== 'ran' || bad.status !== 'ran') throw new Error(JSON.stringify([good, bad]))
    expect(good.evidence.results.map(r => r.status)).toEqual(['PROVEN_CHECKED', 'PROVEN_CHECKED'])
    expect(bad.evidence.results.find(r => r.property_id === LAW.cap)!.status).toBe('COUNTEREXAMPLE_CONFIRMED')
  }, 300_000)
})
