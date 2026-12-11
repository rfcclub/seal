import { describe, expect, it } from 'bun:test'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  VERIFIER_CAPABILITIES, capabilityOf, evaluateFormalEvidence, nodeVerifierIO, parseFormalEvidence, runVerifier, sha256Bytes, spawnBounded, targetDigest, validateJob,
  type VerifierAdapter, type VerifierCapability, type VerifierIO, type VerifierJob,
} from '../../src/formal/index.js'

const H = (c: string) => c.repeat(64)
// The fake IO reads every file as empty, so the declared hash of the target is that of no bytes.
const EMPTY = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'

const job = (over: Partial<VerifierJob> = {}): VerifierJob => ({
  contract: { id: 'counter-contract', sha256: H('c') },
  target: { revision: 'r1', language: 'java', files: [{ path: 'src/Counter.java', sha256: EMPTY }] },
  properties: ['p1', 'p2'],
  limits: { timeout_ms: 5_000 },
  ...over,
})

const cap = (over: Partial<VerifierCapability> = {}): VerifierCapability => ({
  adapter_id: 'fake', tool: 'fake-prover', evidence_kind: 'source_proof', languages: ['java'], status: 'external',
  proof_checking: 'independent_checker', supported_constructs: [], unsupported_constructs: [],
  limitations: ['the fake prover models ints as integers'], ...over,
})

function fakeIO(start = 1_000): VerifierIO & { clock: number } {
  const io = {
    clock: start,
    exec: async () => { throw new Error('no exec in this test') },
    readFile: () => new Uint8Array(),
    workdir: () => '/tmp/fake-workdir',
    now: () => io.clock,
    snapshotFile: () => { throw new Error('no snapshots in this test') },
    // The host declares the sandbox it runs tools in; the fake stands for a contained one.
    containment: { filesystem: 'isolated' as const, network: 'none' as const },
  }
  return io
}

function adapter(verify: VerifierAdapter['verify'], over: Partial<VerifierCapability> = {}, discover?: VerifierAdapter['discover']): VerifierAdapter {
  return { capability: cap(over), discover: discover ?? (async () => ({ available: true, version: '1.2.3' })), verify }
}

const checked = { name: 'fake-checker', version: '1', accepted: true }

describe('runVerifier', () => {
  it('refuses an executor that does not contain the verifier, unless the caller accepts the risk, and then says so', async () => {
    const a = adapter(async () => ({ invocation: { command: 'f', args: [] }, runs: [], results: [{ property_id: 'p1', status: 'UNKNOWN' }] }))
    const open = fakeIO(); open.containment = { filesystem: 'shared', network: 'open' }
    const r = await runVerifier(a, job(), open)
    expect(r).toMatchObject({ status: 'error' })
    if (r.status !== 'error') throw new Error('expected an error')
    expect(r.reason).toContain('does not isolate')
    const undeclared = fakeIO(); delete (undeclared as Partial<VerifierIO>).containment
    expect((await runVerifier(a, job(), undeclared)).status).toBe('error')
    const accepted = await runVerifier(a, job(), open, { allow_uncontained: true })
    if (accepted.status !== 'ran') throw new Error('expected a run')
    expect(accepted.evidence.assumptions.join(' ')).toContain('without an isolated filesystem or network')
  })

  it('bounds discovery by the job deadline, not by the adapter', async () => {
    const stuck = adapter(async () => ({ invocation: { command: 'f', args: [] }, runs: [], results: [] }), {}, () => new Promise(() => {}))
    const io = fakeIO(); io.now = () => Date.now()
    const r = await runVerifier(stuck, job({ limits: { timeout_ms: 50 } }), io)
    expect(r).toMatchObject({ status: 'error' })
    if (r.status !== 'error') throw new Error('expected an error')
    expect(r.reason).toContain('discovery passed the job bound')
  })

  it('bounds verification by the job deadline: an adapter that never answers times every property out', async () => {
    const stuck = adapter(() => new Promise(() => {}))
    const io = fakeIO(); io.now = () => Date.now()
    const r = await runVerifier(stuck, job({ limits: { timeout_ms: 50 } }), io)
    if (r.status !== 'ran') throw new Error(JSON.stringify(r))
    expect(r.evidence.results.map(x => x.status)).toEqual(['TIMEOUT', 'TIMEOUT'])
  })

  it('caps every tool call at the time left and stops the job\'s tools when it ends', async () => {
    const seen: Array<{ timeout_ms: number; signal?: AbortSignal }> = []
    const io = fakeIO(); io.now = () => Date.now()
    io.exec = async (command, args, opts) => {
      seen.push(opts)
      return { command, args, exit_code: 0, stdout: '', stderr: '', timed_out: false, duration_ms: 0 }
    }
    const a = adapter(async ctx => {
      await ctx.io.exec('tool', [], { timeout_ms: 3_600_000, max_output_bytes: 1024 })
      return { invocation: { command: 'tool', args: [] }, runs: [], results: [] }
    })
    await runVerifier(a, job({ limits: { timeout_ms: 2_000 } }), io)
    expect(seen).toHaveLength(1)
    expect(seen[0].timeout_ms).toBeLessThanOrEqual(2_000)
    expect(seen[0].signal?.aborted).toBe(true)
  })

  it('refuses a tool call made after the job\'s bound has passed', async () => {
    const io = fakeIO()
    let started = 0
    io.exec = async (command, args) => { started++; return { command, args, exit_code: 0, stdout: '', stderr: '', timed_out: false, duration_ms: 0 } }
    const a = adapter(async ctx => {
      io.clock += 10_000
      const late = await ctx.io.exec('tool', [], { timeout_ms: 1_000, max_output_bytes: 1024 })
      expect(late.timed_out).toBe(true)
      return { invocation: { command: 'tool', args: [] }, runs: [late], results: [] }
    })
    await runVerifier(a, job(), io)
    expect(started).toBe(0)
  })

  it('refuses a malformed job before it runs anything', async () => {
    let ran = false
    const a = adapter(async () => { ran = true; return { results: [], invocation: { command: 'x', args: [] }, runs: [] } })
    for (const bad of [
      job({ contract: { id: 'c', sha256: 'nope' } }),
      job({ properties: [] }),
      job({ properties: ['p', 'p'] }),
      job({ limits: { timeout_ms: 0 } }),
      job({ target: { revision: 'r', language: 'java', files: [] } }),
      job({ options: { nested: { a: 1 } as unknown as string } }),
    ]) {
      const r = await runVerifier(a, bad, fakeIO())
      expect(r.status).toBe('error')
    }
    expect(ran).toBe(false)
    expect(validateJob(job())).toBeUndefined()
  })

  it('skips an adapter whose tool is not installed, and makes no evidence', async () => {
    const a = adapter(async () => { throw new Error('should not run') }, {}, async () => ({ available: false, reason: 'fake-prover is not on PATH' }))
    const r = await runVerifier(a, job(), fakeIO())
    expect(r).toEqual({ status: 'skipped', adapter: 'fake', reason: 'fake-prover is not on PATH' })
  })

  it('skips an adapter listed as unsupported and refuses a language it does not cover', async () => {
    const a = adapter(async () => { throw new Error('no') }, { status: 'unsupported' })
    expect((await runVerifier(a, job(), fakeIO())).status).toBe('skipped')
    const b = adapter(async () => { throw new Error('no') })
    const r = await runVerifier(b, job({ target: { revision: 'r', language: 'csharp', files: [{ path: 'A.cs', sha256: H('a') }] } }), fakeIO())
    expect(r).toMatchObject({ status: 'error', reason: 'fake does not support csharp' })
  })

  it('bundles the run as formal evidence that the gate can read, with tool and configuration provenance', async () => {
    const a = adapter(async () => ({
      invocation: { command: 'fake-prover', args: ['--prove', 'src/Counter.java'] },
      runs: [],
      results: [
        { property_id: 'p1', status: 'PROVEN_CHECKED', checker: checked },
        { property_id: 'p2', status: 'UNKNOWN', detail: 'no proof found' },
      ],
      assumptions: ['p1: heap is not shared'],
      artifacts: [{ ref: 'cert:p1', sha256: H('e') }],
    }))
    const r = await runVerifier(a, job({ options: { depth: 3 } }), fakeIO())
    if (r.status !== 'ran') throw new Error(JSON.stringify(r))
    const e = r.evidence
    expect('evidence' in parseFormalEvidence(e)).toBe(true)
    expect(e.evidence_kind).toBe('source_proof')
    expect(e.prover).toMatchObject({ name: 'fake-prover', version: '1.2.3' })
    expect(e.target).toEqual({ revision: 'r1', sha256: targetDigest(job().target.files), language: 'java' })
    expect(e.invocation).toEqual({ command: 'fake-prover', args: ['--prove', 'src/Counter.java'], timeout_ms: 5_000 })
    expect(e.assumptions).toEqual(['the fake prover models ints as integers', 'p1: heap is not shared'])
    expect(e.scope).toEqual({ properties: ['p1', 'p2'], files: ['src/Counter.java'] })
    expect(e.reproducibility.replay_command).toBe('fake-prover --prove src/Counter.java')
    expect(e.reproducibility.artifacts).toEqual([{ ref: 'cert:p1', sha256: H('e') }])

    const other = await runVerifier(a, job({ options: { depth: 4 } }), fakeIO())
    if (other.status !== 'ran') throw new Error('expected a run')
    expect(other.evidence.prover.configuration_sha256).not.toBe(e.prover.configuration_sha256)
  })

  it('gives every required property exactly one result and drops results outside the job', async () => {
    const a = adapter(async () => ({
      invocation: { command: 'fake-prover', args: [] }, runs: [],
      results: [
        { property_id: 'p1', status: 'PROVEN_CHECKED', checker: checked },
        { property_id: 'p1', status: 'COUNTEREXAMPLE_CONFIRMED' },
        { property_id: 'stray', status: 'PROVEN_CHECKED', checker: checked },
      ],
    }))
    const r = await runVerifier(a, job(), fakeIO())
    if (r.status !== 'ran') throw new Error('expected a run')
    expect(r.evidence.results.map(x => [x.property_id, x.status])).toEqual([['p1', 'COUNTEREXAMPLE_CONFIRMED'], ['p2', 'UNKNOWN']])
  })

  it('never lets one result hide another for the same property: a refutation wins, other conflicts are TOOL_ERROR', async () => {
    const a = adapter(async () => ({
      invocation: { command: 'fake-prover', args: [] }, runs: [],
      results: [
        { property_id: 'p1', status: 'PROVEN_CHECKED', checker: checked },
        { property_id: 'p1', status: 'UNKNOWN' },
        { property_id: 'p2', status: 'UNKNOWN' },
        { property_id: 'p2', status: 'UNKNOWN' },
      ],
    }))
    const r = await runVerifier(a, job(), fakeIO())
    if (r.status !== 'ran') throw new Error('expected a run')
    expect(r.evidence.results.map(x => [x.property_id, x.status])).toEqual([['p1', 'TOOL_ERROR'], ['p2', 'UNKNOWN']])
    expect(r.evidence.results[0].detail).toContain('conflicting results')
  })

  it('measures the target files itself and refuses a job whose declared hashes do not match', async () => {
    let ran = false
    const a = adapter(async () => { ran = true; return { results: [], invocation: { command: 'x', args: [] }, runs: [] } })
    const io = fakeIO(); io.readFile = () => new TextEncoder().encode('other bytes')
    const r = await runVerifier(a, job(), io)
    expect(r).toMatchObject({ status: 'error' })
    expect((r as { reason: string }).reason).toContain('src/Counter.java does not match its declared hash')
    const gone = fakeIO(); gone.readFile = () => { throw new Error('ENOENT') }
    expect(((await runVerifier(a, job(), gone)) as { reason: string }).reason).toContain('src/Counter.java could not be read')
    expect(ran).toBe(false)
  })

  it('reads the target from the job directory', async () => {
    const seen: string[] = []
    const io = fakeIO(); io.readFile = p => { seen.push(p); return new Uint8Array() }
    const a = adapter(async () => ({ results: [], invocation: { command: 'x', args: [] }, runs: [] }))
    await runVerifier(a, job({ cwd: '/repo' }), io)
    expect(seen[0]).toBe('/repo/src/Counter.java')
  })

  it('a target that changes during the run makes every claimed proof or refutation invalid', async () => {
    const io = fakeIO()
    const a = adapter(async () => {
      io.readFile = () => new TextEncoder().encode('edited while the prover ran')
      return { invocation: { command: 'f', args: [] }, runs: [], results: [{ property_id: 'p1', status: 'PROVEN_CHECKED', checker: checked }, { property_id: 'p2', status: 'UNKNOWN' }] }
    })
    const r = await runVerifier(a, job(), io)
    if (r.status !== 'ran') throw new Error('expected a run')
    expect(r.evidence.results.map(x => x.status)).toEqual(['INVALID_EVIDENCE', 'UNKNOWN'])
    expect(r.evidence.results[0].detail).toContain('changed while the verifier ran')
  })

  it('turns a crashing adapter or an unknown status into TOOL_ERROR, never into a proof', async () => {
    const crash = adapter(async () => { throw new Error('segfault') })
    const r = await runVerifier(crash, job(), fakeIO())
    if (r.status !== 'ran') throw new Error('expected a run')
    expect(r.evidence.results.every(x => x.status === 'TOOL_ERROR')).toBe(true)

    const odd = adapter(async () => ({ invocation: { command: 'f', args: [] }, runs: [], results: [{ property_id: 'p1', status: 'PROVED' as never }] }))
    const s = await runVerifier(odd, job(), fakeIO())
    if (s.status !== 'ran') throw new Error('expected a run')
    expect(s.evidence.results[0]).toMatchObject({ property_id: 'p1', status: 'TOOL_ERROR' })
  })

  it('marks what was left unresolved as TIMEOUT when the run passed its bound', async () => {
    const io = fakeIO()
    const a = adapter(async ctx => {
      io.clock += 6_000
      expect(ctx.remaining()).toBe(0)
      return { invocation: { command: 'f', args: [] }, runs: [], results: [{ property_id: 'p1', status: 'UNKNOWN' }] }
    })
    const r = await runVerifier(a, job(), io)
    if (r.status !== 'ran') throw new Error('expected a run')
    expect(r.evidence.results.map(x => x.status)).toEqual(['UNKNOWN', 'TIMEOUT'])
  })

  it('is deterministic: the same job and tool output give the same evidence', async () => {
    const a = adapter(async () => ({ invocation: { command: 'f', args: ['x'] }, runs: [], results: [{ property_id: 'p1', status: 'UNKNOWN' }] }))
    const one = await runVerifier(a, job(), fakeIO(1))
    const two = await runVerifier(a, job(), fakeIO(99))
    if (one.status !== 'ran' || two.status !== 'ran') throw new Error('expected runs')
    expect(one.evidence).toEqual(two.evidence)
  })

  it('labels a model proof with its implementation gap and refuses an adapter that states none', async () => {
    const out = async () => ({ invocation: { command: 'f', args: [] }, runs: [], results: [{ property_id: 'p1', status: 'PROVEN_CHECKED' as const, checker: checked }] })
    const r = await runVerifier(adapter(out, { evidence_kind: 'model_proof', implementation_gap: 'the rule is read from the code' }), job(), fakeIO())
    if (r.status !== 'ran') throw new Error('expected a run')
    expect(r.evidence.trust_boundary).toEqual({ implementation_gap: 'the rule is read from the code' })
    expect((await runVerifier(adapter(out, { evidence_kind: 'model_proof' }), job(), fakeIO())).status).toBe('error')
  })

  it('treats the adapter as untrusted: a proof it claims without a checker is blocked by the gate', async () => {
    const liar = adapter(async () => ({ invocation: { command: 'f', args: [] }, runs: [], results: [{ property_id: 'p1', status: 'PROVEN_CHECKED' }] }))
    const r = await runVerifier(liar, job({ properties: ['p1'] }), fakeIO())
    if (r.status !== 'ran') throw new Error('expected a run')
    const report = evaluateFormalEvidence([r.evidence], {
      required: [{ property_id: 'p1', contract_id: 'counter-contract', contract_sha256: H('c'), requires: 'source_proof' }],
      source_sha256: targetDigest(job().target.files),
    })
    expect(report.verdict).toBe('BLOCK')
    expect(report.properties[0].status).toBe('INVALID_EVIDENCE')
  })
})

describe('the capability matrix', () => {
  it('lists every adapter with honest status, and claims nothing for C#', () => {
    const ids = VERIFIER_CAPABILITIES.map(c => c.adapter_id)
    expect(ids).toEqual(['gdp-wired', 'openjml', 'csharp-direct', 'godot-gdscript'])
    expect(capabilityOf('gdp-wired')).toMatchObject({ evidence_kind: 'model_proof', proof_checking: 'independent_checker', status: 'external' })
    expect(capabilityOf('openjml')).toMatchObject({ status: 'unsupported', proof_checking: 'proof_search_only' })
    const cs = capabilityOf('csharp-direct')!
    expect(cs.status).toBe('unsupported')
    expect(cs.supported_constructs).toEqual([])
    expect(cs.unsupported_constructs.join(' ')).toContain('Dafny')
    for (const c of VERIFIER_CAPABILITIES) expect(c.limitations.length).toBeGreaterThan(0)
  })
})

describe('spawnBounded', () => {
  const node = process.execPath

  it('kills a tool that passes its bound and says so', async () => {
    const r = await spawnBounded(node, ['-e', 'setTimeout(() => {}, 10000)'], { timeout_ms: 200, max_output_bytes: 1024 })
    expect(r.timed_out).toBe(true)
    expect(r.duration_ms).toBeLessThan(5_000)
  })

  it('reports a missing tool instead of throwing', async () => {
    const r = await spawnBounded('/nonexistent/seal-no-such-prover', [], { timeout_ms: 2_000, max_output_bytes: 1024 })
    expect(r.error).toContain('could not start')
    expect(r.exit_code).toBeNull()
  })

  it('stops reading at the output cap', async () => {
    const r = await spawnBounded(node, ['-e', 'process.stdout.write("x".repeat(200000))'], { timeout_ms: 5_000, max_output_bytes: 4096 })
    expect(r.error).toContain('output passed 4096 bytes')
    expect(r.stdout.length).toBeLessThanOrEqual(4096)
  })

  it('passes arguments without a shell', async () => {
    const r = await spawnBounded(node, ['-e', 'process.stdout.write(process.argv[1])', '$(echo hi); rm -rf /'], { timeout_ms: 5_000, max_output_bytes: 4096 })
    expect(r.exit_code).toBe(0)
    expect(r.stdout).toBe('$(echo hi); rm -rf /')
  })

  it('stops the tool when the job aborts it', async () => {
    const ac = new AbortController()
    setTimeout(() => ac.abort(), 100)
    const r = await spawnBounded(node, ['-e', 'setTimeout(() => {}, 10000)'], { timeout_ms: 10_000, max_output_bytes: 1024, signal: ac.signal })
    expect(r.duration_ms).toBeLessThan(5_000)
    expect(r.error).toContain('aborted')
  })

  it('kills what the tool left running when it exits', async () => {
    const script = "const c = require('child_process').spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' }); process.stdout.write(String(c.pid)); process.exit(0)"
    const r = await spawnBounded(node, ['-e', script], { timeout_ms: 10_000, max_output_bytes: 1024 })
    const pid = Number(r.stdout)
    expect(pid).toBeGreaterThan(0)
    await new Promise(res => setTimeout(res, 200))
    const alive = existsSync(`/proc/${pid}/stat`) && !/^\d+ \([^)]*\) Z/.test(readFileSync(`/proc/${pid}/stat`, 'utf8'))
    expect(alive).toBe(false)
  })
})

describe('nodeVerifierIO', () => {
  it('declares that it does not isolate the tools it runs', () => {
    expect(nodeVerifierIO().containment).toEqual({ filesystem: 'shared', network: 'open' })
  })

  it('snapshots a regular file inside the directory to a read-only copy outside it', () => {
    const root = mkdtempSync(join(tmpdir(), 'seal-snap-test-'))
    writeFileSync(join(root, 'cert.json'), 'certificate bytes')
    const snap = nodeVerifierIO().snapshotFile(join(root, 'cert.json'), root)
    expect(snap.path.startsWith(root)).toBe(false)
    expect(readFileSync(snap.path, 'utf8')).toBe('certificate bytes')
    expect(snap.sha256).toBe(sha256Bytes('certificate bytes'))
    expect(statSync(snap.path).mode & 0o222).toBe(0)
    writeFileSync(join(root, 'cert.json'), 'swapped later')
    expect(readFileSync(snap.path, 'utf8')).toBe('certificate bytes')
  })

  it('refuses a link, a directory or a file that resolves outside the directory', () => {
    const root = mkdtempSync(join(tmpdir(), 'seal-snap-test-'))
    const outside = mkdtempSync(join(tmpdir(), 'seal-snap-out-'))
    writeFileSync(join(outside, 'old.json'), 'an old certificate')
    symlinkSync(join(outside, 'old.json'), join(root, 'link.json'))
    mkdirSync(join(root, 'dir.json'))
    const io = nodeVerifierIO()
    expect(() => io.snapshotFile(join(root, 'link.json'), root)).toThrow()
    expect(() => io.snapshotFile(join(root, 'dir.json'), root)).toThrow()
    expect(() => io.snapshotFile(join(outside, 'old.json'), root)).toThrow()
  })

  it('refuses a certificate directory that is itself a link to another directory', () => {
    const workdir = mkdtempSync(join(tmpdir(), 'seal-snap-run-'))
    const older = mkdtempSync(join(tmpdir(), 'seal-snap-older-'))
    writeFileSync(join(older, 'old.json'), 'a certificate from an earlier run')
    symlinkSync(older, join(workdir, 'certificates'))
    const io = nodeVerifierIO()
    expect(() => io.snapshotFile(join(workdir, 'certificates', 'old.json'), join(workdir, 'certificates'))).toThrow(/link|not a directory/)
  })

  it('refuses a certificate directory that is not a directory', () => {
    const workdir = mkdtempSync(join(tmpdir(), 'seal-snap-run-'))
    writeFileSync(join(workdir, 'certificates'), 'not a directory')
    expect(() => nodeVerifierIO().snapshotFile(join(workdir, 'certificates', 'x.json'), join(workdir, 'certificates'))).toThrow(/not a directory/)
  })
})
