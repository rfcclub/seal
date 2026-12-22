import { createHash } from 'node:crypto'
import { mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'bun:test'
import { Seal } from '../../src/index.js'
import { gdpWiredAdapter } from '../../src/formal/adapters/gdp-wired.js'
import { runVerifier, sha256Bytes, type ToolRun, type VerifierIO } from '../../src/formal/adapter.js'
import { parseArgs } from '../../src/cli.js'

const sha = (s: string) => createHash('sha256').update(s).digest('hex')

function fakeIO073(mode: 'proven' | 'broken' | 'unavailable', checkerExitCode = 0): VerifierIO {
  const work = realpathSync(mkdtempSync(join(tmpdir(), 'seal-073-')))
  const certs = new Map<string, Uint8Array>()
  const certFile = join(work, 'certificates', 'Counter.cap-holds.json')
  const run = (command: string, args: string[], exit_code: number, stdout: string, stderr = ''): ToolRun => ({
    command, args, exit_code, stdout, stderr, timed_out: false, duration_ms: 5,
  })
  return {
    workdir: () => work,
    now: () => 1700000000000,
    readFile: (p) => certs.get(p) ?? new Uint8Array(readFileSync(p)),
    snapshotFile: (p) => {
      const bytes = certs.get(p) ?? new Uint8Array()
      return { path: p, sha256: sha256Bytes(bytes) }
    },
    exec: async (command, args) => {
      if (mode === 'unavailable') {
        return { ...run(command, args, null, '', 'not installed'), error: 'spawn ENOENT' }
      }
      if (command === 'gdp-wired' && args[0] === 'help') return run(command, args, 0, 'usage')
      if (command === 'gdp-wired-check' && args.length === 0) return run(command, args, 2, '')
      if (command === 'gdp-wired') {
        const certBytes = Buffer.from(JSON.stringify({ law: 'cap holds' }))
        certs.set(certFile, certBytes)
        const doc = {
          rules: [{
            file: args[1],
            lang: 'TypeScript',
            entry: 'Counter',
            ok: mode === 'proven',
            refusals: [],
            laws: [
              mode === 'proven'
                ? { name: 'cap holds', expr: 'used <= cap', kind: 'law', verdict: 'proven', cert: certFile, ms: 12 }
                : { name: 'cap holds', expr: 'used <= cap', kind: 'law', verdict: 'broken', run: ['cap=1', 'add(2)'], replayed: 'used=2 > cap=1', ms: 8 },
            ],
            assumptions: {
              reachability: { mode: 'from-start', inferredAssumes: ['cap >= 0'] },
              unprovedFnFacts: [],
              environment: ['pure integer steps'],
            },
          }],
        }
        return run(command, args, mode === 'proven' ? 0 : 1, JSON.stringify(doc))
      }
      // Captured gdp-wired-check@0.73.0 array report shape!
      const reportArr = [{
        file: certFile,
        report: {
          kind: 'laws',
          accepted: true,
          claims: [
            { name: 'add_result is a value of its kind', accepted: true },
            { name: 'cap holds', accepted: true },
          ],
        },
      }]
      return run(command, args, checkerExitCode, JSON.stringify(reportArr))
    },
  }
}

describe('gdp-wired@0.73.0 adapter and Seal.review formal integration', () => {
  it('parses 0.73.0 array output from gdp-wired-check and rule assumption ledger', async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'seal-073-src-')))
    try {
      const counterPath = join(dir, 'counter.ts')
      const content = '// gdp: law cap holds: used <= cap\nexport class Counter { used = 0; cap = 1 }\n'
      writeFileSync(counterPath, content)
      const adapter = gdpWiredAdapter({ version: '0.73.0' })
      const r = await runVerifier(
        adapter,
        {
          contract: { id: 'c1', sha256: sha('c1') },
          target: { revision: 'r1', language: 'typescript', files: [{ path: counterPath, sha256: sha(content) }] },
          properties: ['cap holds'],
          limits: { timeout_ms: 5000 },
        },
        fakeIO073('proven'),
        { allow_uncontained: true },
      )
      expect(r.status).toBe('ran')
      if (r.status !== 'ran') throw new Error('expected ran')
      expect(r.evidence.results).toEqual([
        expect.objectContaining({
          property_id: 'cap holds',
          status: 'PROVEN_CHECKED',
          checker: expect.objectContaining({ name: 'gdp-wired-check', version: '0.73.0', accepted: true }),
        }),
      ])
      expect(r.evidence.assumptions.some(a => a.includes('reachability assumes cap >= 0'))).toBe(true)
      expect(r.evidence.assumptions.some(a => a.includes('environment assumes pure integer steps'))).toBe(true)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('Seal.review runs gdp-wired automatically on annotated stateful files and blocks broken laws', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'seal-auto-formal-'))
    try {
      const file = join(dir, 'counter.ts')
      writeFileSync(file, '// gdp: law cap holds: used <= cap\nexport class Counter { used = 0; cap = 1 }\n')

      const provenVerdict = await Seal.review(
        {
          artifact_type: 'code_diff',
          spec: null,
          output: 'Implemented bounded Counter class.',
          evidence: {
            diff: '',
            test_log: '✓ rejects request above cap\n2 pass, 0 fail',
            build_log: 'tsc 0 errors',
            references: [],
          },
          risk_hint: 'LOW',
        },
        {
          operatorLowRisk: true,
          formal: { mode: 'auto', cwd: dir, files: [file], io: fakeIO073('proven') },
        },
      )
      expect(provenVerdict.verdict).toBe('PASS')
      expect(provenVerdict.formal_verification?.status).toBe('PROVEN_CHECKED')
      expect(provenVerdict.formal_verification?.proven).toBe(1)

      const brokenVerdict = await Seal.review(
        {
          artifact_type: 'code_diff',
          spec: null,
          output: 'Implemented bounded Counter class.',
          evidence: {
            diff: '',
            test_log: '✓ rejects request above cap\n2 pass, 0 fail',
            build_log: 'tsc 0 errors',
            references: [],
          },
          risk_hint: 'LOW',
        },
        {
          operatorLowRisk: true,
          formal: { mode: 'auto', cwd: dir, files: [file], io: fakeIO073('broken') },
        },
      )
      expect(brokenVerdict.verdict).toBe('BLOCK')
      expect(brokenVerdict.blocking_issues.some(i => i.rule_id === 'FM-002')).toBe(true)

      const reqMissingTool = await Seal.review(
        {
          artifact_type: 'code_diff',
          spec: null,
          output: 'Implemented bounded Counter class.',
          evidence: {
            diff: '',
            test_log: '✓ rejects request above cap\n2 pass, 0 fail',
            build_log: '',
            references: [],
          },
          risk_hint: 'LOW',
        },
        {
          operatorLowRisk: true,
          formal: { mode: 'required', cwd: dir, files: [file], io: fakeIO073('unavailable') },
        },
      )
      expect(reqMissingTool.verdict).toBe('BLOCK')
      expect(reqMissingTool.blocking_issues.some(i => i.rule_id === 'FM-001')).toBe(true)

      const failedCheckerExit = await runVerifier(
        gdpWiredAdapter({ version: '0.73.0' }),
        {
          contract: { id: 'c2', sha256: sha('c2') },
          target: { revision: 'r2', language: 'typescript', files: [{ path: file, sha256: sha(readFileSync(file, 'utf8')) }] },
          properties: ['cap holds'],
          limits: { timeout_ms: 5000 },
        },
        fakeIO073('proven', 9),
        { allow_uncontained: true },
      )
      expect(failedCheckerExit.status).toBe('ran')
      if (failedCheckerExit.status !== 'ran') throw new Error('expected ran')
      expect(failedCheckerExit.evidence.results[0]!.status).toBe('INVALID_EVIDENCE')
      expect(failedCheckerExit.evidence.results[0]!.detail).toContain('exited non-zero (9)')
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('parseArgs validates --formal modes cleanly', () => {
    expect(parseArgs(['code', 'a.ts', '--formal', 'required']).errors).toEqual([])
    expect(parseArgs(['code', 'a.ts', '--formal', 'bogus']).errors).toEqual([
      '--formal must be one of: off, auto, required',
    ])
  })
})
