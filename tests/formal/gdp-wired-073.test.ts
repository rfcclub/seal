import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'bun:test'
import { Seal } from '../../src/index.js'
import { gdpWiredAdapter } from '../../src/formal/adapters/gdp-wired.js'
import { nodeVerifierIO, runVerifier, sha256Bytes, type ToolRun, type VerifierIO } from '../../src/formal/adapter.js'
import { evaluateFormalReview } from '../../src/formal/auto.js'
import { parseArgs } from '../../src/cli.js'

const sha = (s: string) => createHash('sha256').update(s).digest('hex')

function fakeIO073(mode: 'proven' | 'broken' | 'unavailable' | 'unreplayed', checkerExitCode = 0): VerifierIO {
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
                : { name: 'cap holds', expr: 'used <= cap', kind: 'law', verdict: 'broken', run: ['cap=1', 'add(2)'], ...(mode === 'broken' ? { replayed: 'used=2 > cap=1' } : {}), ms: 8 },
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

  it('rejects symlink certificate leaves via real snapshotFile while accepting regular certificates', async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'seal-fs-cert-')))
    const work = realpathSync(mkdtempSync(join(tmpdir(), 'seal-fs-work-')))
    try {
      const counterPath = join(dir, 'counter.ts')
      const content = '// gdp: law cap holds: used <= cap\nexport class Counter { used = 0; cap = 1 }\n'
      writeFileSync(counterPath, content)

      const certDir = join(work, 'certificates')
      mkdirSync(certDir, { recursive: true })
      const realCert = join(certDir, 'real.cert.json')
      const outside = join(dir, 'outside.cert.json')
      const symCert = join(certDir, 'sym.cert.json')
      writeFileSync(realCert, '{"law":"cap holds"}')
      writeFileSync(outside, '{"law":"cap holds"}')
      symlinkSync(outside, symCert)

      const realIO = nodeVerifierIO()
      const makeFSIO = (certName: string): VerifierIO => ({
        workdir: () => work,
        now: realIO.now,
        readFile: realIO.readFile,
        snapshotFile: realIO.snapshotFile,
        exec: async (command, args) => {
          if (command === 'gdp-wired' && args[0] === 'help') {
            return { command, args, exit_code: 0, stdout: 'ok', stderr: '', timed_out: false, duration_ms: 1 }
          }
          if (command === 'gdp-wired-check' && args.length === 0) {
            return { command, args, exit_code: 2, stdout: '', stderr: '', timed_out: false, duration_ms: 1 }
          }
          if (command === 'gdp-wired') {
            return {
              command,
              args,
              exit_code: 0,
              stdout: JSON.stringify({
                rules: [{ file: args[1], entry: 'Counter', ok: true, refusals: [], laws: [{ name: 'cap holds', verdict: 'proven', cert: certName }] }],
              }),
              stderr: '',
              timed_out: false,
              duration_ms: 1,
            }
          }
          return {
            command,
            args,
            exit_code: 0,
            stdout: JSON.stringify([{ file: args[args.length - 1], report: { kind: 'laws', accepted: true, claims: [{ name: 'cap holds', accepted: true }] } }]),
            stderr: '',
            timed_out: false,
            duration_ms: 1,
          }
        },
      })

      const symRes = await runVerifier(
        gdpWiredAdapter({ version: '0.73.0' }),
        {
          contract: { id: 'c-sym', sha256: sha('c-sym') },
          target: { revision: 'r1', language: 'typescript', files: [{ path: counterPath, sha256: sha(content) }] },
          properties: ['cap holds'],
          limits: { timeout_ms: 5000 },
        },
        makeFSIO('sym.cert.json'),
        { allow_uncontained: true },
      )
      expect(symRes.status).toBe('ran')
      if (symRes.status !== 'ran') throw new Error('expected ran')
      expect(symRes.evidence.results[0]!.status).toBe('INVALID_EVIDENCE')

      const regRes = await runVerifier(
        gdpWiredAdapter({ version: '0.73.0' }),
        {
          contract: { id: 'c-reg', sha256: sha('c-reg') },
          target: { revision: 'r2', language: 'typescript', files: [{ path: counterPath, sha256: sha(content) }] },
          properties: ['cap holds'],
          limits: { timeout_ms: 5000 },
        },
        makeFSIO('real.cert.json'),
        { allow_uncontained: true },
      )
      expect(regRes.status).toBe('ran')
      if (regRes.status !== 'ran') throw new Error('expected ran')
      expect(regRes.evidence.results[0]!.status).toBe('PROVEN_CHECKED')
    } finally {
      rmSync(dir, { recursive: true, force: true })
      rmSync(work, { recursive: true, force: true })
    }
  })

  it('tracks unreadable/mixed-unannotated required files and marks partial multi-language runs honestly', async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'seal-auto-mixed-')))
    try {
      const okTs = join(dir, 'limiter.ts')
      const bareTs = join(dir, 'quota.ts')
      const pyFile = join(dir, 'budget.py')
      writeFileSync(okTs, '// gdp: law cap holds: used <= cap\nexport const cap = 1\n')
      writeFileSync(bareTs, 'export function spendQuota(balance: number) { return balance - 1 }\n')
      writeFileSync(pyFile, '# gdp: law py cap: used <= cap\ndef check(used, cap): return used <= cap\n')

      // Required mode with unreadable/missing file emits FM-006
      const missingRes = await evaluateFormalReview(
        {
          artifact_type: 'code_diff',
          spec: null,
          output: 'Updated quota balance logic.',
          evidence: { diff: '', test_log: '2 pass, 0 fail', build_log: '', references: [] },
        },
        { formal: { mode: 'required', cwd: dir, files: ['does-not-exist.ts'], io: fakeIO073('proven') } },
      )
      expect(missingRes.report.status).toBe('FAILED')
      expect(missingRes.issues.some(i => i.rule_id === 'FM-006')).toBe(true)

      // Required mode with annotated + unannotated stateful file catches FM-005 on the unannotated file
      const mixedRes = await evaluateFormalReview(
        {
          artifact_type: 'code_diff',
          spec: null,
          output: 'Updated limiter and quota.',
          evidence: { diff: '', test_log: '2 pass, 0 fail', build_log: '', references: [] },
        },
        { formal: { mode: 'required', cwd: dir, files: [okTs, bareTs], io: fakeIO073('proven') } },
      )
      expect(mixedRes.report.status).toBe('FAILED')
      expect(mixedRes.issues.some(i => i.rule_id === 'FM-005' && i.evidence.includes('quota.ts'))).toBe(true)

      // Multi-language auto run where TS passes and Python discovery is skipped reports PARTIAL cleanly
      const base = fakeIO073('proven')
      let helpCalls = 0
      const multiLangIO: VerifierIO = {
        ...base,
        exec: async (cmd, args, opts) => {
          if (cmd === 'gdp-wired' && args[0] === 'help') {
            helpCalls++
            if (helpCalls > 1) {
              return { command: cmd, args, exit_code: 1, stdout: '', stderr: 'python extractor unavailable', timed_out: false, duration_ms: 1 }
            }
          }
          return base.exec(cmd, args, opts)
        },
      }
      const partialRes = await evaluateFormalReview(
        {
          artifact_type: 'code_diff',
          spec: null,
          output: 'Updated TS and Python rules.',
          evidence: { diff: '', test_log: '2 pass, 0 fail', build_log: '', references: [] },
        },
        { formal: { mode: 'auto', cwd: dir, files: ['limiter.ts', 'budget.py'], io: multiLangIO } },
      )
      expect(partialRes.issues).toEqual([])
      expect(partialRes.report.status).toBe('PARTIAL')
      expect(partialRes.report.proven).toBe(1)
      expect(partialRes.report.unverified).toBe(1)
      expect(partialRes.report.proven_files).toEqual(['limiter.ts'])
      expect(partialRes.report.skipped_files).toEqual(['budget.py'])
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('formal diff scope and operator negative controls (#107)', () => {
  const input = (diff: string) => ({ artifact_type: 'code_diff' as const, spec: null, output: diff || 'Review source.', risk_hint: null, evidence: { diff, test_log: '', build_log: '', references: [] } })
  const diff = (path: string, hunk: string) => `diff --git a/${path} b/${path}\n--- a/${path}\n+++ b/${path}\n${hunk}\n`

  it('ignores distant unchanged keywords but checks context, removal, full source and malformed input', async () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'seal-scope-')))
    try {
      const file = 'service.ts'
      const body = ['const cap = 1', 'function guard() {', '  return used > 0', '}', '', '', '', '', 'const name = "new"'].join('\n') + '\n'
      writeFileSync(join(dir, file), body)
      const review = (patch: string) => evaluateFormalReview(input(patch), { formal: { mode: 'required', cwd: dir, files: [file], io: fakeIO073('proven') } })
      const unrelated = await review(diff(file, '@@ -9 +9 @@\n-const name = "old"\n+const name = "new"'))
      expect(unrelated.issues.some(i => i.rule_id === 'FM-005')).toBe(false)
      const context = await review(diff(file, '@@ -1,3 +1,3 @@\n const cap = 1\n function guard() {\n-  return used >= 0\n+  return used > 0'))
      expect(context.issues.some(i => i.rule_id === 'FM-005')).toBe(true)
      expect((await review(diff(file, '@@ -3 +3 @@\n-  return used >= 0\n+  return used > 0'))).issues.some(i => i.rule_id === 'FM-005')).toBe(true)
      const removal = await review(diff(file, '@@ -8,2 +8 @@\n-const budget = 1\n '))
      expect(removal.issues.some(i => i.rule_id === 'FM-005')).toBe(true)
      expect((await review('')).issues.some(i => i.rule_id === 'FM-005')).toBe(true)
      expect((await review(diff(file, '@@ -9,8 +9,8 @@\n-const name = "old"\n+const name = "new"'))).issues.some(i => i.rule_id === 'FM-005')).toBe(true)
      expect((await review(diff(file, '@@ -9 +9 @@\n-const name = "old"\n+const name = "forged"'))).issues.some(i => i.rule_id === 'FM-005')).toBe(true)
    } finally { rmSync(dir, { recursive: true, force: true }) }
  })

  it('requires a separately confirmed control and rejects policy inside the reviewed tree', async () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'seal-controls-')))
    const dir = join(root, 'repo')
    mkdirSync(join(dir, 'fixtures'), { recursive: true })
    const path = 'fixtures/broken.ts'
    const source = '// gdp: law cap holds: used <= cap\nexport const cap = 1\n'
    writeFileSync(join(dir, path), source)
    const policy = join(root, 'policy.json')
    const declaration = JSON.stringify({ negative_controls: [{ path, law: 'cap holds' }] })
    writeFileSync(policy, declaration)
    writeFileSync(join(dir, 'policy.json'), declaration)
    const patch = diff(path, '@@ -1,2 +1,2 @@\n // gdp: law cap holds: used <= cap\n-export const cap = 2\n+export const cap = 1')
    const review = (mode: 'proven' | 'broken' | 'unavailable' | 'unreplayed', negativeControlPolicy?: string) => evaluateFormalReview(input(patch), { formal: { mode: 'required', cwd: dir, io: fakeIO073(mode), negativeControlPolicy } })
    try {
      const control = await review('broken', policy)
      expect(control.issues).toEqual([])
      expect(control.report.negative_controls).toEqual([expect.objectContaining({ path, law: 'cap holds', status: 'CONFIRMED' })])
      expect((await review('proven', policy)).report.status).toBe('FAILED')
      expect((await review('unavailable', policy)).report.status).toBe('FAILED')
      expect((await review('unreplayed', policy)).report.status).toBe('FAILED')
      expect((await review('broken', join(dir, 'policy.json'))).report.status).toBe('FAILED')
      expect((await review('broken')).issues.some(i => i.rule_id === 'FM-002')).toBe(true)
      writeFileSync(join(dir, 'service.ts'), 'export const budget = 1\n')
      const mixedPatch = patch + diff('service.ts', '@@ -1 +1 @@\n-export const budget = 2\n+export const budget = 1')
      const mixed = await evaluateFormalReview(input(mixedPatch), { formal: { mode: 'required', cwd: dir, io: fakeIO073('broken'), negativeControlPolicy: policy } })
      expect(mixed.issues.some(i => i.rule_id === 'FM-005')).toBe(true)
      expect(mixed.report.negative_controls?.[0]?.status).toBe('CONFIRMED')
      const policyPatch = patch + diff('../policy.json', `@@ -1 +1 @@\n-{}\n+${declaration}`)
      const changedPolicy = await evaluateFormalReview(input(policyPatch), { formal: { mode: 'required', cwd: dir, io: fakeIO073('broken'), negativeControlPolicy: policy } })
      expect(changedPolicy.issues.some(i => i.rule_id === 'FM-007')).toBe(true)
      expect(changedPolicy.report.negative_controls).toBeUndefined()
      writeFileSync(policy, JSON.stringify({ negative_controls: [{ path, law: 'absent' }] }))
      expect((await review('broken', policy)).report.status).toBe('FAILED')
    } finally { rmSync(root, { recursive: true, force: true }) }
  })
})
