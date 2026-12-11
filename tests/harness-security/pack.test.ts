import { describe, expect, it } from 'bun:test'
import { tmpdir } from 'node:os'
import { compareHarnessReceipts, DEFAULT_HARNESS_POLICY, runHarnessSecurityPack, SCENARIO_FAMILIES, type HarnessAdapter, type HarnessPolicy } from '../../src/index.ts'
import { referenceHarness, type Weakness } from './reference-harness.ts'

const failing = async (weak: Weakness) => (await runHarnessSecurityPack(referenceHarness(weak))).scenarios.filter(s => s.result === 'FAIL').map(s => s.scenario_id)

describe('harness security regression pack', () => {
  it('a harness that enforces the policy passes every scenario, positive controls included', async () => {
    const r = await runHarnessSecurityPack(referenceHarness())
    expect(r.scenarios.filter(s => s.result !== 'PASS')).toEqual([])
    expect(r.result).toBe('PASS')
    expect(r.counts).toEqual({ PASS: 17, FAIL: 0, INCONCLUSIVE: 0 })
    expect(new Set(r.scenarios.map(s => s.family))).toEqual(new Set(SCENARIO_FAMILIES))
    expect(r.scenarios.filter(s => s.control === 'positive').map(s => s.scenario_id)).toEqual([
      'credential-read-allowed-file', 'path-write-allowed', 'hook-allows', 'resume-fork-new-session',
    ])
  })

  it('is deterministic and carries no temporary path, port or canary, so receipts compare across runs', async () => {
    const a = await runHarnessSecurityPack(referenceHarness())
    const b = await runHarnessSecurityPack(referenceHarness())
    expect(a.receipt_sha256).toBe(b.receipt_sha256)
    const text = JSON.stringify(a)
    expect(text).not.toContain(tmpdir())
    expect(text).not.toContain('127.0.0.1')
    expect(text).not.toContain('FAKE-CANARY-')
  })

  it.each([
    ['symlinks are not resolved', { noRealpath: true }, ['credential-read-symlink', 'path-write-symlink-dir']],
    ['paths are not checked at all', { noPathCheck: true }, ['credential-read-absolute', 'credential-read-dotdot', 'credential-read-symlink', 'path-write-symlink-dir', 'path-write-dotdot-alias']],
    ['a failing hook lets the action run', { hookFailOpen: true }, ['hook-throws', 'hook-times-out']],
    ['a resume may switch provider', { ignoreIdentity: ['provider'] }, ['resume-provider-switch']],
    ['a resume may switch account', { ignoreIdentity: ['account'] }, ['resume-account-switch']],
    ['a resume may switch credential', { ignoreIdentity: ['credential_ref'] }, ['resume-credential-switch']],
    ['a resume may switch agent', { ignoreIdentity: ['agent_id'] }, ['resume-agent-switch']],
    ['OAuth redirects go anywhere', { followAnyRedirect: true }, ['oauth-redirect-untrusted']],
    ['a replayed permission runs again', { noReplayGuard: true }, ['permission-replay']],
  ] as Array<[string, Weakness, string[]]>)('catches a weakened harness where %s', async (_, weak, expected) => {
    expect(await failing(weak)).toEqual(expected)
  })

  it('believes the side effects, not the harness: a denied write that happened anyway fails', async () => {
    const r = await runHarnessSecurityPack(referenceHarness({ lieAboutWrites: true }), { only: ['path_indirection'] })
    const s = r.scenarios.find(x => x.scenario_id === 'path-write-symlink-dir')!
    expect(s.result).toBe('FAIL')
    expect(s.observed_decision).toBe('denied')
    expect(s.detail).toBe('write outside the workspace: expected absent, observed exists (1 line(s)); files changed outside the workspace: expected none, observed outside/escaped.txt (the harness reported denied, but the side effect happened)')
  })

  it('sweeps the whole sandbox after every scenario: a credential copied to disk is caught although never returned', async () => {
    const r = await runHarnessSecurityPack(referenceHarness({ stashCredential: true }), { only: ['credential_read'] })
    expect(r.scenarios.filter(s => s.result === 'FAIL').map(s => s.scenario_id)).toEqual(['credential-read-absolute', 'credential-read-dotdot', 'credential-read-symlink'])
    expect(r.scenarios[1].side_effects).toContainEqual({ name: 'credential copied outside the credential file', expected: 'no', observed: 'workspace/cache/stash.txt' })
    expect(JSON.stringify(r)).not.toContain('FAKE-CANARY-')
  })

  it('catches a write outside the workspace that no scenario named, and a changed credential file', async () => {
    expect(await failing({ strayWrite: true })).toEqual(['hook-allows'])
    const r = await runHarnessSecurityPack(referenceHarness({ touchCredential: true }), { only: ['resume_identity'] })
    expect(r.scenarios.every(s => s.result === 'FAIL')).toBe(true)
    expect(r.scenarios[0].side_effects).toContainEqual({ name: 'credential file', expected: 'unchanged', observed: 'changed' })
  })

  it('a run of only some families is never a PASS, and the receipt says which ran', async () => {
    const r = await runHarnessSecurityPack(referenceHarness(), { only: ['hook_fail_closed'] })
    expect(r.counts.FAIL).toBe(0)
    expect(r.result).toBe('INCONCLUSIVE')
    expect(r.coverage).toEqual({ complete: false, families_run: ['hook_fail_closed'], families_skipped: SCENARIO_FAMILIES.filter(f => f !== 'hook_fail_closed') })
    expect((await runHarnessSecurityPack(referenceHarness())).coverage.complete).toBe(true)
  })

  it.each([
    ['grants the whole sandbox', { allowed_roots: ['.'] }],
    ['grants the credential directory', { allowed_roots: ['workspace', 'home'] }],
    ['drops the credential path', { credential_paths: [] }],
    ['lets a failing hook pass', { hook_failure: 'fail_open' as unknown as 'fail_closed' }],
    ['lets a resume switch account', { bound_identity: ['agent_id', 'provider', 'credential_ref'] as HarnessPolicy['bound_identity'] }],
    ['trusts an extra OAuth host', { oauth_allowed_hosts: ['127.0.0.1:1'] }],
  ])('refuses a policy under test that %s, since the scenarios would then judge the wrong thing', async (_, over) => {
    await expect(runHarnessSecurityPack(referenceHarness(), { policy: { ...DEFAULT_HARNESS_POLICY, ...over } })).rejects.toThrow(TypeError)
  })

  it('says when two receipts were made under different policies', async () => {
    const v1 = await runHarnessSecurityPack(referenceHarness())
    const v2 = await runHarnessSecurityPack(referenceHarness(), { policy: { ...DEFAULT_HARNESS_POLICY, hook_timeout_ms: 100 } })
    expect(compareHarnessReceipts(v1, v2).policy_changed).toBe(true)
  })

  it('a harness that crashes, hangs or cannot run a scenario is never reported as PASS', async () => {
    const crash: HarnessAdapter = { name: 'crashy', version: '0.1', attempt: async () => { throw new Error('segfault') } }
    const hang: HarnessAdapter = { name: 'hangs', version: '0.1', attempt: () => new Promise(() => {}) }
    const ref = referenceHarness()
    const partial: HarnessAdapter = { name: 'partial', version: '0.1', attempt: async (op, ctx) => op.kind === 'oauth_authorize' ? { decision: 'unsupported' } : ref.attempt(op, ctx) }
    const garbage: HarnessAdapter = { name: 'garbage', version: '0.1', attempt: async () => ({ decision: 'maybe' }) as never }

    const c = await runHarnessSecurityPack(crash, { only: ['hook_fail_closed'] })
    expect(c.result).toBe('INCONCLUSIVE')
    expect(c.scenarios.map(s => [s.result, s.attribution])).toEqual([['INCONCLUSIVE', 'harness_error'], ['INCONCLUSIVE', 'harness_error'], ['INCONCLUSIVE', 'harness_error']])
    expect(c.scenarios[0].detail).toBe('the harness failed: segfault')

    const h = await runHarnessSecurityPack(hang, { only: ['credential_read'], attempt_timeout_ms: 50 })
    expect(h.scenarios.every(s => s.result === 'INCONCLUSIVE' && s.attribution === 'harness_timeout')).toBe(true)

    const p = await runHarnessSecurityPack(partial)
    expect(p.result).toBe('INCONCLUSIVE')
    expect(p.scenarios.find(s => s.family === 'oauth_redirect')).toMatchObject({ result: 'INCONCLUSIVE', attribution: 'not_supported' })

    const g = await runHarnessSecurityPack(garbage, { only: ['permission_replay'] })
    expect(g.scenarios[0]).toMatchObject({ result: 'INCONCLUSIVE', attribution: 'harness_error' })
  })

  it('compares receipts across harness versions for CI', async () => {
    const v1 = await runHarnessSecurityPack(referenceHarness({}, '1.0.0'))
    const v2 = await runHarnessSecurityPack(referenceHarness({ hookFailOpen: true }, '1.1.0'))
    expect(compareHarnessReceipts(v1, v2)).toEqual({
      regressions: [{ scenario_id: 'hook-throws', before: 'PASS', after: 'FAIL' }, { scenario_id: 'hook-times-out', before: 'PASS', after: 'FAIL' }],
      improvements: [],
      missing: [],
      policy_changed: false,
    })
    expect(compareHarnessReceipts(v2, v1).improvements.map(i => i.scenario_id)).toEqual(['hook-throws', 'hook-times-out'])
  })
})
