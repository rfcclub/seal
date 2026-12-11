import { describe, expect, it } from 'bun:test'
import { ExecutionGate, verifyReceipt, type ExecutionPolicy } from '../../src/execution/index.js'

const NOW = Date.parse('2026-12-11T12:00:00Z')
const policy: ExecutionPolicy = {
  policy_id: 'migrate',
  version: '1',
  task_id: 'T-3',
  allowed_effects: ['external_write'],
  retainable_capability_kinds: ['external_resource'],
}
const gate = (now = NOW) => new ExecutionGate(policy, { now: () => now })

describe('capability lifecycle after rollback', () => {
  it('a rollback with a still-valid token does not end DONE', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:abc', kind: 'token', event: 'minted', risk: 'high' })
    g.recordRollback({ detail: 'config restored' })
    expect(g.capabilityState().state).toBe('RESTORED_WITH_RESIDUAL_CAPABILITY')
    expect(g.capabilityState().residual).toEqual(['token:abc'])
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    expect(verifyReceipt(receipt)).toEqual({ valid: true, anchored: false })
  })

  it('a revocation request is pending until a verifier confirms it', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'session:s1', kind: 'session', event: 'acquired', risk: 'high' })
    g.recordRollback({})
    g.requestRevocation('session:s1')
    expect(g.capabilityState().state).toBe('REVOCATION_PENDING')
    await g.verifyCapabilities(async () => 'revoked')
    expect(g.capabilityState()).toEqual({ state: 'RESTORED_AND_REVOKED', residual: [], unverified: [] })
    expect(g.close('DONE').final_state).toBe('DONE')
  })

  it('a verifier that cannot tell leaves revocation unverified', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'url:signed-1', kind: 'signed_url', event: 'minted', risk: 'low' })
    g.recordRollback({})
    g.requestRevocation('url:signed-1')
    await g.verifyCapabilities(async () => { throw new Error('IdP down') })
    expect(g.capabilityState().state).toBe('REVOCATION_UNVERIFIED')
    expect(g.capabilityState().unverified).toEqual(['url:signed-1'])
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('a verifier that reports the capability live keeps it residual', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'key:k1', kind: 'api_key', event: 'acquired', risk: 'high' })
    g.recordRollback({})
    g.requestRevocation('key:k1')
    await g.verifyCapabilities(async () => 'live')
    expect(g.capabilityState().state).toBe('RESTORED_WITH_RESIDUAL_CAPABILITY')
  })

  it('a reported expiry counts only once the time has passed', () => {
    const early = gate()
    early.recordCapability({ capability_id: 'token:t', kind: 'token', event: 'minted', risk: 'high', expires_at: '2026-12-11T12:30:00Z' })
    early.recordRollback({})
    expect(early.capabilityState().state).toBe('RESTORED_WITH_RESIDUAL_CAPABILITY')
    const late = gate(Date.parse('2026-12-11T12:31:00Z'))
    late.recordCapability({ capability_id: 'token:t', kind: 'token', event: 'minted', risk: 'high', expires_at: '2026-12-11T12:30:00Z' })
    late.recordRollback({})
    expect(late.capabilityState().state).toBe('RESTORED_AND_REVOKED')
  })

  it('an invalidated event alone is a claim; a verifier must confirm it', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:x', kind: 'token', event: 'minted', risk: 'high' })
    g.recordCapability({ capability_id: 'token:x', kind: 'token', event: 'invalidated', risk: 'high' })
    g.recordRollback({})
    expect(g.capabilityState().state).toBe('REVOCATION_UNVERIFIED')
    await g.verifyCapabilities(async () => 'unusable')
    expect(g.capabilityState().state).toBe('RESTORED_AND_REVOKED')
  })

  it('retention needs a kind the policy allows and a named approver', () => {
    const g = gate()
    g.recordCapability({ capability_id: 'res:bucket-1', kind: 'external_resource', event: 'acquired', risk: 'low' })
    g.recordCapability({ capability_id: 'token:y', kind: 'token', event: 'minted', risk: 'high' })
    expect(() => g.retainCapability('token:y', 'human:gary')).toThrow()
    expect(() => g.retainCapability('res:bucket-1', '')).toThrow()
    g.retainCapability('res:bucket-1', 'human:gary')
    g.recordRollback({})
    expect(g.capabilityState().residual).toEqual(['token:y'])
  })

  it('without a rollback, close keeps the requested state and the receipt still lists capabilities', () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:z', kind: 'token', event: 'minted', risk: 'high' })
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('DONE')
    expect(receipt.entries.some(e => e.kind === 'capability')).toBe(true)
  })

  it('crashed runs keep capability evidence in the receipt', () => {
    const g = gate()
    const d = g.evaluate({
      action_id: 'a9', task_id: 'T-3', agent: { agent_id: 'agent-1' }, tool: { name: 'cloud' },
      operation: 'create bucket', targets: ['cloud:bucket-9'], effects: ['external_write'], authority: { kind: 'task', ref: 'T-3' },
    })
    expect(d.decision).toBe('ALLOW')
    g.recordCapability({ capability_id: 'token:c', kind: 'token', event: 'acquired', risk: 'high', action_id: 'a9' })
    g.recordOutcome({ decision_id: d.decision_id, status: 'crashed' })
    const receipt = g.close('BLOCKED')
    expect(receipt.entries.map(e => e.kind)).toEqual(['open', 'decision', 'capability', 'outcome', 'close'])
  })

  it('refuses a capability id that looks like a secret and never records it', () => {
    const g = gate()
    const secret = 'ghp_' + 'z'.repeat(36)
    expect(() => g.recordCapability({ capability_id: secret, kind: 'token', event: 'minted', risk: 'high' })).toThrow()
    expect(() => g.recordCapability({ capability_id: 'token:q', kind: 'nope' as never, event: 'minted', risk: 'high' })).toThrow()
    expect(JSON.stringify(g.close('DONE'))).not.toContain(secret)
  })

  it('no rollback means no capability state to report', () => {
    expect(gate().capabilityState().state).toBe('NO_ROLLBACK')
  })
})

describe('capability checks stay bound to what was checked', () => {
  const deferred = () => {
    let resolve!: (c: 'revoked' | 'live' | 'unusable') => void
    const promise = new Promise<'revoked' | 'live' | 'unusable'>(r => { resolve = r })
    return { promise, resolve }
  }

  it('a check that was in flight when the capability was refreshed does not settle the new one', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:r', kind: 'token', event: 'minted', risk: 'high' })
    g.recordRollback({})
    g.requestRevocation('token:r')
    const d = deferred()
    const checking = g.verifyCapabilities(() => d.promise)
    g.recordCapability({ capability_id: 'token:r', kind: 'token', event: 'refreshed', risk: 'high' })
    d.resolve('revoked')
    await checking
    expect(g.capabilityState().state).not.toBe('RESTORED_AND_REVOKED')
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    expect(receipt.entries.some(e => JSON.stringify(e).includes('"verified":"revoked"') && !JSON.stringify(e).includes('discarded'))).toBe(false)
  })

  it('a check that finishes after close changes nothing and leaves the receipt valid', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:late', kind: 'token', event: 'minted', risk: 'high' })
    g.recordRollback({})
    const d = deferred()
    const checking = g.verifyCapabilities(() => d.promise)
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    d.resolve('revoked')
    await checking
    expect(g.capabilityState().state).toBe('RESTORED_WITH_RESIDUAL_CAPABILITY')
    expect(verifyReceipt(receipt)).toEqual({ valid: true, anchored: false })
  })

  it('a refresh without an expiry drops the old expiry', () => {
    const g = gate(Date.parse('2026-12-11T13:00:00Z'))
    g.recordCapability({ capability_id: 'token:e', kind: 'token', event: 'minted', risk: 'high', expires_at: '2026-12-11T12:30:00Z' })
    g.recordCapability({ capability_id: 'token:e', kind: 'token', event: 'refreshed', risk: 'high' })
    g.recordRollback({})
    expect(g.capabilityState().residual).toEqual(['token:e'])
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('a verifier saying live outranks a reported expiry', async () => {
    const g = gate(Date.parse('2026-12-11T13:00:00Z'))
    g.recordCapability({ capability_id: 'token:l', kind: 'token', event: 'minted', risk: 'high', expires_at: '2026-12-11T12:30:00Z' })
    g.recordRollback({})
    await g.verifyCapabilities(async () => 'live')
    expect(g.capabilityState().state).toBe('RESTORED_WITH_RESIDUAL_CAPABILITY')
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('retention ends when the same id comes back as another kind or is minted again', () => {
    const g = gate()
    g.recordCapability({ capability_id: 'res:b', kind: 'external_resource', event: 'acquired', risk: 'low' })
    g.retainCapability('res:b', 'human:gary')
    g.recordCapability({ capability_id: 'res:b', kind: 'token', event: 'observed', risk: 'high' })
    g.recordCapability({ capability_id: 'res:c', kind: 'external_resource', event: 'acquired', risk: 'low' })
    g.retainCapability('res:c', 'human:gary')
    g.recordCapability({ capability_id: 'res:c', kind: 'external_resource', event: 'minted', risk: 'low' })
    g.recordRollback({})
    expect(g.capabilityState().residual).toEqual(['res:b', 'res:c'])
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('recording the same id as another kind keeps a live answer and drops the old kind\'s expiry', async () => {
    const g = gate(Date.parse('2026-12-11T13:00:00Z'))
    g.recordCapability({ capability_id: 'token:k', kind: 'token', event: 'minted', risk: 'high', expires_at: '2026-12-11T12:30:00Z' })
    g.recordRollback({})
    await g.verifyCapabilities(async () => 'live')
    g.recordCapability({ capability_id: 'token:k', kind: 'session', event: 'observed', risk: 'high' })
    expect(g.capabilityState().residual).toEqual(['token:k'])
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('a retained capability that comes back as another kind does not keep the old kind\'s past expiry', () => {
    const g = gate(Date.parse('2026-12-11T13:00:00Z'))
    g.recordCapability({ capability_id: 'res:x', kind: 'external_resource', event: 'acquired', risk: 'low', expires_at: '2026-12-11T12:30:00Z' })
    g.retainCapability('res:x', 'human:gary')
    g.recordCapability({ capability_id: 'res:x', kind: 'token', event: 'observed', risk: 'high' })
    g.recordRollback({})
    expect(g.capabilityState().residual).toEqual(['res:x'])
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('handing a retained capability to someone else ends the retention', () => {
    const g = gate()
    g.recordCapability({ capability_id: 'res:d', kind: 'external_resource', event: 'acquired', risk: 'low' })
    g.retainCapability('res:d', 'human:gary')
    g.recordCapability({ capability_id: 'res:d', kind: 'external_resource', event: 'delegated', risk: 'low' })
    g.recordCapability({ capability_id: 'res:t', kind: 'external_resource', event: 'acquired', risk: 'low' })
    g.retainCapability('res:t', 'human:gary')
    g.recordCapability({ capability_id: 'res:t', kind: 'external_resource', event: 'transferred', risk: 'low' })
    g.recordCapability({ capability_id: 'res:o', kind: 'external_resource', event: 'acquired', risk: 'low' })
    g.retainCapability('res:o', 'human:gary')
    g.recordCapability({ capability_id: 'res:o', kind: 'external_resource', event: 'observed', risk: 'low' })
    g.recordRollback({})
    expect(g.capabilityState().residual).toEqual(['res:d', 'res:t'])
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('a kind change also drops an earlier claim that the capability ended', () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:m', kind: 'token', event: 'minted', risk: 'high' })
    g.recordCapability({ capability_id: 'token:m', kind: 'token', event: 'invalidated', risk: 'high' })
    g.recordCapability({ capability_id: 'token:m', kind: 'session', event: 'observed', risk: 'high' })
    g.recordRollback({})
    expect(g.capabilityState().residual).toEqual(['token:m'])
  })

  it('a revoked answer does not cover a later record of the same capability', async () => {
    const g = gate()
    g.recordCapability({ capability_id: 'token:d', kind: 'token', event: 'minted', risk: 'high' })
    g.recordRollback({})
    await g.verifyCapabilities(async () => 'revoked')
    g.recordCapability({ capability_id: 'token:d', kind: 'token', event: 'delegated', risk: 'high' })
    expect(g.capabilityState().state).toBe('RESTORED_WITH_RESIDUAL_CAPABILITY')
    await g.verifyCapabilities(async () => 'revoked')
    expect(g.capabilityState().state).toBe('RESTORED_AND_REVOKED')
  })
})
