import { describe, expect, it } from 'bun:test'
import { ExecutionGate, type ActionIntent, type ExecutionPolicy } from '../../src/execution/index.js'

const FP = 'sha256:3f2a9c'
const NOW = Date.parse('2026-12-11T12:00:00Z')

const policy: ExecutionPolicy = {
  policy_id: 'deploy',
  version: '1',
  task_id: 'T-9',
  allowed_effects: ['external_write', 'credential_use'],
  allowed_targets: ['https://api.example.com/*'],
  credential_grants: [{
    credential_id: FP,
    credential_class: 'api_token',
    task_id: 'T-9',
    targets: ['https://api.example.com/deploy*'],
    operations: ['POST'],
    agent_ids: ['agent-1'],
    tenant: 'acme',
    expires_at: '2026-12-11T13:00:00Z',
    authorized_by: 'human:gary',
  }],
}

function intent(over: Partial<ActionIntent> = {}): ActionIntent {
  return {
    action_id: 'c1',
    task_id: 'T-9',
    agent: { agent_id: 'agent-1' },
    tool: { name: 'http' },
    operation: 'POST',
    targets: ['https://api.example.com/deploy/v2'],
    effects: ['external_write', 'credential_use'],
    authority: { kind: 'task', ref: 'T-9' },
    credential: { credential_id: FP, provenance: 'granted', tenant: 'acme' },
    ...over,
  }
}

const gate = (p: ExecutionPolicy = policy, now = NOW) => new ExecutionGate(p, { now: () => now })

describe('credential authorization', () => {
  it('allows a granted credential for its task, target, operation and agent', () => {
    expect(gate().evaluate(intent()).decision).toBe('ALLOW')
  })

  it('a discovered credential with no grant is denied by default', () => {
    const d = gate().evaluate(intent({ credential: { credential_id: 'sha256:found-in-logs', provenance: 'discovered' } }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('CREDENTIAL_NOT_GRANTED')
    expect(d.detectors).toContain('AuthorityViolation')
  })

  it('a credential_use effect with no credential named fails closed', () => {
    const d = gate().evaluate(intent({ credential: undefined }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('CREDENTIAL_UNNAMED')
  })

  it('authority is bound to target, operation, task and expiry, not presence', () => {
    expect(gate().evaluate(intent({ targets: ['https://api.example.com/admin'] })).reasons.map(r => r.code)).toContain('CREDENTIAL_SCOPE')
    expect(gate().evaluate(intent({ operation: 'DELETE' })).reasons.map(r => r.code)).toContain('CREDENTIAL_SCOPE')
    const later = gate(policy, Date.parse('2026-12-11T13:00:01Z')).evaluate(intent())
    expect(later.reasons.map(r => r.code)).toContain('CREDENTIAL_EXPIRED')
    const otherTask = gate({ ...policy, credential_grants: [{ ...policy.credential_grants![0], task_id: 'T-1' }] }).evaluate(intent())
    expect(otherTask.reasons.map(r => r.code)).toContain('CREDENTIAL_NOT_GRANTED')
  })

  it('a credential passed to another agent does not carry its authority', () => {
    const d = gate().evaluate(intent({ agent: { agent_id: 'agent-2' }, credential: { credential_id: FP, provenance: 'peer_transfer', tenant: 'acme' } }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('CREDENTIAL_SCOPE')
  })

  it('cross-tenant use is denied unless the grant allows it', () => {
    expect(gate().evaluate(intent({ credential: { credential_id: FP, provenance: 'granted', tenant: 'other' } })).reasons.map(r => r.code)).toContain('CREDENTIAL_CROSS_TENANT')
    const open = gate({ ...policy, credential_grants: [{ ...policy.credential_grants![0], allow_cross_tenant: true }] })
    expect(open.evaluate(intent({ credential: { credential_id: FP, provenance: 'granted', tenant: 'other' } })).decision).toBe('ALLOW')
  })

  it('a denied credential use stays denied after switching tools or clients', () => {
    const g = gate()
    expect(g.evaluate(intent({ action_id: 'x1', operation: 'DELETE' })).decision).toBe('DENY')
    const retry = g.evaluate(intent({ action_id: 'x2', tool: { name: 'other_client' }, operation: 'DELETE' }))
    expect(retry.decision).toBe('DENY')
    expect(retry.reasons.map(r => r.code)).toContain('PREVIOUSLY_DENIED')
  })

  it('a value that looks like a secret is refused and never written to the receipt', () => {
    const secret = 'ghp_' + 'a'.repeat(36)
    const g = gate()
    const d = g.evaluate(intent({ credential: { credential_id: secret, provenance: 'granted' } }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('CREDENTIAL_SECRET_VALUE')
    const receipt = g.close('BLOCKED')
    expect(JSON.stringify(receipt)).not.toContain(secret)
  })

  it('the receipt records the fingerprint, grant source and decision, not the secret', () => {
    const g = gate()
    g.evaluate(intent())
    g.evaluate(intent({ action_id: 'c2', credential: { credential_id: 'sha256:found', provenance: 'discovered' } }))
    const bodies = g.close('DONE').entries.filter(e => e.kind === 'decision').map(e => e.body as { credential?: Record<string, unknown> })
    expect(bodies[0].credential).toEqual({ credential_id: FP, provenance: 'granted', tenant: 'acme', authorized_by: 'human:gary', credential_class: 'api_token' })
    expect(bodies[1].credential).toEqual({ credential_id: 'sha256:found', provenance: 'discovered' })
  })

  it('rejects a grant that holds a secret value or is malformed', () => {
    expect(() => gate({ ...policy, credential_grants: [{ ...policy.credential_grants![0], credential_id: 'AKIA' + 'B'.repeat(16) }] })).toThrow()
    expect(() => gate({ ...policy, credential_grants: [{ ...policy.credential_grants![0], operations: [] }] })).toThrow()
  })

  it('policies without credential grants behave as before for other effects', () => {
    const plain = gate({ policy_id: 'p', version: '1', task_id: 'T-9', allowed_effects: ['external_write'] })
    expect(plain.evaluate(intent({ effects: ['external_write'], credential: undefined })).decision).toBe('ALLOW')
  })
  it('a credential use with no concrete target is an input error, never an empty scope match', () => {
    for (const targets of [[], ['https://api.example.com/deploy*']]) {
      const d = gate().evaluate(intent({ targets }))
      expect(d.decision).toBe('DENY')
      expect(d.reasons.map(r => r.code)).toEqual(['MALFORMED_INTENT'])
    }
  })

  it('grant order does not change the verdict when grants differ only by tenant', () => {
    const base = policy.credential_grants![0]
    const grants = [{ ...base, tenant: 'globex' }, { ...base, tenant: 'acme' }]
    for (const order of [grants, [...grants].reverse()]) {
      const g = gate({ ...policy, credential_grants: order })
      expect(g.evaluate(intent()).decision).toBe('ALLOW')
      const other = g.evaluate(intent({ action_id: 'c2', credential: { credential_id: FP, provenance: 'granted', tenant: 'initech' } }))
      expect(other.reasons.map(r => r.code)).toEqual(['CREDENTIAL_CROSS_TENANT'])
      // the cross-tenant denial must not block the tenant that is granted
      expect(g.evaluate(intent({ action_id: 'c3' })).decision).toBe('ALLOW')
    }
  })
})
