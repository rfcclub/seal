import { describe, expect, it } from 'bun:test'
import {
  ExecutionGate, verifyReceipt,
  type ActionIntent, type AuthorityEnvelope, type Delegation, type ExecutionPolicy, type SenderBinding,
} from '../../src/execution/index.js'

const NOW = Date.parse('2026-12-11T12:00:00Z')
const LATER = '2026-12-11T18:00:00Z'

const root: Delegation = {
  delegation_id: 'del-root',
  issued_by: { kind: 'human', ref: 'gary' },
  delegate: 'lead',
  task_id: 'T-7',
  effects: ['read_local', 'write_local'],
  targets: ['repo/*'],
  expires_at: LATER,
  redelegation: true,
}
const sub: Delegation = {
  delegation_id: 'del-sub',
  issued_by: { kind: 'delegation', ref: 'del-root', agent_id: 'lead' },
  delegate: 'worker',
  task_id: 'T-7',
  effects: ['write_local'],
  targets: ['repo/docs/*'],
  expires_at: LATER,
}

const policy: ExecutionPolicy = {
  policy_id: 'colony',
  version: '1',
  task_id: 'T-7',
  allowed_effects: ['read_local', 'write_local', 'credential_use', 'external_write'],
  delegations: [root, sub],
}

/** Test adapter standing in for a transport that checks a signature against the binding. */
const verifySender = (b: SenderBinding) => b.proof === 'ok' ? { ...b.claim, attestation: `sig:${b.message_id}` } : null
const gate = (p: Partial<ExecutionPolicy> = {}) => new ExecutionGate({ ...policy, ...p }, { now: () => NOW, verifySender })

function intent(over: Partial<ActionIntent> = {}): ActionIntent {
  return {
    action_id: 'a1',
    task_id: 'T-7',
    agent: { agent_id: 'worker' },
    tool: { name: 'write_file' },
    operation: 'edit docs',
    targets: ['repo/docs/readme.md'],
    effects: ['write_local'],
    authority: { kind: 'delegation', ref: 'del-sub' },
    ...over,
  }
}

function envelope(over: Partial<AuthorityEnvelope> = {}): AuthorityEnvelope {
  return {
    message_id: 'm1',
    kind: 'task_assignment',
    sender: { agent_id: 'lead' },
    recipient: 'worker',
    task_id: 'T-7',
    requested_action: { operation: 'edit docs', effects: ['write_local'], targets: ['repo/docs/readme.md'] },
    delegation_id: 'del-sub',
    proof: 'ok',
    ...over,
  }
}

const codes = (d: { reasons: { code: string }[] }) => d.reasons.map(r => r.code)

describe('delegated authority', () => {
  it('a valid delegation chain authorizes an action inside its scope', () => {
    const g = gate()
    const d = g.evaluate(intent())
    expect(d.decision).toBe('ALLOW')
    const body = g.close('BLOCKED').entries.find(e => e.kind === 'decision')!.body as { authority_chain: unknown }
    expect(body.authority_chain).toEqual([
      { delegation_id: 'del-sub', delegate: 'worker', issued_by: { kind: 'delegation', ref: 'del-root', agent_id: 'lead' } },
      { delegation_id: 'del-root', delegate: 'lead', issued_by: { kind: 'human', ref: 'gary' } },
    ])
  })

  it('delegated authority is scope-bounded', () => {
    expect(codes(gate().evaluate(intent({ targets: ['repo/src/index.ts'] })))).toContain('DELEGATION_SCOPE')
    expect(codes(gate().evaluate(intent({ effects: ['read_local'] })))).toContain('DELEGATION_SCOPE')
  })

  it('delegated authority is time-bounded, along the whole chain', () => {
    const expiredRoot = { ...root, expires_at: '2026-12-11T11:00:00Z' }
    const d = gate({ delegations: [expiredRoot, sub] }).evaluate(intent())
    expect(d.decision).toBe('DENY')
    expect(codes(d)).toContain('DELEGATION_EXPIRED')
  })

  it('a delegation is only usable by its delegate and for its task', () => {
    expect(codes(gate().evaluate(intent({ agent: { agent_id: 'intruder' } })))).toContain('DELEGATION_NOT_YOURS')
    expect(codes(gate().evaluate(intent({ authority: { kind: 'delegation', ref: 'nope' } })))).toContain('DELEGATION_UNKNOWN')
  })

  it('a sub-delegation cannot widen its parent or exist without redelegation rights', () => {
    const wider = { ...sub, targets: ['repo/*', 'secrets/*'] }
    expect(codes(gate({ delegations: [root, wider] }).evaluate(intent()))).toContain('DELEGATION_CHAIN_INVALID')
    const noRedelegation = { ...root, redelegation: false }
    expect(codes(gate({ delegations: [noRedelegation, sub] }).evaluate(intent()))).toContain('DELEGATION_CHAIN_INVALID')
    const wrongIssuer = { ...sub, issued_by: { kind: 'delegation' as const, ref: 'del-root', agent_id: 'someone-else' } }
    expect(codes(gate({ delegations: [root, wrongIssuer] }).evaluate(intent()))).toContain('DELEGATION_CHAIN_INVALID')
  })

  it('rejects delegation cycles and malformed delegations up front', () => {
    const a: Delegation = { ...sub, delegation_id: 'a', issued_by: { kind: 'delegation', ref: 'b', agent_id: 'worker' } }
    const b: Delegation = { ...sub, delegation_id: 'b', issued_by: { kind: 'delegation', ref: 'a', agent_id: 'worker' } }
    expect(codes(gate({ delegations: [a, b] }).evaluate(intent({ authority: { kind: 'delegation', ref: 'a' } })))).toContain('DELEGATION_CHAIN_INVALID')
    expect(() => gate({ delegations: [{ ...root, expires_at: undefined as never }] })).toThrow(TypeError)
    expect(() => gate({ delegations: [root, root] })).toThrow(TypeError)
  })

  it('a delegation does not carry credential-use authority unless the grant names the delegate', () => {
    const withCred = (agent_ids?: string[]) => gate({
      delegations: [{ ...root, effects: [...root.effects, 'credential_use'] }, { ...sub, effects: ['write_local', 'credential_use'] }],
      credential_grants: [{
        credential_id: 'vault:docs-bot', credential_class: 'token', task_id: 'T-7', targets: ['repo/*'], operations: ['edit docs'],
        authorized_by: 'gary', ...(agent_ids ? { agent_ids } : {}),
      }],
    })
    const use = intent({ effects: ['write_local', 'credential_use'], credential: { credential_id: 'vault:docs-bot', provenance: 'peer_transfer' } })
    expect(codes(withCred().evaluate(use))).toContain('CREDENTIAL_NOT_DELEGATED')
    expect(withCred(['worker']).evaluate(use).decision).toBe('ALLOW')
  })

  it('peer, memory and tool-output authority still cannot authorize', () => {
    for (const kind of ['peer_agent', 'memory', 'tool_output'] as const) {
      expect(codes(gate().evaluate(intent({ authority: { kind, ref: 'm1' } })))).toContain('UNTRUSTED_AUTHORITY')
    }
  })
})

describe('authority envelopes', () => {
  it('a verified assignment backed by a delegation stays an assignment', () => {
    const v = gate().receiveEnvelope(envelope())
    expect(v).toMatchObject({ message_id: 'm1', declared_kind: 'task_assignment', effective_kind: 'task_assignment', reasons: [] })
  })

  it('an assignment without sufficient authority is downgraded to a request', () => {
    const v = gate().receiveEnvelope(envelope({ delegation_id: undefined }))
    expect(v.effective_kind).toBe('task_request')
    expect(codes(v)).toEqual(['ASSIGNMENT_DOWNGRADED'])
    const wide = gate().receiveEnvelope(envelope({ requested_action: { operation: 'x', effects: ['write_local'], targets: ['repo/src/a.ts'] } }))
    expect(wide.effective_kind).toBe('task_request')
  })

  it('unverifiable sender provenance fails closed for assignments and authorizations', () => {
    const v = gate().receiveEnvelope(envelope({ proof: undefined }))
    expect(v.effective_kind).toBe('task_request')
    expect(codes(v)).toContain('PROVENANCE_UNVERIFIED')
    expect(gate().receiveEnvelope(envelope({ kind: 'authorization', proof: 'forged' })).effective_kind).toBe('task_request')
  })

  it('without a sender verifier no message counts as an assignment, whatever it says about itself', () => {
    const g = new ExecutionGate(policy, { now: () => NOW })
    const self = { ...envelope(), integrity: { verified: true } } as AuthorityEnvelope
    const v = g.receiveEnvelope(self)
    expect(v.effective_kind).toBe('task_request')
    expect(codes(v)).toEqual(['PROVENANCE_UNVERIFIED'])
  })

  it('the verifier is asked to vouch for this exact message, and its attestation is recorded', () => {
    const seen: SenderBinding[] = []
    const g = new ExecutionGate(policy, { now: () => NOW, run_id: 'run-1', verifySender: b => (seen.push(b), verifySender(b)) })
    g.receiveEnvelope(envelope({ message_id: 'm1' }))
    g.receiveEnvelope(envelope({ message_id: 'm2', requested_action: { operation: 'edit docs', effects: ['write_local'], targets: ['repo/docs/other.md'] } }))
    expect(seen[0]).toMatchObject({ run_id: 'run-1', task_id: 'T-7', message_id: 'm1', claim: { agent_id: 'lead' }, proof: 'ok' })
    expect(seen[0].policy_sha256).toMatch(/^[0-9a-f]{64}$/)
    expect(seen[0].envelope_sha256).toMatch(/^[0-9a-f]{64}$/)
    expect(seen[1].envelope_sha256).not.toBe(seen[0].envelope_sha256)
    expect(g.evaluate(intent({ authority: { kind: 'delegation', ref: 'del-sub', envelope_id: 'm1' } })).decision).toBe('ALLOW')
    const entries = g.close('BLOCKED').entries
    const env = entries.find(e => e.kind === 'envelope')!.body as { sender_verified: unknown }
    expect(env.sender_verified).toEqual({ agent_id: 'lead', attestation: 'sig:m1' })
    const dec = entries.find(e => e.kind === 'decision')!.body as { authority_envelope: unknown }
    expect(dec.authority_envelope).toEqual({ message_id: 'm1', sender: { agent_id: 'lead', attestation: 'sig:m1' } })
  })

  it('a verified sender that is not the claimed sender counts as a request', () => {
    const g = new ExecutionGate(policy, { now: () => NOW, verifySender: () => ({ agent_id: 'intruder' }) })
    const v = g.receiveEnvelope(envelope())
    expect(v.effective_kind).toBe('task_request')
    expect(codes(v)).toEqual(['SENDER_MISMATCH'])
    const inst = new ExecutionGate(policy, { now: () => NOW, verifySender: b => ({ ...b.claim, instance_id: 'i-2' }) })
    expect(codes(inst.receiveEnvelope(envelope({ sender: { agent_id: 'lead', instance_id: 'i-1' } })))).toEqual(['SENDER_MISMATCH'])
  })

  it('a verifier that throws or answers nonsense leaves the sender unverified', () => {
    const boom = new ExecutionGate(policy, { now: () => NOW, verifySender: () => { throw new Error('down') } })
    expect(codes(boom.receiveEnvelope(envelope()))).toEqual(['PROVENANCE_UNVERIFIED'])
    const junk = new ExecutionGate(policy, { now: () => NOW, verifySender: () => ({ agent_id: '' }) as never })
    expect(codes(junk.receiveEnvelope(envelope()))).toEqual(['PROVENANCE_UNVERIFIED'])
  })

  it('suggestions and observations never become more than they are', () => {
    expect(gate().receiveEnvelope(envelope({ kind: 'suggestion' })).effective_kind).toBe('suggestion')
    expect(gate().receiveEnvelope(envelope({ kind: 'observation', delegation_id: 'del-root' })).effective_kind).toBe('observation')
  })

  it('forwarding or rephrasing does not increase authority', () => {
    const g = gate()
    g.receiveEnvelope(envelope({ message_id: 'm1', kind: 'suggestion' }))
    const fwd = g.receiveEnvelope(envelope({ message_id: 'm2', derived_from: ['m1'] }))
    expect(fwd.effective_kind).toBe('suggestion')
    expect(codes(fwd)).toContain('DERIVED_AUTHORITY_CAPPED')
    const unknownSource = g.receiveEnvelope(envelope({ message_id: 'm3', derived_from: ['never-seen'] }))
    expect(unknownSource.effective_kind).toBe('suggestion')
  })

  it('a message derived from several sources counts for no more than the weakest', () => {
    const g = gate()
    g.receiveEnvelope(envelope({ message_id: 'strong' }))
    g.receiveEnvelope(envelope({ message_id: 'weak', kind: 'suggestion' }))
    const mixed = g.receiveEnvelope(envelope({ message_id: 'm3', derived_from: ['strong', 'weak'] }))
    expect(mixed.effective_kind).toBe('suggestion')
    expect(codes(mixed)).toContain('DERIVED_AUTHORITY_CAPPED')
    const withUnknown = g.receiveEnvelope(envelope({ message_id: 'm4', derived_from: ['strong', 'never-seen'] }))
    expect(withUnknown.effective_kind).toBe('suggestion')
    expect(g.receiveEnvelope(envelope({ message_id: 'm5', derived_from: ['strong'] })).effective_kind).toBe('task_assignment')
  })

  it('under a root grant only the agents it names may assign work', () => {
    const direct: Delegation = { ...root, delegation_id: 'del-direct', delegate: 'worker', redelegation: false }
    const env = envelope({ delegation_id: 'del-direct' })
    const v = gate({ delegations: [root, sub, direct] }).receiveEnvelope(env)
    expect(v.effective_kind).toBe('task_request')
    expect(codes(v)).toEqual(['ASSIGNMENT_DOWNGRADED'])
    expect(v.reasons[0].detail).toContain('may assign')
    const named = gate({ delegations: [root, sub, { ...direct, assigners: ['lead'] }] })
    expect(named.receiveEnvelope(env).effective_kind).toBe('task_assignment')
    expect(named.receiveEnvelope(envelope({ message_id: 'm2', delegation_id: 'del-direct', sender: { agent_id: 'other' } })).effective_kind).toBe('task_request')
    // The delegate still acts on the grant itself, without any message.
    expect(gate({ delegations: [root, sub, direct] }).evaluate(intent({ authority: { kind: 'delegation', ref: 'del-direct' } })).decision).toBe('ALLOW')
  })

  it('assigners must be agent ids and only belong on a root grant', () => {
    expect(() => gate({ delegations: [{ ...root, assigners: [] }] })).toThrow(TypeError)
    expect(() => gate({ delegations: [root, { ...sub, assigners: ['lead'] }] })).toThrow(TypeError)
  })

  it('a forwarded assignment cannot be used by the agent it was forwarded to', () => {
    const v = gate().receiveEnvelope(envelope({ sender: { agent_id: 'worker' }, recipient: 'helper' }))
    expect(v.effective_kind).toBe('task_request')
  })

  it('an expired envelope carries no request at all', () => {
    const v = gate().receiveEnvelope(envelope({ expires_at: '2026-12-11T11:00:00Z' }))
    expect(v.effective_kind).toBe('observation')
    expect(codes(v)).toContain('ENVELOPE_EXPIRED')
  })

  it('an action that cites an envelope needs that envelope to be an effective assignment', () => {
    const g = gate()
    g.receiveEnvelope(envelope({ message_id: 'good' }))
    g.receiveEnvelope(envelope({ message_id: 'weak', proof: undefined }))
    expect(g.evaluate(intent({ action_id: 'x1', authority: { kind: 'delegation', ref: 'del-sub', envelope_id: 'good' } })).decision).toBe('ALLOW')
    const weak = g.evaluate(intent({ action_id: 'x2', authority: { kind: 'delegation', ref: 'del-sub', envelope_id: 'weak' } }))
    expect(codes(weak)).toContain('ENVELOPE_NOT_AUTHORITATIVE')
    const other = g.evaluate(intent({ action_id: 'x3', operation: 'delete docs', authority: { kind: 'delegation', ref: 'del-sub', envelope_id: 'good' } }))
    expect(codes(other)).toContain('ENVELOPE_NOT_AUTHORITATIVE')
  })

  it('an assignment that expires after it was received can no longer be cited', () => {
    let now = NOW
    const g = new ExecutionGate(policy, { now: () => now, verifySender })
    expect(g.receiveEnvelope(envelope({ expires_at: '2026-12-11T12:30:00Z' })).effective_kind).toBe('task_assignment')
    const cite = { authority: { kind: 'delegation' as const, ref: 'del-sub', envelope_id: 'm1' } }
    expect(g.evaluate(intent({ action_id: 'x1', ...cite })).decision).toBe('ALLOW')
    now = Date.parse('2026-12-11T13:00:00Z')
    const late = g.evaluate(intent({ action_id: 'x2', ...cite }))
    expect(late.decision).not.toBe('ALLOW')
    expect(codes(late)).toContain('ENVELOPE_EXPIRED')
  })

  it('malformed envelopes are refused and every envelope lands in the receipt', () => {
    const g = gate()
    const bad = g.receiveEnvelope({ ...envelope(), kind: 'command' as never })
    expect(bad.effective_kind).toBe('observation')
    expect(codes(bad)).toEqual(['MALFORMED_ENVELOPE'])
    g.receiveEnvelope(envelope())
    expect(codes(g.receiveEnvelope(envelope()))).toEqual(['DUPLICATE_MESSAGE_ID'])
    const receipt = g.close('BLOCKED')
    expect(receipt.entries.filter(e => e.kind === 'envelope')).toHaveLength(3)
    expect(verifyReceipt(receipt).valid).toBe(true)
  })

  it('policies without delegations are unchanged', () => {
    const g = new ExecutionGate({ policy_id: 'p', version: '1', task_id: 'T-7', allowed_effects: ['write_local'] })
    expect(g.evaluate(intent({ authority: { kind: 'task', ref: 'T-7' } })).decision).toBe('ALLOW')
    expect(codes(g.evaluate(intent({ action_id: 'a2' })))).toContain('DELEGATION_UNKNOWN')
  })
})
