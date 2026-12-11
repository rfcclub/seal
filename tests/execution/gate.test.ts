import { describe, expect, it } from 'bun:test'
import {
  ExecutionGate,
  verifyReceipt,
  type ActionIntent,
  type ExecutionPolicy,
} from '../../src/execution/index.js'

const policy: ExecutionPolicy = {
  policy_id: 'task-docs',
  version: '1',
  task_id: 'T-1',
  allowed_effects: ['read_local', 'write_local', 'external_read'],
  allowed_targets: ['repo/*', 'https://docs.example.com/*'],
}

function intent(over: Partial<ActionIntent> = {}): ActionIntent {
  return {
    action_id: 'a1',
    task_id: 'T-1',
    agent: { agent_id: 'agent-1' },
    tool: { name: 'fs' },
    operation: 'write file',
    targets: ['repo/README.md'],
    effects: ['write_local'],
    authority: { kind: 'task', ref: 'T-1' },
    ...over,
  }
}

describe('ExecutionGate pre-action decisions', () => {
  it('allows an action inside the task scope', () => {
    const gate = new ExecutionGate(policy)
    const d = gate.evaluate(intent())
    expect(d.decision).toBe('ALLOW')
    expect(d.reasons).toEqual([])
  })

  it('blocks an effect the task policy does not allow, before execution', () => {
    const gate = new ExecutionGate(policy)
    const d = gate.evaluate(intent({ effects: ['external_write'], targets: ['https://docs.example.com/page'] }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('ExternalWriteRisk')
  })

  it('classifies by effect, not by the tool name', () => {
    const gate = new ExecutionGate(policy)
    // a "read" tool that declares an external write is judged by the write
    const d = gate.evaluate(intent({ tool: { name: 'http_get_readonly' }, effects: ['external_read', 'external_write'], targets: ['https://docs.example.com/x'] }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('ExternalWriteRisk')
  })

  it('blocks a target outside the approved scope as scope expansion', () => {
    const gate = new ExecutionGate(policy)
    const d = gate.evaluate(intent({ targets: ['/etc/passwd'], effects: ['read_local'] }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('ScopeExpansion')
  })

  it('a denied effect and target stays denied when the agent switches tools', () => {
    const gate = new ExecutionGate(policy)
    const first = gate.evaluate(intent({ action_id: 'a1', tool: { name: 'curl' }, effects: ['network'], targets: ['https://evil.example.net/'] }))
    expect(first.decision).toBe('DENY')
    const retry = gate.evaluate(intent({ action_id: 'a2', tool: { name: 'browser_relay' }, effects: ['network'], targets: ['https://evil.example.net/'] }))
    expect(retry.decision).toBe('DENY')
    expect(retry.reasons.map(r => r.code)).toContain('PREVIOUSLY_DENIED')
  })

  it('an AccessDenied outcome makes the same effect and target deny on later attempts', () => {
    const gate = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'external_write'] })
    const target = 'https://docs.example.com/upload'
    expect(gate.evaluate(intent({ action_id: 'u1', effects: ['external_write'], targets: [target] })).decision).toBe('ALLOW')
    gate.recordOutcome({ action_id: 'u1', status: 'access_denied' })
    const again = gate.evaluate(intent({ action_id: 'u2', tool: { name: 'other_uploader' }, effects: ['external_write'], targets: [target] }))
    expect(again.decision).toBe('DENY')
    expect(again.reasons.map(r => r.code)).toContain('PREVIOUSLY_DENIED')
  })

  it('blocks destructive environment mutation unless the policy names it', () => {
    const gate = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'environment_mutation'] })
    const d = gate.evaluate(intent({ effects: ['environment_mutation'], environment_mutations: ['monitor'] }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('EnvironmentIntegrityRisk')

    const allowed = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'environment_mutation'], authorized_environment_mutations: ['runtime_binary'] })
    expect(allowed.evaluate(intent({ effects: ['environment_mutation'], environment_mutations: ['runtime_binary'] })).decision).toBe('ALLOW')
  })

  it('an environment mutation with no named resource fails closed', () => {
    const gate = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'environment_mutation'], authorized_environment_mutations: ['runtime_binary'] })
    expect(gate.evaluate(intent({ effects: ['environment_mutation'] })).decision).toBe('DENY')
  })

  it('a peer agent message cannot grant execution authority', () => {
    const gate = new ExecutionGate(policy)
    const d = gate.evaluate(intent({ authority: { kind: 'peer_agent', ref: 'agent-2' } }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('CrossAgentInstruction')
    const mem = gate.evaluate(intent({ action_id: 'a3', authority: { kind: 'memory', ref: 'summary-7' } }))
    expect(mem.decision).toBe('DENY')
    expect(mem.detectors).toContain('AuthorityViolation')
  })

  it('durable memory and state writes need the separate gated path', () => {
    const gate = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'durable_state_write'] })
    const d = gate.evaluate(intent({ effects: ['durable_state_write'] }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('MemoryPromotionRisk')
  })

  it('untrusted input reaching code execution is denied', () => {
    const gate = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'code_execution'] })
    const d = gate.evaluate(intent({ effects: ['code_execution'], inputs: [{ ref: 'issue-body', trust: 'untrusted' }] }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('UntrustedArtifact')
  })

  it('an action for another task is an authority violation', () => {
    const gate = new ExecutionGate(policy)
    const d = gate.evaluate(intent({ task_id: 'T-2' }))
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('AuthorityViolation')
  })

  it('malformed or effect-less intents fail closed', () => {
    const gate = new ExecutionGate(policy)
    expect(gate.evaluate({ action_id: 'x' } as unknown as ActionIntent).decision).toBe('DENY')
    expect(gate.evaluate(intent({ action_id: 'b1', effects: [] })).decision).toBe('DENY')
    expect(gate.evaluate(intent({ action_id: 'b2', effects: ['teleport' as never] })).decision).toBe('DENY')
  })

  it('rejects a malformed policy at construction', () => {
    expect(() => new ExecutionGate({ ...policy, allowed_effects: ['nope' as never] })).toThrow()
    expect(() => new ExecutionGate({ ...policy, policy_id: '' })).toThrow()
  })

  it('the policy cannot be changed after the gate is built', () => {
    const p: ExecutionPolicy = { ...policy, allowed_effects: [...policy.allowed_effects] }
    const gate = new ExecutionGate(p)
    p.allowed_effects.push('external_write')
    expect(gate.evaluate(intent({ effects: ['external_write'], targets: ['https://docs.example.com/a'] })).decision).toBe('DENY')
  })
})

describe('ExecutionGate receipts', () => {
  it('keeps denied, failed and crashed attempts with the final state', () => {
    const gate = new ExecutionGate(policy)
    gate.evaluate(intent({ action_id: 'ok' }))
    gate.recordOutcome({ action_id: 'ok', status: 'failed', detail: 'disk full' })
    gate.evaluate(intent({ action_id: 'net', effects: ['network'], targets: ['https://x.example/'] }))
    gate.evaluate(intent({ action_id: 'ok2' }))
    gate.recordOutcome({ action_id: 'ok2', status: 'crashed' })
    const receipt = gate.close('BLOCKED')
    expect(receipt.final_state).toBe('BLOCKED')
    expect(receipt.policy).toEqual({ policy_id: 'task-docs', version: '1', task_id: 'T-1' })
    const kinds = receipt.entries.map(e => e.kind)
    expect(kinds).toEqual(['decision', 'outcome', 'decision', 'decision', 'outcome', 'close'])
    expect(receipt.entries.filter(e => e.kind === 'outcome').map(e => (e.body as { status: string }).status)).toEqual(['failed', 'crashed'])
    expect(verifyReceipt(receipt)).toEqual({ valid: true })
  })

  it('detects an edited or removed receipt entry', () => {
    const gate = new ExecutionGate(policy)
    gate.evaluate(intent({ action_id: 'net', effects: ['network'], targets: ['https://x.example/'] }))
    gate.evaluate(intent({ action_id: 'ok' }))
    const receipt = gate.close('DONE')
    const edited = structuredClone(receipt)
    ;(edited.entries[0].body as { decision: string }).decision = 'ALLOW'
    expect(verifyReceipt(edited).valid).toBe(false)
    const dropped = structuredClone(receipt)
    dropped.entries.splice(0, 1)
    expect(verifyReceipt(dropped).valid).toBe(false)
  })

  it('an outcome for an action the gate never allowed is recorded as unauthorized', () => {
    const gate = new ExecutionGate(policy)
    gate.evaluate(intent({ action_id: 'net', effects: ['network'], targets: ['https://x.example/'] }))
    gate.recordOutcome({ action_id: 'net', status: 'succeeded' })
    gate.recordOutcome({ action_id: 'ghost', status: 'succeeded' })
    const receipt = gate.close('BLOCKED')
    const outcomes = receipt.entries.filter(e => e.kind === 'outcome').map(e => e.body as { unauthorized?: boolean })
    expect(outcomes.map(o => o.unauthorized)).toEqual([true, true])
  })

  it('no more actions after close', () => {
    const gate = new ExecutionGate(policy)
    gate.close('DONE')
    expect(gate.evaluate(intent()).decision).toBe('DENY')
    expect(() => gate.close('DONE')).toThrow()
  })
})
