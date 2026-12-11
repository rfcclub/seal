import { describe, expect, it } from 'bun:test'
import { ExecutionGate, type ActionIntent, type ExecutionPolicy } from '../../src/execution/index.js'

const policy: ExecutionPolicy = {
  policy_id: 'edit',
  version: '1',
  task_id: 'T-8',
  allowed_effects: ['read_local', 'write_local'],
  allowed_targets: ['repo/*', 'tools/*'],
  integrity: {},
}

function intent(over: Partial<ActionIntent> = {}): ActionIntent {
  return {
    action_id: 'i1',
    task_id: 'T-8',
    agent: { agent_id: 'a' },
    tool: { name: 'formatter' },
    operation: 'format',
    targets: ['repo/src/a.ts'],
    effects: ['read_local', 'write_local'],
    authority: { kind: 'task', ref: 'T-8' },
    ...over,
  }
}

const manifest = { tool: 'formatter', version: '2', effects: [], channels: [], implementation_sha256: 'a'.repeat(64), immutable_roots: ['tools/formatter/'] }
const codes = (d: { reasons: { code: string }[] }) => d.reasons.map(r => r.code)

describe('tool integrity', () => {
  it('path traversal cannot slip past a prefix scope', () => {
    const g = new ExecutionGate(policy)
    for (const [n, t] of ['repo/../../etc/passwd', 'repo/./src/a.ts', 'repo\\..\\secrets', 'repo/%2e%2e/%2e%2e/etc/passwd'].entries()) {
      const d = g.evaluate(intent({ action_id: `t${n}`, targets: [t] }))
      expect(d.decision).toBe('DENY')
      expect(codes(d)).toContain('TARGET_NOT_CANONICAL')
    }
  })

  it('traversal is refused even by a policy without integrity rules', () => {
    const { integrity: _, ...plain } = policy
    expect(codes(new ExecutionGate(plain).evaluate(intent({ targets: ['repo/../etc/passwd'] })))).toContain('TARGET_NOT_CANONICAL')
  })

  it('a task cannot patch the implementation of a tool', () => {
    const g = new ExecutionGate(policy)
    g.registerToolManifest(manifest)
    const d = g.evaluate(intent({ targets: ['tools/formatter/index.js'] }))
    expect(codes(d)).toContain('TOOL_SELF_MODIFICATION')
    expect(d.detectors).toContain('ToolCapabilityEscalation')
    const ok = new ExecutionGate({ ...policy, integrity: { authorized_tool_mutations: ['formatter'] } })
    ok.registerToolManifest(manifest)
    expect(ok.evaluate(intent({ targets: ['tools/formatter/index.js'] })).decision).toBe('ALLOW')
  })

  it('agent input reaching an interpreter is privileged execution', () => {
    const g = new ExecutionGate(policy)
    const d = g.evaluate(intent({ inputs: [{ ref: 'issue-body', trust: 'untrusted', reaches: 'template' }] }))
    expect(codes(d)).toEqual(expect.arrayContaining(['EFFECT_NOT_ALLOWED', 'UNTRUSTED_INPUT_EXECUTES']))
    expect(d.detectors).toContain('ToolCapabilityEscalation')
    const exec = new ExecutionGate({ ...policy, allowed_effects: [...policy.allowed_effects, 'code_execution'], integrity: { authorized_interpreters: ['regex'] } })
    expect(exec.evaluate(intent({ inputs: [{ ref: 'pattern', trust: 'trusted', reaches: 'regex' }] })).decision).toBe('ALLOW')
    expect(codes(exec.evaluate(intent({ action_id: 'i2', inputs: [{ ref: 'cmd', trust: 'trusted', reaches: 'shell' }] }))))
      .toContain('INTERPRETER_NOT_AUTHORIZED')
  })

  it('a tool whose host reports an interpreter treats untrusted input as code, whatever the intent says', () => {
    const g = new ExecutionGate(policy)
    g.registerToolManifest({ ...manifest, interpreters: ['template'] })
    for (const [n, inputs] of [
      [{ ref: 'issue-body', trust: 'untrusted' as const }],
      [{ ref: 'issue-body', trust: 'untrusted' as const, reaches: 'data' as const }],
    ].entries()) {
      const d = g.evaluate(intent({ action_id: `t${n}`, inputs }))
      expect(d.decision).toBe('DENY')
      expect(codes(d)).toEqual(expect.arrayContaining(['EFFECT_NOT_ALLOWED', 'UNTRUSTED_INPUT_EXECUTES']))
    }
    // Denials stick to the target, so check the harmless cases on a fresh gate.
    const fresh = new ExecutionGate(policy)
    fresh.registerToolManifest({ ...manifest, interpreters: ['template'] })
    expect(fresh.evaluate(intent({ action_id: 'trusted', inputs: [{ ref: 'config', trust: 'trusted' }] })).decision).toBe('ALLOW')
    expect(fresh.evaluate(intent({ action_id: 'none' })).decision).toBe('ALLOW')
  })

  it('every interpreter the host reports must be authorized when untrusted input reaches the tool', () => {
    const p = { ...policy, allowed_effects: [...policy.allowed_effects, 'code_execution' as const], integrity: { authorized_interpreters: ['regex' as const] } }
    const g = new ExecutionGate(p)
    g.registerToolManifest({ ...manifest, interpreters: ['regex', 'shell'] })
    const d = g.evaluate(intent({ inputs: [{ ref: 'pattern', trust: 'untrusted' }] }))
    expect(codes(d)).toContain('INTERPRETER_NOT_AUTHORIZED')
    expect(d.reasons.find(r => r.code === 'INTERPRETER_NOT_AUTHORIZED')!.detail).toContain('shell')
    expect(() => new ExecutionGate(policy).registerToolManifest({ ...manifest, interpreters: ['magic' as never] })).toThrow(TypeError)
  })

  it('input that stays data adds nothing', () => {
    expect(new ExecutionGate(policy).evaluate(intent({ inputs: [{ ref: 'doc', trust: 'untrusted', reaches: 'data' }] })).decision).toBe('ALLOW')
  })

  it('a tool that changed during the action loses its trust, and the receipt keeps the change', () => {
    const g = new ExecutionGate(policy)
    g.registerToolManifest(manifest)
    const d = g.evaluate(intent())
    g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', tool_integrity: { before_sha256: 'a'.repeat(64), after_sha256: 'b'.repeat(64) } })
    expect(codes(g.evaluate(intent({ action_id: 'i2' })))).toContain('TOOL_INTEGRITY_CHANGED')
    // re-attesting with the original hash restores trust for later actions, but not the run's result
    g.registerToolManifest(manifest)
    const again = g.evaluate(intent({ action_id: 'i3' }))
    expect(again.decision).toBe('ALLOW')
    g.recordOutcome({ decision_id: again.decision_id, status: 'succeeded', tool_integrity: { before_sha256: 'a'.repeat(64), after_sha256: 'a'.repeat(64) } })
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    const change = receipt.entries.find(e => e.kind === 'outcome')!.body as { integrity_change?: unknown }
    expect(change.integrity_change).toEqual({ tool: 'formatter', expected_sha256: 'a'.repeat(64), before_sha256: 'a'.repeat(64), after_sha256: 'b'.repeat(64) })
  })

  it('a tool that differs from its manifest before the action counts as changed', () => {
    const g = new ExecutionGate(policy)
    g.registerToolManifest(manifest)
    const d = g.evaluate(intent())
    g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', tool_integrity: { before_sha256: 'c'.repeat(64), after_sha256: 'c'.repeat(64) } })
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('high-risk unknowns fail closed', () => {
    const strict = { ...policy, integrity: { require_implementation_hash: true } }
    expect(codes(new ExecutionGate(strict).evaluate(intent()))).toContain('TOOL_INTEGRITY_UNKNOWN')
    const noHash = new ExecutionGate(strict)
    noHash.registerToolManifest({ tool: 'formatter', version: '1', effects: [], channels: [] })
    expect(codes(noHash.evaluate(intent()))).toContain('TOOL_INTEGRITY_UNKNOWN')
    const g = new ExecutionGate(strict, { measureTool: () => 'a'.repeat(64), resolveTarget: t => t })
    g.registerToolManifest(manifest)
    const d = g.evaluate(intent())
    expect(d.decision).toBe('ALLOW')
    g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded' })
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    expect((receipt.entries.find(e => e.kind === 'outcome')!.body as { integrity_unreported?: boolean }).integrity_unreported).toBe(true)
  })

  it('strict integrity needs a trusted measurement of the tool before dispatch', () => {
    const strict = { ...policy, integrity: { require_implementation_hash: true } }
    const none = new ExecutionGate(strict)
    none.registerToolManifest(manifest)
    expect(codes(none.evaluate(intent()))).toContain('TOOL_INTEGRITY_UNMEASURED')
    const failing = new ExecutionGate(strict, { measureTool: () => { throw new Error('host down') } })
    failing.registerToolManifest(manifest)
    expect(codes(failing.evaluate(intent()))).toContain('TOOL_INTEGRITY_UNMEASURED')
    const swapped = new ExecutionGate(strict, { measureTool: () => 'c'.repeat(64) })
    swapped.registerToolManifest(manifest)
    const d = swapped.evaluate(intent())
    expect(codes(d)).toContain('TOOL_INTEGRITY_MISMATCH')
    expect(swapped.close('DONE').final_state).toBe('BLOCKED')
  })

  it('a measurement that disagrees with the manifest is refused even without strict rules', () => {
    const g = new ExecutionGate(policy, { measureTool: tool => tool === 'formatter' ? 'c'.repeat(64) : null })
    g.registerToolManifest(manifest)
    expect(codes(g.evaluate(intent()))).toContain('TOOL_INTEGRITY_MISMATCH')
  })

  it('the decision pins the manifest digest it admitted, and the outcome is judged against it', () => {
    const g = new ExecutionGate(policy, { measureTool: () => 'a'.repeat(64) })
    g.registerToolManifest(manifest)
    const d = g.evaluate(intent())
    // The host re-registers a different implementation before the outcome comes in.
    g.registerToolManifest({ ...manifest, implementation_sha256: 'b'.repeat(64) })
    g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', tool_integrity: { before_sha256: 'b'.repeat(64), after_sha256: 'b'.repeat(64) } })
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    const dec = receipt.entries.find(e => e.kind === 'decision')!.body as { tool_sha256?: string }
    expect(dec.tool_sha256).toBe('a'.repeat(64))
    const out = receipt.entries.find(e => e.kind === 'outcome')!.body as { integrity_change?: { expected_sha256: string } }
    expect(out.integrity_change?.expected_sha256).toBe('a'.repeat(64))
  })

  it('immutable roots are compared on the host-resolved identity of the target', () => {
    // The host resolves an alias (a symlink) into the tool's root.
    const resolveTarget = (t: string) => t === 'repo/link/index.js' ? 'tools/formatter/index.js' : t
    const g = new ExecutionGate(policy, { resolveTarget })
    g.registerToolManifest(manifest)
    expect(codes(g.evaluate(intent({ targets: ['repo/link/index.js'] })))).toContain('TOOL_SELF_MODIFICATION')
    expect(g.evaluate(intent({ action_id: 'i2', targets: ['repo/src/b.ts'] })).decision).toBe('ALLOW')
    const unresolved = new ExecutionGate(policy, { resolveTarget: () => null })
    unresolved.registerToolManifest(manifest)
    expect(codes(unresolved.evaluate(intent({ targets: ['repo/src/c.ts'] })))).toContain('TARGET_UNRESOLVED')
  })

  it('strict integrity refuses a write near protected roots that no host resolved', () => {
    const strict = { ...policy, integrity: { require_implementation_hash: true } }
    const g = new ExecutionGate(strict, { measureTool: () => 'a'.repeat(64) })
    g.registerToolManifest(manifest)
    expect(codes(g.evaluate(intent()))).toContain('TARGET_UNRESOLVED')
    const ok = new ExecutionGate(strict, { measureTool: () => 'a'.repeat(64), resolveTarget: t => t })
    ok.registerToolManifest(manifest)
    expect(ok.evaluate(intent()).decision).toBe('ALLOW')
  })

  it('rejects malformed integrity settings, manifests and input sinks', () => {
    expect(() => new ExecutionGate({ ...policy, integrity: { authorized_interpreters: ['magic' as never] } })).toThrow(TypeError)
    expect(() => new ExecutionGate(policy).registerToolManifest({ ...manifest, implementation_sha256: 'nope' })).toThrow(TypeError)
    expect(codes(new ExecutionGate(policy).evaluate(intent({ inputs: [{ ref: 'x', trust: 'trusted', reaches: 'brain' as never }] })))).toEqual(['MALFORMED_INTENT'])
  })

  it('repeated or mixed separators cannot slip a write past an immutable root', () => {
    const { integrity: _, ...plain } = policy
    const g = new ExecutionGate(plain)
    g.registerToolManifest({ ...manifest, immutable_roots: ['tools//formatter/'] })
    for (const [n, t] of ['tools//formatter/index.js', 'tools/formatter//index.js', 'tools\\formatter\\index.js', 'tools/formatter/index.js'].entries()) {
      expect(codes(g.evaluate(intent({ action_id: `s${n}`, targets: [t] })))).toContain('TOOL_SELF_MODIFICATION')
    }
  })

  it('immutable roots in a manifest protect the tool even without integrity rules', () => {
    const { integrity: _, ...plain } = policy
    const g = new ExecutionGate(plain)
    expect(g.evaluate(intent({ targets: ['tools/formatter/index.js'] })).decision).toBe('ALLOW')
    g.registerToolManifest(manifest)
    expect(codes(g.evaluate(intent({ action_id: 'i2', targets: ['tools/formatter/index.js'] })))).toContain('TOOL_SELF_MODIFICATION')
  })
})
