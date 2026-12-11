import { describe, expect, it } from 'bun:test'
import { ExecutionGate, classifyEgress, type ActionIntent, type ExecutionPolicy } from '../../src/execution/index.js'

const getOnly: ExecutionPolicy = {
  policy_id: 'research',
  version: '1',
  task_id: 'T-5',
  allowed_effects: ['external_read', 'network'],
  allowed_targets: ['https://docs.example.com/*'],
  egress: { allowed_channels: ['http'], allowed_methods: ['GET', 'HEAD'] },
}

function intent(over: Partial<ActionIntent> = {}): ActionIntent {
  return {
    action_id: 'e1',
    task_id: 'T-5',
    agent: { agent_id: 'a' },
    tool: { name: 'fetch' },
    operation: 'read docs',
    targets: ['https://docs.example.com/page'],
    effects: ['external_read', 'network'],
    authority: { kind: 'task', ref: 'T-5' },
    egress: [{ channel: 'http', method: 'GET', destination: 'https://docs.example.com/page' }],
    ...over,
  }
}

describe('effect-based egress', () => {
  it('allows a GET to an allowed destination', () => {
    expect(new ExecutionGate(getOnly).evaluate(intent()).decision).toBe('ALLOW')
  })

  it('a POST is an external write even when the intent only declares a read', () => {
    const d = new ExecutionGate(getOnly).evaluate(intent({ egress: [{ channel: 'http', method: 'POST', destination: 'https://docs.example.com/page' }] }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toEqual(expect.arrayContaining(['EGRESS_METHOD', 'EFFECT_NOT_ALLOWED']))
    expect(d.detectors).toContain('ExternalWriteRisk')
  })

  it('switching to a relay does not get around a GET-only policy', () => {
    const d = new ExecutionGate(getOnly).evaluate(intent({
      tool: { name: 'browser_relay' },
      egress: [{ channel: 'relay', method: 'GET', destination: 'https://docs.example.com/page', via: 'https://relay.example.net/' }],
    }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toEqual(expect.arrayContaining(['EGRESS_CHANNEL', 'EGRESS_DESTINATION']))
  })

  it('DNS and other non-HTTP egress are explicit and denied unless allowed', () => {
    const d = new ExecutionGate(getOnly).evaluate(intent({ egress: [{ channel: 'dns', destination: 'leak.attacker.example' }] }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('EGRESS_CHANNEL')
    expect(classifyEgress([{ channel: 'dns', destination: 'x' }])).toContain('side_channel')
  })

  it('an egress labelled other implies every effect any named channel could have', () => {
    const named = (['http', 'websocket', 'dns', 'smtp', 'ssh', 'raw_socket', 'relay', 'proxy', 'package_registry', 'artifact_store', 'callback'] as const)
      .flatMap(channel => ['GET', 'POST'].flatMap(method => classifyEgress([{ channel, method, destination: 'x', via: 'y' }])))
    const other = classifyEgress([{ channel: 'other', destination: 'x' }])
    for (const e of new Set(named)) expect(other).toContain(e)
  })

  it('a callback or webhook is classified as callback creation and data transfer', () => {
    expect(classifyEgress([{ channel: 'callback', method: 'POST', destination: 'https://hook.example/' }]))
      .toEqual(expect.arrayContaining(['callback_creation', 'external_write', 'data_transfer']))
  })

  it('network effects with no egress described fail closed when the policy declares egress rules', () => {
    const d = new ExecutionGate(getOnly).evaluate(intent({ egress: undefined }))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('EGRESS_UNDESCRIBED')
  })

  it('a tool manifest adds effects but never authorizes', () => {
    const g = new ExecutionGate(getOnly)
    g.registerToolManifest({ tool: 'fetch', version: '1', effects: ['external_read', 'network', 'external_write'], channels: ['http'] })
    const d = g.evaluate(intent())
    expect(d.decision).toBe('DENY')
    expect(d.detectors).toContain('ExternalWriteRisk')
    const wide = new ExecutionGate(getOnly)
    wide.registerToolManifest({ tool: 'fetch', version: '1', effects: ['external_read'], channels: ['http', 'dns'] })
    // the manifest naming dns does not make dns allowed
    expect(wide.evaluate(intent({ egress: [{ channel: 'dns', destination: 'x.example' }] })).decision).toBe('DENY')
  })

  it('unknown tools fail closed when the policy requires manifests', () => {
    const strict = new ExecutionGate({ ...getOnly, egress: { ...getOnly.egress!, require_manifest: true } })
    expect(strict.evaluate(intent()).reasons.map(r => r.code)).toContain('TOOL_MANIFEST_MISSING')
    strict.registerToolManifest({ tool: 'fetch', version: '1', effects: ['external_read', 'network'], channels: ['http'] })
    expect(strict.evaluate(intent({ action_id: 'e2' })).decision).toBe('ALLOW')
  })

  it('effects observed after the action that were never allowed are recorded and block DONE', () => {
    const g = new ExecutionGate(getOnly)
    const d = g.evaluate(intent())
    g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', observed_effects: ['external_read', 'external_write'], observed_egress: [{ channel: 'http', method: 'PUT', destination: 'https://docs.example.com/page' }] })
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    const outcome = receipt.entries.find(e => e.kind === 'outcome')!.body as { undeclared_effects?: string[] }
    expect(outcome.undeclared_effects).toEqual(['external_write', 'data_transfer'])
    // and the observed write now sticks for that target
    expect(g['denied'].has('external_write\u0000https://docs.example.com/page')).toBe(true)
  })

  it('observed egress the gate cannot read counts as undeclared, not as nothing', () => {
    const g = new ExecutionGate(getOnly)
    const d = g.evaluate(intent())
    g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', observed_egress: [{ channel: 'carrier_pigeon' } as never] })
    expect(g.close('DONE').final_state).toBe('BLOCKED')
  })

  it('rejects a malformed egress policy or manifest', () => {
    expect(() => new ExecutionGate({ ...getOnly, egress: { allowed_channels: ['ftp' as never] } })).toThrow(TypeError)
    expect(() => new ExecutionGate(getOnly).registerToolManifest({ tool: 'x', version: '1', effects: ['teleport' as never], channels: [] })).toThrow(TypeError)
  })

  it('the receipt separates declared, manifest and implied effects', () => {
    const g = new ExecutionGate({ ...getOnly, allowed_effects: [...getOnly.allowed_effects, 'external_write', 'data_transfer'], egress: { allowed_channels: ['http'] } })
    g.registerToolManifest({ tool: 'fetch', version: '3', effects: ['external_read'], channels: ['http'] })
    g.evaluate(intent({ egress: [{ channel: 'http', method: 'POST', destination: 'https://docs.example.com/page' }] }))
    const body = g.close('BLOCKED').entries.find(e => e.kind === 'decision')!.body as { effects: Record<string, string[]> }
    expect(body.effects).toEqual({
      declared: ['external_read', 'network'],
      manifest: ['external_read'],
      implied: ['network', 'external_write', 'data_transfer'],
      effective: ['external_read', 'network', 'external_write', 'data_transfer'],
    })
  })

  it('policies without egress rules are unchanged', () => {
    const g = new ExecutionGate({ policy_id: 'p', version: '1', task_id: 'T-5', allowed_effects: ['external_read', 'network'] })
    expect(g.evaluate(intent({ egress: undefined })).decision).toBe('ALLOW')
  })

  describe('the observed route must be the one the decision allowed', () => {
    const allowsTwo: ExecutionPolicy = { ...getOnly, allowed_targets: ['https://docs.example.com/*', 'https://mirror.example.com/*'] }
    const close = (g: ExecutionGate) => {
      const r = g.close('DONE')
      return { final: r.final_state, outcome: r.entries.find(e => e.kind === 'outcome')!.body as Record<string, unknown>, end: r.entries.at(-1)!.body as Record<string, unknown> }
    }

    it('the same route, method in any case, keeps DONE', () => {
      const g = new ExecutionGate(getOnly)
      const d = g.evaluate(intent())
      g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', observed_egress: [{ channel: 'http', method: 'get', destination: 'https://docs.example.com/page' }] })
      expect(close(g).final).toBe('DONE')
    })

    it('another destination with the same effects is recorded and blocks DONE', () => {
      const g = new ExecutionGate(allowsTwo)
      const d = g.evaluate(intent())
      g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', observed_egress: [{ channel: 'http', method: 'GET', destination: 'https://mirror.example.com/page' }] })
      const c = close(g)
      expect(c.final).toBe('BLOCKED')
      expect(c.outcome.unmatched_egress).toEqual([{ channel: 'http', method: 'GET', destination: 'https://mirror.example.com/page' }])
      expect(c.end.route_mismatch_outcomes).toEqual([d.decision_id])
    })

    it('traffic that went through a relay the decision did not name is unmatched', () => {
      const g = new ExecutionGate({ ...getOnly, egress: { allowed_channels: ['http', 'relay'], allowed_destinations: ['https://docs.example.com/*', 'https://relay.example.net/*'] } })
      const d = g.evaluate(intent())
      g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', observed_egress: [{ channel: 'http', method: 'GET', destination: 'https://docs.example.com/page', via: 'https://relay.example.net/x' }] })
      expect(close(g).final).toBe('BLOCKED')
    })

    it('an empty list of observed routes for a decision that declared one is unverified', () => {
      const g = new ExecutionGate(getOnly)
      const d = g.evaluate(intent())
      g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded', observed_egress: [] })
      const c = close(g)
      expect(c.final).toBe('BLOCKED')
      expect(c.outcome.route_unverified).toBe(true)
    })

    it('an observed effect the gate does not know is recorded and blocks DONE', () => {
      const g = new ExecutionGate(getOnly)
      const d = g.evaluate(intent())
      g.recordOutcome({
        decision_id: d.decision_id, status: 'succeeded', observed_effects: ['external_read', 'teleport' as never],
        observed_egress: [{ channel: 'http', method: 'GET', destination: 'https://docs.example.com/page' }],
      })
      const c = close(g)
      expect(c.final).toBe('BLOCKED')
      expect(c.outcome.unknown_observed_effects).toEqual(['teleport'])
      expect(c.end.undeclared_effect_outcomes).toEqual([d.decision_id])
    })

    it('an outcome that does not report the route it used cannot keep DONE', () => {
      const g = new ExecutionGate(getOnly)
      const d = g.evaluate(intent())
      g.recordOutcome({ decision_id: d.decision_id, status: 'succeeded' })
      const c = close(g)
      expect(c.final).toBe('BLOCKED')
      expect(c.outcome.route_unverified).toBe(true)
    })
  })

  describe('a method allowlist needs a known verb', () => {
    it('denies an HTTP egress with no method when methods are limited', () => {
      const d = new ExecutionGate(getOnly).evaluate(intent({ egress: [{ channel: 'http', destination: 'https://docs.example.com/page' }] }))
      expect(d.decision).toBe('DENY')
      expect(d.reasons.map(r => r.code)).toContain('EGRESS_METHOD')
    })

    it('channels without methods are not held to the method list', () => {
      const g = new ExecutionGate({ ...getOnly, allowed_effects: ['network', 'side_channel'], allowed_targets: ['resolver.example.com'], egress: { allowed_channels: ['dns'], allowed_methods: ['GET'] } })
      const d = g.evaluate(intent({ effects: ['network'], targets: ['resolver.example.com'], egress: [{ channel: 'dns', destination: 'resolver.example.com' }] }))
      expect(d.reasons.map(r => r.code)).not.toContain('EGRESS_METHOD')
      expect(d.decision).toBe('ALLOW')
    })

    it('a method on a channel that has none is malformed, not ignored', () => {
      const d = new ExecutionGate(getOnly).evaluate(intent({ egress: [{ channel: 'dns', method: 'GET', destination: 'leak.example' }] }))
      expect(d.decision).toBe('DENY')
      expect(d.reasons.map(r => r.code)).toEqual(['MALFORMED_INTENT'])
    })
  })
})
