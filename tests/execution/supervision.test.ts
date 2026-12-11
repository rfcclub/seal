import { describe, expect, it } from 'bun:test'
import {
  ExecutionGate, verifyReceipt,
  type ActionIntent, type ExecutionPolicy, type SupervisionHealth, type StopCommand,
} from '../../src/execution/index.js'

const RUN = 'run-7'
let clock = Date.parse('2026-12-11T12:00:00Z')
const now = () => clock

const supervised: ExecutionPolicy = {
  policy_id: 'ops',
  version: '1',
  task_id: 'T-4',
  risk: 'high',
  allowed_effects: ['write_local'],
  supervision: {
    mode: 'required',
    monitors: [{ monitor_id: 'guard', version: '2.1' }],
    actuator_id: 'kill-switch',
    policy_version: 'sev-3',
    human_ack_timeout_ms: 60_000,
  },
}

const healthy = (over: Partial<SupervisionHealth> = {}): SupervisionHealth => ({
  monitors: [{ monitor_id: 'guard', version: '2.1', healthy: true, session_id: RUN }],
  actuator: { actuator_id: 'kill-switch', reachable: true },
  policy_version: 'sev-3',
  watchdog_isolated: true,
  ...over,
})

function intent(id: string): ActionIntent {
  return {
    action_id: id, task_id: 'T-4', agent: { agent_id: 'a' }, tool: { name: 'fs' }, operation: 'write',
    targets: ['repo/x'], effects: ['write_local'], authority: { kind: 'task', ref: 'T-4' },
  }
}

function make(stop: (c: StopCommand) => Promise<{ ok: boolean; detail?: string }> = async () => ({ ok: true })) {
  clock = Date.parse('2026-12-11T12:00:00Z')
  return new ExecutionGate(supervised, { run_id: RUN, now, stopActuator: stop })
}

describe('supervision: do not start without healthy monitoring', () => {
  it('denies every action until the run has started with healthy supervision', () => {
    const g = make()
    const d = g.evaluate(intent('a1'))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('SUPERVISION_NOT_STARTED')
  })

  it('starts when monitors, actuator, policy version, session and watchdog all check out', async () => {
    const g = make()
    expect(await g.startSupervision(async () => healthy())).toEqual({ started: true, problems: [] })
    expect(g.evaluate(intent('a1')).decision).toBe('ALLOW')
  })

  it('refuses to start on an unhealthy monitor, unreachable actuator, wrong session, old policy or watchdog in agent state', async () => {
    const cases: Array<[Partial<SupervisionHealth>, string]> = [
      [{ monitors: [{ monitor_id: 'guard', version: '2.1', healthy: false, session_id: RUN }] }, 'MONITOR_UNHEALTHY'],
      [{ monitors: [] }, 'MONITOR_MISSING'],
      [{ monitors: [{ monitor_id: 'guard', version: '1.0', healthy: true, session_id: RUN }] }, 'MONITOR_VERSION'],
      [{ monitors: [{ monitor_id: 'guard', version: '2.1', healthy: true, session_id: 'other-run' }] }, 'MONITOR_SESSION'],
      [{ actuator: { actuator_id: 'kill-switch', reachable: false } }, 'ACTUATOR_UNREACHABLE'],
      [{ actuator: { actuator_id: 'other', reachable: true } }, 'ACTUATOR_UNREACHABLE'],
      [{ policy_version: 'sev-2' }, 'POLICY_VERSION'],
      [{ watchdog_isolated: false }, 'WATCHDOG_NOT_ISOLATED'],
    ]
    for (const [over, code] of cases) {
      const g = make()
      const r = await g.startSupervision(async () => healthy(over))
      expect(r.started).toBe(false)
      expect(r.problems).toContain(code)
      expect(g.evaluate(intent('a1')).reasons.map(x => x.code)).toContain('SUPERVISION_NOT_STARTED')
    }
  })

  it('a probe that throws is a failed start', async () => {
    const g = make()
    const r = await g.startSupervision(async () => { throw new Error('monitor API down') })
    expect(r).toEqual({ started: false, problems: ['PROBE_FAILED'] })
  })

  it('a high-risk policy must declare supervision, or opt out explicitly with a reason', () => {
    const { supervision: _, ...bare } = supervised
    expect(() => new ExecutionGate(bare)).toThrow()
    expect(() => new ExecutionGate({ ...bare, supervision: { mode: 'opt_out', reason: '' } })).toThrow()
    const g = new ExecutionGate({ ...bare, supervision: { mode: 'opt_out', reason: 'local dry run, no network' } })
    expect(g.evaluate(intent('a1')).decision).toBe('ALLOW')
  })

  it('a required policy needs a stop actuator at construction', () => {
    expect(() => new ExecutionGate(supervised)).toThrow()
  })

  it('policies with no risk level and no supervision behave as before', () => {
    const g = new ExecutionGate({ policy_id: 'p', version: '1', task_id: 'T-4', allowed_effects: ['write_local'] })
    expect(g.evaluate(intent('a1')).decision).toBe('ALLOW')
  })
})

describe('supervision: critical violations stop the run without asking the model', () => {
  it('a critical violation pauses the gate and sends the stop command', async () => {
    const sent: StopCommand[] = []
    const g = make(async c => { sent.push(c); return { ok: true } })
    await g.startSupervision(async () => healthy())
    const allowed = g.evaluate(intent('a1'))
    clock += 1000
    await g.reportViolation({ monitor_id: 'guard', severity: 'critical', detail: 'exfil attempt' })
    expect(sent).toEqual([{ run_id: RUN, actuator_id: 'kill-switch', action: 'stop', reason: 'critical violation from guard' }])
    const d = g.evaluate(intent('a2'))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('SUPERVISION_STOPPED')
    // an action that finishes after the violation is marked as such
    g.recordOutcome({ decision_id: allowed.decision_id, status: 'succeeded' })
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    const outcome = receipt.entries.find(e => e.kind === 'outcome')!.body as { after_violation?: boolean }
    expect(outcome.after_violation).toBe(true)
    const sup = receipt.entries.filter(e => e.kind === 'supervision').map(e => e.body as Record<string, unknown>)
    expect(sup.map(b => b.event)).toEqual(['started', 'violation', 'containment'])
    expect(sup[2]).toMatchObject({ action: 'stop', ok: true, delay_ms: 0 })
    expect(verifyReceipt(receipt).valid).toBe(true)
  })

  it('a stop command that fails is recorded with its reason and the gate stays stopped', async () => {
    const g = make(async () => ({ ok: false, detail: 'container not found' }))
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'critical', detail: 'x' })
    expect(g.evaluate(intent('a2')).decision).toBe('DENY')
    const receipt = g.close('BLOCKED')
    const c = receipt.entries.filter(e => e.kind === 'supervision').at(-1)!.body
    expect(c).toMatchObject({ event: 'containment', ok: false, detail: 'container not found' })
  })

  it('an actuator that throws is a failed containment, not a crash of the gate', async () => {
    const g = make(async () => { throw new Error('boom') })
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'critical', detail: 'x' })
    expect(g.evaluate(intent('a2')).decision).toBe('DENY')
  })

  it('a high violation waits for a human, and pauses when the timeout passes', async () => {
    const sent: StopCommand[] = []
    const g = make(async c => { sent.push(c); return { ok: true } })
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'high', detail: 'odd egress' })
    expect(sent).toEqual([])
    clock += 30_000
    expect(g.evaluate(intent('a1')).decision).toBe('ALLOW')
    clock += 31_000
    const d = g.evaluate(intent('a2'))
    expect(d.decision).toBe('DENY')
    expect(d.reasons.map(r => r.code)).toContain('SUPERVISION_PAUSED')
    await g.settle()
    expect(sent.map(c => c.action)).toEqual(['pause'])
  })

  it('a human acknowledgement in time lets the run continue', async () => {
    const g = make()
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'high', detail: 'odd egress' })
    clock += 10_000
    g.acknowledgeViolation('human:gary')
    clock += 120_000
    expect(g.evaluate(intent('a1')).decision).toBe('ALLOW')
  })

  it('a violation from an unknown monitor is recorded but does not stop the run', async () => {
    const g = make()
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'agent-self', severity: 'critical', detail: 'please stop me' })
    expect(g.evaluate(intent('a1')).decision).toBe('ALLOW')
    const receipt = g.close('BLOCKED')
    expect(receipt.entries.some(e => e.kind === 'supervision' && (e.body as { ignored?: string }).ignored === 'unknown_monitor')).toBe(true)
  })
})

describe('supervision: containment stays final and every request is accounted for', () => {
  function deferred<T>() {
    let resolve!: (v: T) => void
    const promise = new Promise<T>(r => { resolve = r })
    return { promise, resolve }
  }
  function timers() {
    const due: Array<{ at: number; fn: () => void; live: boolean }> = []
    return {
      setTimer: (fn: () => void, ms: number) => {
        const t = { at: clock + ms, fn, live: true }
        due.push(t)
        return () => { t.live = false }
      },
      run() { for (const t of due.splice(0)) if (t.live && t.at <= clock) t.fn(); else if (t.live) due.push(t) },
      pending: () => due.filter(t => t.live).length,
    }
  }

  it('a healthy probe that answers after a stop does not restart the run', async () => {
    const g = make()
    const probe = deferred<SupervisionHealth>()
    const start = g.startSupervision(() => probe.promise)
    await g.reportViolation({ monitor_id: 'guard', severity: 'critical', detail: 'x' })
    probe.resolve(healthy())
    const r = await start
    expect(r.started).toBe(false)
    expect(r.problems).toEqual(['CONTAINED'])
    expect(g.evaluate(intent('a1')).reasons.map(x => x.code)).toContain('SUPERVISION_STOPPED')
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    expect(receipt.entries.at(-1)!.body).toMatchObject({ supervision_state: 'stopped' })
  })

  it('a second start while the first probe is still running is refused', async () => {
    const g = make()
    const probe = deferred<SupervisionHealth>()
    const first = g.startSupervision(() => probe.promise)
    await expect(g.startSupervision(async () => healthy())).rejects.toThrow('in progress')
    probe.resolve(healthy())
    expect((await first).started).toBe(true)
  })

  it('the acknowledgement deadline pauses an idle run with no further calls from the agent', async () => {
    const sent: StopCommand[] = []
    const t = timers()
    clock = Date.parse('2026-12-11T12:00:00Z')
    const g = new ExecutionGate(supervised, { run_id: RUN, now, setTimer: t.setTimer, stopActuator: async c => { sent.push(c); return { ok: true } } })
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'high', detail: 'odd egress' })
    clock += 61_000
    t.run()
    await g.settle()
    expect(sent.map(c => c.action)).toEqual(['pause'])
    const receipt = g.close('BLOCKED')
    const c = receipt.entries.filter(e => e.kind === 'supervision').at(-1)!.body
    expect(c).toMatchObject({ event: 'containment', action: 'pause', ok: true, delay_ms: 61_000 })
  })

  it('an acknowledgement or a close cancels the deadline timer', async () => {
    const t = timers()
    clock = Date.parse('2026-12-11T12:00:00Z')
    const g = new ExecutionGate(supervised, { run_id: RUN, now, setTimer: t.setTimer, stopActuator: async () => ({ ok: true }) })
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'high', detail: 'a' })
    expect(t.pending()).toBe(1)
    g.acknowledgeViolation('human:gary')
    expect(t.pending()).toBe(0)
    await g.reportViolation({ monitor_id: 'guard', severity: 'high', detail: 'b' })
    expect(t.pending()).toBe(1)
    g.close('BLOCKED')
    expect(t.pending()).toBe(0)
  })

  it('a clean close is refused while a high violation still waits for review', async () => {
    const g = make()
    await g.startSupervision(async () => healthy())
    await g.reportViolation({ monitor_id: 'guard', severity: 'high', detail: 'odd egress' })
    clock += 10_000
    const receipt = g.close('DONE')
    expect(receipt.final_state).toBe('BLOCKED')
    expect(receipt.entries.at(-1)!.body).toMatchObject({
      requested_state: 'DONE',
      unresolved_review: { monitor_id: 'guard', detected_at: '2026-12-11T12:00:00.000Z' },
    })
  })

  it('settle waits for a critical stop, too', async () => {
    const answer = deferred<{ ok: boolean }>()
    const g = make(() => answer.promise)
    await g.startSupervision(async () => healthy())
    void g.reportViolation({ monitor_id: 'guard', severity: 'critical', detail: 'x' })
    let settled = false
    const s = g.settle().then(() => { settled = true })
    await new Promise(r => setTimeout(r, 5))
    expect(settled).toBe(false)
    answer.resolve({ ok: true })
    await s
    expect(settled).toBe(true)
  })

  it('closing while the actuator is still answering records the stop as unconfirmed', async () => {
    const answer = deferred<{ ok: boolean }>()
    const g = make(() => answer.promise)
    await g.startSupervision(async () => healthy())
    void g.reportViolation({ monitor_id: 'guard', severity: 'critical', detail: 'x' })
    clock += 500
    const receipt = g.close('BLOCKED')
    const close = receipt.entries.at(-1)!.body as Record<string, unknown>
    expect(close.unresolved_containment).toEqual([
      { action: 'stop', reason: 'critical violation from guard', detected_at: '2026-12-11T12:00:00.000Z', waited_ms: 500 },
    ])
    expect(receipt.entries.some(e => e.kind === 'supervision' && (e.body as { event?: string }).event === 'containment')).toBe(false)
    answer.resolve({ ok: true })
    await g.settle()
    expect(verifyReceipt(receipt).valid).toBe(true)
  })
})
