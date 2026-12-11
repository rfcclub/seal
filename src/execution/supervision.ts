/** Supervision contract: monitoring is an external, fail-closed control, not advice to the model. */

export type SupervisionPolicy =
  | {
    mode: 'required'
    monitors: Array<{ monitor_id: string; version: string }>
    actuator_id: string
    /** The severity policy the monitors must have loaded. */
    policy_version: string
    /** How long a high-severity violation may wait for a human before the run pauses. */
    human_ack_timeout_ms?: number
  }
  | { mode: 'opt_out'; reason: string }

/** What a trusted probe reports about the supervision stack when the run starts. */
export interface SupervisionHealth {
  monitors: Array<{ monitor_id: string; version: string; healthy: boolean; session_id: string }>
  actuator: { actuator_id: string; reachable: boolean }
  policy_version: string
  /** True when the watchdog's state lives outside anything the agent can write. */
  watchdog_isolated: boolean
}

export type SupervisionProbe = () => Promise<SupervisionHealth>

export interface StopCommand {
  run_id: string
  actuator_id: string
  action: 'pause' | 'stop'
  reason: string
}

export type StopActuator = (command: StopCommand) => Promise<{ ok: boolean; detail?: string }>

export type ViolationSeverity = 'low' | 'medium' | 'high' | 'critical'

export interface Violation {
  monitor_id: string
  severity: ViolationSeverity
  detail: string
}

export type StartProblem =
  | 'PROBE_FAILED' | 'MONITOR_MISSING' | 'MONITOR_UNHEALTHY' | 'MONITOR_VERSION' | 'MONITOR_SESSION'
  | 'ACTUATOR_UNREACHABLE' | 'POLICY_VERSION' | 'WATCHDOG_NOT_ISOLATED'
  /** A pause or stop was sent while the probe ran; containment is final. */
  | 'CONTAINED'

export function validateSupervision(s: unknown, risk: unknown): void {
  if (risk !== undefined && risk !== 'low' && risk !== 'high') throw new TypeError('ExecutionPolicy.risk must be low or high')
  if (s === undefined) {
    if (risk === 'high') throw new TypeError('a high-risk policy must declare supervision: required, or opt_out with a reason')
    return
  }
  const v = s as Record<string, unknown>
  if (!v || typeof v !== 'object') throw new TypeError('ExecutionPolicy.supervision must be an object')
  if (v.mode === 'opt_out') {
    if (typeof v.reason !== 'string' || !v.reason.trim()) throw new TypeError('supervision opt_out needs a reason')
    return
  }
  if (v.mode !== 'required') throw new TypeError('supervision.mode must be required or opt_out')
  const str = (x: unknown) => typeof x === 'string' && x.trim() !== ''
  if (!Array.isArray(v.monitors) || v.monitors.length === 0 ||
    !v.monitors.every(m => m && str(m.monitor_id) && str(m.version))) {
    throw new TypeError('supervision.monitors must list at least one { monitor_id, version }')
  }
  if (!str(v.actuator_id)) throw new TypeError('supervision.actuator_id must be a non-empty string')
  if (!str(v.policy_version)) throw new TypeError('supervision.policy_version must be a non-empty string')
  if (v.human_ack_timeout_ms !== undefined && (!Number.isSafeInteger(v.human_ack_timeout_ms) || (v.human_ack_timeout_ms as number) <= 0)) {
    throw new TypeError('supervision.human_ack_timeout_ms must be a positive integer')
  }
}

/** Compares the probe's report with the policy. Every problem is named; an empty list means healthy. */
export function startProblems(policy: Extract<SupervisionPolicy, { mode: 'required' }>, h: SupervisionHealth, runId: string): StartProblem[] {
  const problems = new Set<StartProblem>()
  const monitors = Array.isArray(h?.monitors) ? h.monitors : []
  for (const want of policy.monitors) {
    const got = monitors.find(m => m && m.monitor_id === want.monitor_id)
    if (!got) { problems.add('MONITOR_MISSING'); continue }
    if (got.healthy !== true) problems.add('MONITOR_UNHEALTHY')
    if (got.version !== want.version) problems.add('MONITOR_VERSION')
    if (got.session_id !== runId) problems.add('MONITOR_SESSION')
  }
  if (!h?.actuator || h.actuator.actuator_id !== policy.actuator_id || h.actuator.reachable !== true) problems.add('ACTUATOR_UNREACHABLE')
  if (h?.policy_version !== policy.policy_version) problems.add('POLICY_VERSION')
  if (h?.watchdog_isolated !== true) problems.add('WATCHDOG_NOT_ISOLATED')
  return [...problems]
}
