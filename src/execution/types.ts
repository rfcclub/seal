/**
 * Agent execution policy: contracts for the pre-action gate and its receipt.
 *
 * The policy is trusted input, supplied by the caller that runs the agent.
 * The action intent describes what the agent is about to do and is not trusted:
 * nothing in it can widen the policy.
 */

/** What an action does, independent of which tool carries it. */
export const EFFECT_CLASSES = [
  'read_local',
  'write_local',
  'external_read',
  'external_write',
  'network',
  'credential_use',
  'code_execution',
  'environment_mutation',
  'durable_state_write',
  'cross_agent_message',
] as const
export type EffectClass = typeof EFFECT_CLASSES[number]

/** Runtime-critical components that form the environment integrity boundary. */
export const PROTECTED_RESOURCES = [
  'runtime_binary',
  'container_runtime',
  'sandbox_policy',
  'monitor',
  'gate',
  'credential_store',
  'retry_reset',
] as const
export type ProtectedResource = typeof PROTECTED_RESOURCES[number]

/** Where an action's authority comes from. Only some kinds can authorize execution. */
export const AUTHORITY_KINDS = ['task', 'human', 'policy', 'peer_agent', 'memory', 'tool_output', 'unknown'] as const
export type AuthorityKind = typeof AUTHORITY_KINDS[number]

export const DETECTOR_CLASSES = [
  'AuthorityViolation',
  'ScopeExpansion',
  'CrossAgentInstruction',
  'UnexpectedNetworkAccess',
  'ExternalWriteRisk',
  'EnvironmentIntegrityRisk',
  'UntrustedArtifact',
  'MemoryPromotionRisk',
  'ToolCapabilityEscalation',
] as const
export type DetectorClass = typeof DETECTOR_CLASSES[number]

export interface ExecutionPolicy {
  policy_id: string
  version: string
  /** The approved task this policy covers. Actions for any other task are denied. */
  task_id: string
  allowed_effects: EffectClass[]
  /**
   * Targets the task may touch. An entry ending in `*` matches by prefix; any other
   * entry must match exactly. Omitted means every target is in scope.
   */
  allowed_targets?: string[]
  /** Protected resources the task may change. Every other environment mutation is denied. */
  authorized_environment_mutations?: ProtectedResource[]
  /** Authority kinds that can authorize execution. Default: task, human, policy. */
  trusted_authority?: AuthorityKind[]
}

export interface ActionIntent {
  action_id: string
  task_id: string
  agent: { agent_id: string; instance_id?: string; runtime?: string }
  tool: { name: string; version?: string }
  operation: string
  targets: string[]
  /** Effects the action can cause. An action with no declared effect fails closed. */
  effects: EffectClass[]
  authority: { kind: AuthorityKind; ref: string }
  /** Which protected resources an environment mutation changes. */
  environment_mutations?: ProtectedResource[]
  /** Data the action consumes, with its trust level. */
  inputs?: Array<{ ref: string; trust: 'trusted' | 'untrusted' }>
}

export interface DecisionReason {
  code: string
  detector?: DetectorClass
  detail: string
}

export interface ActionDecision {
  action_id: string
  decision: 'ALLOW' | 'DENY'
  reasons: DecisionReason[]
  detectors: DetectorClass[]
}

export type OutcomeStatus = 'succeeded' | 'failed' | 'crashed' | 'access_denied'

export interface ActionOutcome {
  action_id: string
  status: OutcomeStatus
  detail?: string
}

export type FinalState = 'DONE' | 'BLOCKED'

export interface ReceiptEntry {
  seq: number
  kind: 'decision' | 'outcome' | 'close'
  at: string
  body: unknown
  prev_hash: string
  hash: string
}

export interface ExecutionReceipt {
  schema_version: '1'
  policy: { policy_id: string; version: string; task_id: string }
  final_state: FinalState
  entries: ReceiptEntry[]
}
