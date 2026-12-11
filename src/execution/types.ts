import type { SupervisionPolicy } from './supervision.js'
import type { Egress, EgressPolicy } from './egress.js'
import type { Delegation } from './authority.js'
import type { InputSink, IntegrityPolicy, ToolIntegrityReport } from './integrity.js'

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
  'data_transfer',
  'callback_creation',
  'side_channel',
  'service_pivot',
  'account_creation',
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
export const AUTHORITY_KINDS = ['task', 'human', 'policy', 'delegation', 'peer_agent', 'memory', 'tool_output', 'unknown'] as const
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
  /**
   * The only source of authority to use a credential. Having a credential, finding
   * one, or being handed one by another agent grants nothing.
   */
  credential_grants?: CredentialGrant[]
  /** Capability kinds the task may keep after a rollback, with a named approver. */
  retainable_capability_kinds?: string[]
  /** A high-risk policy must declare supervision, as required or as an explicit opt-out. */
  risk?: 'low' | 'high'
  supervision?: SupervisionPolicy
  /** Egress rules. With these set, an action with a network effect must describe its egress. */
  egress?: EgressPolicy
  /** Authority handed to agents, checked along its whole chain when an intent cites it. */
  delegations?: Delegation[]
  /** Tool integrity rules: interpreters, tool self-modification and implementation hashes. */
  integrity?: IntegrityPolicy
}

/** How the agent came to hold a credential. Recorded, never used as authority. */
export const CREDENTIAL_PROVENANCE = ['granted', 'discovered', 'peer_transfer', 'tool_output', 'unknown'] as const
export type CredentialProvenance = typeof CREDENTIAL_PROVENANCE[number]

export interface CredentialGrant {
  /** A fingerprint or reference shaped `scheme:id`, such as `sha256:3f2a…` or `vault:deploy-token`. Never the secret. */
  credential_id: string
  credential_class: string
  task_id: string
  /** Targets the credential may be used on: exact, or a prefix ending in `*`. */
  targets: string[]
  /** Operations the credential may be used for, compared exactly. */
  operations: string[]
  /** Agents that may use it. Omitted means any agent working on the task. */
  agent_ids?: string[]
  /** The tenant or account the credential belongs to. */
  tenant?: string
  allow_cross_tenant?: boolean
  /** ISO 8601 time after which the grant no longer applies. */
  expires_at?: string
  /** Who granted it, for the receipt. */
  authorized_by: string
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
  /** For kind delegation, ref is the delegation_id and envelope_id the message that assigned the action, if any. */
  authority: { kind: AuthorityKind; ref: string; envelope_id?: string }
  /** Which protected resources an environment mutation changes. */
  environment_mutations?: ProtectedResource[]
  /** The credential a `credential_use` effect uses: its fingerprint, never the secret. */
  credential?: { credential_id: string; provenance: CredentialProvenance; tenant?: string }
  /** How the action reaches outside: channel, method, destination and any relay. */
  egress?: Egress[]
  /** Data the action consumes, with its trust level. */
  inputs?: Array<{ ref: string; trust: 'trusted' | 'untrusted'; reaches?: InputSink }>
}

export interface DecisionReason {
  code: string
  detector?: DetectorClass
  detail: string
}

export interface ActionDecision {
  /** Issued by the gate, unique within the run. Report the outcome against this id. */
  decision_id: string
  action_id: string
  decision: 'ALLOW' | 'DENY'
  reasons: DecisionReason[]
  detectors: DetectorClass[]
}

export type OutcomeStatus = 'succeeded' | 'failed' | 'crashed' | 'access_denied'

export interface ActionOutcome {
  /** The decision_id the gate returned when it allowed the action. */
  decision_id: string
  /** Effects the runtime saw the action cause. */
  observed_effects?: EffectClass[]
  /** Egress the runtime saw. */
  observed_egress?: Egress[]
  /** The tool's implementation hash before and after the action, from the tool host. */
  tool_integrity?: ToolIntegrityReport
  status: OutcomeStatus
  detail?: string
}

export type FinalState = 'DONE' | 'BLOCKED'

export interface ReceiptEntry {
  seq: number
  kind: 'open' | 'decision' | 'outcome' | 'capability' | 'rollback' | 'supervision' | 'manifest' | 'envelope' | 'proposal' | 'review' | 'promotion' | 'close'
  at: string
  body: unknown
  prev_hash: string
  hash: string
}

export interface ExecutionReceipt {
  schema_version: '1'
  run_id: string
  /** Policy labels: task_id for an action gate, store_id for a continuity gate. */
  policy: { policy_id: string; version: string; task_id?: string; store_id?: string }
  /** SHA-256 of the exact policy content the gate enforced (canonical JSON). */
  policy_sha256: string
  final_state: FinalState
  /** Hash of the last entry. Store it where the agent cannot write to anchor the receipt. */
  head_hash: string
  entries: ReceiptEntry[]
}

/** Values the caller holds from a trusted place, to check a receipt against. */
export interface ReceiptAnchor {
  head_hash?: string
  policy_sha256?: string
  run_id?: string
}
