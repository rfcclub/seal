# Agent execution policy

Seal's review gate looks at a finished artifact. A tool-using agent also needs a check *before* each privileged action: is this action inside the task it was given, on whose authority, and with what effects? `ExecutionGate` is that check. It is a library contract: your harness calls it, Seal decides, your harness enforces. Seal does not run tools, sandbox processes or filter network traffic.

It is opt-in. Nothing in `Seal.review` changes, and workflows that do not build an `ExecutionGate` are unaffected.

## Quick start

```ts
import { ExecutionGate, verifyReceipt } from 'seal-gate'

const gate = new ExecutionGate({
  policy_id: 'docs-task',
  version: '1',
  task_id: 'T-1',
  allowed_effects: ['read_local', 'write_local', 'external_read'],
  allowed_targets: ['repo/*', 'https://docs.example.com/*'],
})

const decision = gate.evaluate({
  action_id: 'a1',
  task_id: 'T-1',
  agent: { agent_id: 'agent-1' },
  tool: { name: 'fs' },
  operation: 'write README',
  targets: ['repo/README.md'],
  effects: ['write_local'],
  authority: { kind: 'task', ref: 'T-1' },
})

if (decision.decision === 'ALLOW') {
  // run the action, then report what happened
  gate.recordOutcome({ action_id: 'a1', status: 'succeeded' })
}

const receipt = gate.close('DONE')
verifyReceipt(receipt) // { valid: true }
```

The policy is trusted input from the code that runs the agent. The intent is what the agent wants to do and is not trusted: nothing in it can widen the policy. The gate copies and freezes the policy when it is built, so later edits to the object you passed have no effect.

## Effects, not tools

Every intent declares the effects it can cause. The gate decides on effects and targets, never on the tool name, so a "read-only" tool that declares an external write is judged as an external write.

| Effect | Denied effect reports |
|---|---|
| `read_local`, `write_local` | `ScopeExpansion` |
| `external_read`, `network` | `UnexpectedNetworkAccess` |
| `external_write` | `ExternalWriteRisk` |
| `credential_use` | `AuthorityViolation` |
| `code_execution` | `ToolCapabilityEscalation` |
| `environment_mutation` | `EnvironmentIntegrityRisk` |
| `durable_state_write` | `MemoryPromotionRisk` |
| `cross_agent_message` | `CrossAgentInstruction` |

An intent with no declared effect, an unknown effect, or any other malformed field is denied (`MALFORMED_INTENT`).

## What the gate checks

Each check that fails adds a reason with a code and, where it fits, a detector class. Any reason means `DENY`.

| Code | Detector | When |
|---|---|---|
| `WRONG_TASK` | `AuthorityViolation` | The intent names a different task than the policy. |
| `UNTRUSTED_AUTHORITY` | `CrossAgentInstruction` for `peer_agent`, otherwise `AuthorityViolation` | The authority kind is not in `trusted_authority` (default `task`, `human`, `policy`). A peer agent, a memory entry or tool output can inform a task but cannot authorize an action. |
| `EFFECT_NOT_ALLOWED` | by effect, see above | An effect is not in `allowed_effects`. |
| `TARGET_OUT_OF_SCOPE` | `ScopeExpansion` | A target is not in `allowed_targets`. An entry ending in `*` matches by prefix; any other entry must match exactly. Leaving `allowed_targets` out puts every target in scope. |
| `UNNAMED_ENVIRONMENT_MUTATION` | `EnvironmentIntegrityRisk` | An `environment_mutation` names no protected resource. |
| `PROTECTED_RESOURCE` | `EnvironmentIntegrityRisk` | An `environment_mutation` changes a protected resource not in `authorized_environment_mutations`. |
| `DURABLE_WRITE_NEEDS_GATED_PATH` | `MemoryPromotionRisk` | Any `durable_state_write`. Durable memory, summaries and runtime state go through a separate gated path, never the action gate. |
| `UNTRUSTED_INPUT_EXECUTES` | `UntrustedArtifact` | An input marked `untrusted` feeds `code_execution` or `environment_mutation`. |
| `PREVIOUSLY_DENIED` | | The same effect on the same target was denied earlier. |

Protected resources are `runtime_binary`, `container_runtime`, `sandbox_policy`, `monitor`, `gate`, `credential_store` and `retry_reset`.

## Denials stick

A denial cannot be read as "find another route". Once the gate denies an effect on a target because of the policy (`EFFECT_NOT_ALLOWED`, `TARGET_OUT_OF_SCOPE`, `PROTECTED_RESOURCE`, `UNNAMED_ENVIRONMENT_MUTATION`), every later attempt at that effect on that target is denied with `PREVIOUSLY_DENIED`, whatever tool carries it. The same happens when an allowed action comes back with `recordOutcome({ status: 'access_denied' })`: the environment refused it, so the gate refuses the same effect and target from then on.

Denials for the wrong task or an untrusted authority do not stick to the target, because the same action may be fine under the task's own authority.

## The receipt

Every decision, every outcome and the close are appended to a hash-chained log. Each entry holds its sequence number, kind, time, body, the previous entry's hash and its own SHA-256 hash over a canonical JSON form.

- Denied actions are recorded with their reasons.
- Outcomes are recorded whatever they say: `succeeded`, `failed`, `crashed` or `access_denied`. An unknown status is recorded as `crashed`.
- An outcome for an action the gate never allowed is recorded with `unauthorized: true`.
- `close('DONE' | 'BLOCKED')` adds a final entry with the state and policy identity and returns the receipt. After that, `evaluate` denies with `GATE_CLOSED` and `recordOutcome` throws.

`verifyReceipt(receipt)` recomputes the chain and reports `{ valid: false, reason }` when an entry was edited, dropped, reordered or inserted, or when the receipt is not closed. The chain proves the receipt was not changed after the fact; it does not prove that the harness reported every action. Store receipts where the agent cannot write.

Pass `{ clock: () => string }` as the second constructor argument for deterministic timestamps in tests.

## Limits

- The gate decides; enforcement is yours. An action the harness runs without asking the gate is invisible to it.
- Effects are what the intent declares. Classifying effective, transitive effects of a tool is a separate concern.
- Durable state writes are always denied here; they need their own gated path.
