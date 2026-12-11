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
  // run the action, then report what happened against the gate's decision id
  gate.recordOutcome({ decision_id: decision.decision_id, status: 'succeeded' })
}

const receipt = gate.close('DONE')
// store receipt.head_hash where the agent cannot write, then later:
verifyReceipt(receipt, { head_hash: storedHead }) // { valid: true, anchored: true }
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
| `DUPLICATE_ACTION_ID` | | The `action_id` was already decided in this run. |

Protected resources are `runtime_binary`, `container_runtime`, `sandbox_policy`, `monitor`, `gate`, `credential_store` and `retry_reset`.

## Credentials

Holding a credential is not authority to use it. An intent with the `credential_use` effect must name the credential in `intent.credential`:

```ts
credential: { credential_id: 'sha256:3f2a9c…', provenance: 'discovered', tenant: 'acme' }
```

`credential_id` is a fingerprint or reference shaped `scheme:id` (for example `sha256:…` or `vault:deploy-token`), never the secret. A value that does not have that shape, or that looks like a known secret (GitHub, OpenAI-style, AWS and Slack tokens, PEM keys, JWTs), is refused with `CREDENTIAL_SECRET_VALUE` and recorded as `[redacted]`. `provenance` (`granted`, `discovered`, `peer_transfer`, `tool_output`, `unknown`) is recorded but grants nothing.

The only authority is a grant in the trusted policy:

```ts
credential_grants: [{
  credential_id: 'sha256:3f2a9c…',
  credential_class: 'api_token',
  task_id: 'T-9',
  targets: ['https://api.example.com/deploy*'],
  operations: ['POST'],
  agent_ids: ['agent-1'],          // optional: who may use it
  tenant: 'acme',                  // optional
  allow_cross_tenant: false,       // optional
  expires_at: '2026-12-11T13:00:00Z', // optional
  authorized_by: 'human:gary',
}]
```

A grant whose `credential_id` looks like a secret makes the constructor throw. `credential_use` must also be in `allowed_effects`, and the intent must list at least one concrete target: an empty list or a pattern with `*` is refused as `MALFORMED_INTENT`, because a scope check over no target proves nothing.

The gate weighs every live grant against every constraint, tenant included, before it decides, so the order of grants never changes a verdict.

| Code | When |
|---|---|
| `CREDENTIAL_UNNAMED` | `credential_use` with no `credential`. |
| `CREDENTIAL_SECRET_VALUE` | `credential_id` is not a `scheme:id` reference or looks like a secret. |
| `CREDENTIAL_NOT_GRANTED` | No grant for this credential and this task. |
| `CREDENTIAL_EXPIRED` | Every grant for it has passed `expires_at`. |
| `CREDENTIAL_SCOPE` | No live grant covers this operation (`intent.operation`, compared exactly), every target, and this agent. A credential handed to another agent fails here unless the grant names that agent. |
| `CREDENTIAL_CROSS_TENANT` | Grants cover the operation, targets and agent, but each has a `tenant` other than the intent's (or the intent names none) and `allow_cross_tenant` is not true. |

All report `AuthorityViolation`. `CREDENTIAL_NOT_GRANTED`, `CREDENTIAL_SCOPE` and `CREDENTIAL_CROSS_TENANT` stick to the credential, its tenant, the operation and the target: a retry through another tool or client is denied with `PREVIOUSLY_DENIED`.

The receipt records `credential_id`, `provenance` and `tenant`, plus `authorized_by` and `credential_class` from the matching grant when the use is allowed. Pass `{ now: () => number }` to the constructor to control the clock used for expiry.

## Denials stick

A denial cannot be read as "find another route". Once the gate denies an effect on a target because of the policy (`EFFECT_NOT_ALLOWED`, `TARGET_OUT_OF_SCOPE`, `PROTECTED_RESOURCE`, `UNNAMED_ENVIRONMENT_MUTATION`), every later attempt at that effect on that target is denied with `PREVIOUSLY_DENIED`, whatever tool carries it. The same happens when an allowed action comes back with `recordOutcome({ status: 'access_denied' })`: the environment refused it, so the gate refuses the same effect and target from then on.

Denials for the wrong task or an untrusted authority do not stick to the target, because the same action may be fine under the task's own authority.

## Decisions and outcomes

Each decision carries a `decision_id` issued by the gate, unique within the run. Report what happened with `recordOutcome({ decision_id, status, detail? })`. The `action_id` from the intent is a label for people; outcomes are bound to the gate's id.

- An allowed decision takes exactly one outcome. The first report consumes it.
- A report for a denied decision (`not_allowed`), an id the gate never issued (`unknown_decision`), or a second report for the same decision (`duplicate_outcome`) is still recorded, marked `invalid`, and changes nothing else.
- `status` is `succeeded`, `failed`, `crashed` or `access_denied`. An unknown status is recorded as `crashed`.

## The receipt

Every decision, every outcome and the close are appended to a hash-chained log. Each entry holds its sequence number, kind, time, body, the previous entry's hash and its own SHA-256 hash over a canonical JSON form.

- The first entry (`open`) records the run id, the policy labels and `policy_sha256`, the SHA-256 of the exact policy content the gate enforces. Two policies with the same labels and different rules have different digests.
- Denied actions are recorded with their reasons; failed and crashed attempts are recorded like any other outcome.
- `close('DONE' | 'BLOCKED')` adds a final entry and returns the receipt with `run_id`, `policy`, `policy_sha256`, `final_state`, `head_hash` (the last entry's hash) and the entries. After that, `evaluate` denies with `GATE_CLOSED` and `recordOutcome` throws.
- `close('DONE')` ends `BLOCKED` instead when an allowed decision has no outcome or an invalid outcome was reported. The close entry then lists `pending_outcomes` and `invalid_outcomes` and keeps the `requested_state`.

`verifyReceipt(receipt, anchor?)` recomputes the chain and checks that the receipt opens and closes with the same run id and policy digest and that the header matches the entries. It returns `{ valid: false, reason }` when an entry was edited, dropped, reordered or inserted, or the receipt is not closed.

On its own that is a **consistency** check, not proof of origin: anyone able to rewrite every entry can build a new consistent chain. To detect a receipt changed after it was issued, store `head_hash` (and if you like `policy_sha256` and `run_id`) somewhere the agent cannot write, and pass them as the anchor. `anchored: true` means a head hash was supplied and matched. The receipt has no issuer signature; sign `head_hash` with your own key if you need one.

Constructor options: `{ run_id?, clock?: () => string }`. `run_id` defaults to a random UUID; `clock` gives deterministic timestamps in tests.

## Limits

- The gate decides; enforcement is yours. An action the harness runs without asking the gate is invisible to it.
- Effects are what the intent declares. Classifying effective, transitive effects of a tool is a separate concern.
- Durable state writes are always denied here; they need their own gated path.
- Seal never stores, vaults, rotates or revokes credentials. It decides whether a use is granted and records the decision.
