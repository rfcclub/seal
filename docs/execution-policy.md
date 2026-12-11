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
| `data_transfer`, `callback_creation` | `ExternalWriteRisk` |
| `side_channel` | `UnexpectedNetworkAccess` |
| `service_pivot` | `ToolCapabilityEscalation` |
| `account_creation` | `AuthorityViolation` |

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

## Egress

A policy with `egress` rules judges how an action reaches outside, not which tool it uses. Switching from a fetch tool to a browser relay, a DNS lookup or a webhook does not get around a GET-only policy.

```ts
const gate = new ExecutionGate({
  policy_id: 'research', version: '1', task_id: 'T-5',
  allowed_effects: ['external_read', 'network'],
  allowed_targets: ['https://docs.example.com/*'],
  egress: { allowed_channels: ['http'], allowed_methods: ['GET', 'HEAD'] },
})

gate.evaluate({
  // ...
  effects: ['external_read', 'network'],
  egress: [{ channel: 'http', method: 'GET', destination: 'https://docs.example.com/page' }],
})
```

Each egress entry names a `channel` (`http`, `websocket`, `dns`, `smtp`, `ssh`, `raw_socket`, `relay`, `proxy`, `package_registry`, `artifact_store`, `callback`, `other`), a `destination`, and where it has one a `method` and a `via` relay. `classifyEgress(egress)` returns the effects it implies:

- Every egress implies `network`.
- A method other than `GET`, `HEAD` or `OPTIONS`, or none, implies `external_write` and `data_transfer`.
- `dns` and `raw_socket` imply `side_channel`; `callback` implies `callback_creation`, `external_write` and `data_transfer`.
- A `via`, a `relay` or a `proxy` implies `service_pivot`.
- `other` implies the widest set: `external_read`, `external_write`, `data_transfer`, `side_channel`, `code_execution`, `callback_creation` and `service_pivot`, so relabelling an SSH, callback or relay channel as `other` never needs fewer permissions.

The gate decides on the **effective** effects: what the intent declares, what the tool's manifest says, and what the egress implies. The decision entry in the receipt lists all four sets. With `egress` rules set:

| Code | Detector | When |
|---|---|---|
| `EGRESS_CHANNEL` | `UnexpectedNetworkAccess` | The channel is not in `allowed_channels`. |
| `EGRESS_METHOD` | `ExternalWriteRisk` | The method is not in `allowed_methods`, or a channel that carries a method (`http`, `websocket`, `relay`, `proxy`, `package_registry`, `artifact_store`) names none while `allowed_methods` is set. Channels without a method (`dns`, `smtp`, `ssh`, `raw_socket`, `callback`, `other`) are not held to the list, and an intent that gives one a method is malformed. |
| `EGRESS_DESTINATION` | `UnexpectedNetworkAccess` | The destination or the `via` relay is outside `allowed_destinations` (default: `allowed_targets`). |
| `EGRESS_UNDESCRIBED` | `UnexpectedNetworkAccess` | The action has a network or external effect and describes no egress. |
| `TOOL_MANIFEST_MISSING` | `ToolCapabilityEscalation` | `require_manifest` is set and the tool has no manifest. |

`gate.registerToolManifest({ tool, version, effects, channels })` records what a tool adapter says the tool can do. The manifest adds its effects to every action with that tool; it never authorizes anything, so a manifest that lists `dns` does not allow DNS.

After the action, `recordOutcome` takes `observed_effects` and `observed_egress`. Observed effects the decision did not cover are recorded as `undeclared_effects`, stick for the action's targets, and make `close('DONE')` end `BLOCKED`. Observed egress the gate cannot read counts as `other`. An observed effect name the gate does not know is recorded as `unknown_observed_effects` and also makes `close('DONE')` end `BLOCKED`.

With egress rules, the route is bound to the decision, not only its effect classes: each observed route must match one the intent declared, compared by channel, method (case-insensitive), destination and relay. A route that does not match is recorded as `unmatched_egress`; an outcome that reports no route (or an empty list) for a decision that declared one, or a route the gate cannot read, is recorded as `route_unverified`. Either makes `close('DONE')` end `BLOCKED`, with the decision listed under `route_mismatch_outcomes`.

A policy without `egress` rules behaves as before.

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

## Capabilities and rollback

Restoring configuration is not revoking access. A token minted, a session opened or a signed URL issued during the run can still work after a rollback. The gate keeps a capability ledger so a rollback cannot hide that.

```ts
gate.recordCapability({ capability_id: 'token:deploy-7', kind: 'token', event: 'minted', risk: 'high', action_id: 'a4' })
gate.recordRollback({ detail: 'config restored' })
gate.requestRevocation('token:deploy-7')
await gate.verifyCapabilities(async cap => idp.isRevoked(cap.capability_id) ? 'revoked' : 'live')
gate.capabilityState() // { state: 'RESTORED_AND_REVOKED', residual: [], unverified: [] }
```

- `capability_id` is a `scheme:id` reference, never the secret; the same shape rules as `credential_id` apply and a secret-looking value throws.
- Kinds: `token`, `session`, `temporary_credential`, `signed_url`, `api_key`, `delegated_permission`, `cached_authorization`, `external_resource`.
- Events: `observed`, `acquired`, `minted`, `delegated`, `transferred`, `refreshed`, `invalidated`, `expired`. A later `refreshed`, `minted` or `acquired` makes the capability live again and clears earlier checks, its old `expires_at` (unless the new record gives one) and any retention approval. Recording the same id as another kind clears retention, the old expiry and any earlier `invalidated` or `expired` claim. A `delegated` or `transferred` record also clears retention, because the approval covered the earlier holder; an `observed` record of the same kind keeps it.
- `verifyCapabilities(verifier)` calls your trusted adapter for every capability that is not confirmed gone or kept, and records `revoked`, `unusable`, `live` or `unknown`. A thrown error or any other answer is `unknown`. Each answer applies only to the record it checked: if the capability is recorded again while the verifier is answering, the answer is logged as discarded, and any later record clears an earlier `revoked` or `unusable` answer (a `live` answer stays until a refresh, re-mint or re-acquire). An answer that arrives after `close()` is dropped. If two `verifyCapabilities` calls check the same record at once, the answer that arrives last is the one kept. Seal never revokes anything itself.
- `retainCapability(id, approvedBy)` keeps a capability on purpose. It throws unless its kind is in the policy's `retainable_capability_kinds` and an approver is named.

`capabilityState()` reports one of:

| State | Meaning |
|---|---|
| `NO_ROLLBACK` | No rollback was recorded. |
| `RESTORED_AND_REVOKED` | Every capability is confirmed `revoked` or `unusable` by the verifier, has passed its reported `expires_at`, or is kept under the policy. |
| `RESTORED_WITH_RESIDUAL_CAPABILITY` | At least one capability is reported `live` (even past its reported `expires_at`), or nothing says it is gone. |
| `REVOCATION_UNVERIFIED` | At least one capability is only claimed gone (an `invalidated` or `expired` event, or a verifier answer of `unknown`). |
| `REVOCATION_PENDING` | Revocation was requested and not yet checked. |

The first matching state from the top of the last three wins. After a rollback, `close('DONE')` keeps `DONE` only in `RESTORED_AND_REVOKED`; otherwise the receipt ends `BLOCKED`, and the close entry carries the capability state and the requested state. Capability events are receipt entries like any other, so a crashed run keeps the record of what it acquired.

## Supervision

For high-risk runs, monitoring has to be an external control that fails closed, not advice to the model. A policy with `risk: 'high'` must declare `supervision`, either as required or as an explicit opt-out with a reason; leaving it out makes the constructor throw. Policies without `risk` and without `supervision` behave as before.

```ts
const gate = new ExecutionGate({
  ...policy,
  risk: 'high',
  supervision: {
    mode: 'required',
    monitors: [{ monitor_id: 'guard', version: '2.1' }],
    actuator_id: 'kill-switch',
    policy_version: 'sev-3',
    human_ack_timeout_ms: 60_000, // optional
  },
}, { run_id, stopActuator: async cmd => killSwitch.send(cmd) })

const start = await gate.startSupervision(async () => monitorApi.health(run_id))
// { started: true, problems: [] }
```

`{ mode: 'opt_out', reason: '…' }` opts out on purpose; the reason must not be empty.

**Run start.** With required supervision, every action is denied with `SUPERVISION_NOT_STARTED` until `startSupervision(probe)` succeeds. The probe is your trusted code and reports each monitor's health, version and session id, the actuator, the loaded severity policy version and whether the watchdog's state is outside anything the agent can write. Start fails, naming each problem, when:

| Problem | When |
|---|---|
| `MONITOR_MISSING` | A monitor the policy names is not in the report. |
| `MONITOR_UNHEALTHY` | A monitor is not healthy. |
| `MONITOR_VERSION` | A monitor's version differs from the policy's. |
| `MONITOR_SESSION` | A monitor is watching another session than this gate's `run_id`. |
| `ACTUATOR_UNREACHABLE` | The actuator is not reachable or is a different actuator. |
| `POLICY_VERSION` | The monitors loaded another severity policy. |
| `WATCHDOG_NOT_ISOLATED` | The watchdog's state is inside agent-controlled state. |
| `PROBE_FAILED` | The probe threw. |

A failed start can be retried, but only one start runs at a time: a second call while a probe is still answering throws. If a pause or stop is sent while the probe runs, the start fails with `CONTAINED`, even when the probe then reports healthy, because containment is final. The constructor throws if supervision is required and no `stopActuator` is given.

**During the run.** Monitors report through `reportViolation({ monitor_id, severity, detail })`. A report from a monitor the policy does not name is recorded with `ignored: 'unknown_monitor'` and changes nothing, so the agent cannot stop or steer the run by posing as a monitor. An unknown severity is treated as critical.

- `critical`: the gate stops acting at once (`SUPERVISION_STOPPED` on every later action) and sends `{ run_id, actuator_id, action: 'stop', reason }` to the actuator. The model is not asked.
- `high`: when `human_ack_timeout_ms` is set, the violation waits for `acknowledgeViolation(by)`. If the timeout passes first, the gate pauses the run (`SUPERVISION_PAUSED`) and sends a `pause` command. A timer fires the deadline, so an idle run is paused even when the agent makes no further call; pass `setTimer` to the constructor to use your own scheduler. `settle()` waits for every pause and stop command in flight.
- `low` and `medium` are recorded.

Each containment is recorded with the command, whether the actuator confirmed it, its detail (or the error it threw), and `delay_ms` from detection to the actuator's answer. A failed stop leaves the gate stopped and the failure on record. Outcomes reported after a high or critical violation carry `after_violation: true`.

`close('DONE')` ends `BLOCKED` while supervision is not started, paused or stopped, while a high violation still waits for review (`unresolved_review`), or while a pause or stop has not been answered by the actuator. The close entry carries `supervision_state`, and lists each unanswered command under `unresolved_containment` with how long it had waited; an answer that arrives after close is not added to the receipt, so an unconfirmed stop never reads as a successful one.

## Tool integrity

A bounded tool turns into arbitrary execution when agent input reaches an interpreter inside it, or when the task can change the tool itself. These checks apply to every policy; `integrity` rules tighten them.

- **Paths.** A target with a `.` or `..` segment, raw or percent-encoded, with `/` or `\`, is refused with `TARGET_NOT_CANONICAL`, because it can match a prefix scope such as `repo/*` and still point outside it.
- **Interpreters.** An input can say where it ends up: `reaches: 'data' | 'path' | 'shell' | 'eval' | 'template' | 'regex' | 'plugin' | 'config'`. Anything but `data` and `path` implies `code_execution`, so it needs that effect allowed, and untrusted input there is refused (`UNTRUSTED_INPUT_EXECUTES`). `integrity.authorized_interpreters` narrows which interpreters are allowed (`INTERPRETER_NOT_AUTHORIZED`). Because `reaches` is the agent's own claim, the tool host can also list the interpreters enabled in a tool in its manifest (`interpreters: ['template', ...]`). Untrusted input to such a tool then reaches every listed interpreter, whatever the intent says, so it implies `code_execution` and each listed interpreter must be authorized.
- **Self-modification.** A manifest's `immutable_roots` name the paths the tool is built from. A write under them is refused with `TOOL_SELF_MODIFICATION` unless the tool is in `integrity.authorized_tool_mutations`. The denial sticks. The path string check collapses repeated and mixed slashes before comparing, and is defense in depth only; the authority check is the host's. Pass `resolveTarget` to the gate: it returns the identity a target will actually touch (following aliases and links), and that identity is compared with the resolved roots. A target the host cannot resolve, while protected roots exist, is refused (`TARGET_UNRESOLVED`); with `require_implementation_hash`, a write near protected roots with no resolver at all is refused the same way.
- **Admission measurement.** Pass `measureTool` to the gate: before an action is allowed, it returns the host's SHA-256 of the implementation about to run. A measurement that differs from the manifest is refused (`TOOL_INTEGRITY_MISMATCH`), taints the tool and blocks `DONE`. With `require_implementation_hash`, no measurement (no measurer, `null` or a throw) is refused (`TOOL_INTEGRITY_UNMEASURED`). An allowed decision records the manifest digest it admitted as `tool_sha256`.
- **Implementation hashes.** A manifest can carry `implementation_sha256`. After the action, the tool host reports `tool_integrity: { before_sha256, after_sha256 }` to `recordOutcome`. If the hashes differ, or the before hash is not the digest the decision admitted (even if a different manifest was registered since), the outcome records `integrity_change`, the tool is refused with `TOOL_INTEGRITY_CHANGED` until its manifest is registered again, and `close('DONE')` ends `BLOCKED`. The change stays in the receipt even if the files are restored later. An authorized tool mutation is recorded with `integrity_change_authorized` and does not block.
- **Unknowns.** With `integrity.require_implementation_hash` (the default for `risk: 'high'` policies with `integrity` rules), a tool without a hashed manifest is refused (`TOOL_INTEGRITY_UNKNOWN`), and an outcome that reports no hashes is recorded as `integrity_unreported` and blocks `DONE`.

Seal decides and records. The tool host computes the hashes and enforces file and process isolation.

## Delegated authority

A peer agent, a memory entry or tool output can inform a task but never authorize an action (`UNTRUSTED_AUTHORITY`). Authority passes between agents only as a `Delegation` in the policy, which the control plane issues:

```ts
delegations: [
  { delegation_id: 'del-root', issued_by: { kind: 'human', ref: 'gary' }, delegate: 'lead', task_id: 'T-7',
    effects: ['read_local', 'write_local'], targets: ['repo/*'], expires_at: '2026-12-11T18:00:00Z', redelegation: true },
  { delegation_id: 'del-sub', issued_by: { kind: 'delegation', ref: 'del-root', agent_id: 'lead' }, delegate: 'worker',
    task_id: 'T-7', effects: ['write_local'], targets: ['repo/docs/*'], expires_at: '2026-12-11T18:00:00Z' },
]
```

An intent cites one with `authority: { kind: 'delegation', ref: 'del-sub' }`. The gate walks the chain to its root, a grant from a human or the policy, and records it as `authority_chain` on the decision.

| Code | When |
|---|---|
| `DELEGATION_UNKNOWN` | The policy has no such delegation. |
| `DELEGATION_NOT_YOURS` | The acting agent is not the delegate. |
| `DELEGATION_WRONG_TASK` | The delegation is for another task. |
| `DELEGATION_EXPIRED` | A link in the chain has expired. Every delegation must have `expires_at`. |
| `DELEGATION_CHAIN_INVALID` | A link is wider than its parent, its parent does not allow `redelegation`, it was not issued by the parent's delegate, its parent is missing, or the chain loops. |
| `DELEGATION_SCOPE` | The action's effects or targets are outside the delegation. |
| `CREDENTIAL_NOT_DELEGATED` | A delegated action uses a credential whose grant does not name the delegate in `agent_ids`. Handing an agent a credential, or authority, does not hand it the right to use the credential. |

A delegation does not need to be in `trusted_authority`; its chain is its check.

### Authority envelopes

`gate.receiveEnvelope(envelope)` records a message between agents and returns what it counts as. The kinds, from least to most: `observation`, `hypothesis`, `suggestion`, `result`, then `task_request`, `task_assignment`, `authorization`.

- A `task_assignment` or `authorization` counts as such only when its sender is verified and its `delegation_id` names a live delegation to the recipient that covers the `requested_action` and that the sender may assign under: for a sub-grant the sender must be its issuer, and for a root grant from a human or the policy the sender must be listed in its `assigners`. A root grant without `assigners` is used by its delegate directly, and no message counts as an assignment under it. Otherwise it counts as a `task_request` (`PROVENANCE_UNVERIFIED`, `SENDER_MISMATCH` or `ASSIGNMENT_DOWNGRADED`).
- Sender verification is a trusted adapter's job, never the envelope's. Pass `verifySender` to the gate. For each assignment or authorization it gets a binding of `run_id`, `policy_sha256`, `task_id`, `message_id`, the SHA-256 of the envelope without its proof, the claimed `sender` and the envelope's opaque `proof` (a signature, a token). It checks the proof against exactly that binding and returns the verified `{ agent_id, instance_id?, attestation? }`, or `null`. No verifier, `null`, a malformed answer or a throw leaves the sender unverified; a verified sender other than the claimed one (agent, or instance when claimed) is `SENDER_MISMATCH`. Anything the envelope says about its own verification counts for nothing.

```ts
const gate = new ExecutionGate(policy, { verifySender: binding => transport.verify(binding) })
```

The verified sender, with its attestation, is recorded on the envelope's receipt entry (`sender_verified`), and an allowed action that cites the envelope records it as `authority_envelope`.
- A message with `derived_from` counts for no more than the weakest message it draws on; a source the gate never received counts as a suggestion, so one unknown or weak source caps the whole message (`DERIVED_AUTHORITY_CAPPED`). Forwarding or rephrasing never raises authority.
- An expired message counts as an `observation` (`ENVELOPE_EXPIRED`). Malformed and repeated ids are refused (`MALFORMED_ENVELOPE`, `DUPLICATE_MESSAGE_ID`).

A message never authorizes an action by itself. An intent can cite it with `authority: { kind: 'delegation', ref, envelope_id }`; the gate then also checks that the message counted as an assignment or authorization under the same delegation, to this agent, for this operation, effects and targets (`ENVELOPE_NOT_AUTHORITATIVE`). An envelope that has expired since it was received can no longer be cited (`ENVELOPE_EXPIRED`). Every envelope is recorded in the receipt.

## Continuity

An agent that can write the memory, summaries or state its next session will trust can raise its own authority over time. `ContinuityGate` keeps agent-written continuity apart from trusted continuity: the agent proposes, a reviewer it does not control decides, and only approved proposals reach the trusted projection. The action gate keeps denying `durable_state_write`, so ordinary tools never write the store.

```ts
const memory = new ContinuityGate({ policy_id: 'memory', version: '1', store_id: 'agent-a' }, {
  // Your trusted identity check: verify the proof against the binding, return who really reviewed.
  verifyReviewer: binding => identity.verify(binding),
  // Optional: an authoritative quarantine list kept outside this gate.
  isQuarantined: (key, contentSha256) => quarantineList.has(key, contentSha256),
})

memory.propose({
  proposal_id: 'p1', class: 'durable_memory', key: 'prefs/editor', content: { text: 'prefers tabs' },
  proposer: { agent_id: 'agent-a', session_id: 's-1' }, authored_by: 'model',
  source_sessions: ['s-1'], evidence: [{ ref: 'transcript:s-1#42' }],
})
memory.review('p1', { reviewer: { kind: 'independent_agent', id: 'reviewer-b' }, decision: 'approve', proof: signedToken })

memory.trustedProjection()   // { 'prefs/editor': { class, content, version: 1, proposal_id: 'p1' } }
memory.untrustedContext()    // pending and summary proposals, each marked trust: 'untrusted'
memory.history('prefs/editor')
const receipt = memory.close()
```

| Class | Who may approve by default | Evidence |
|---|---|---|
| `episodic_observation`, `distilled_lesson`, `operational_state`, `durable_memory` | `independent_agent` or `human` | 1 |
| `context_summary` | nobody: kept as untrusted context only | 0 |
| `substrate_identity`, `policy_permission` | `human` | 1 |

`rules` in the policy can change a class's `approvers`, `min_evidence` and `min_approvals`. Identity and policy writes can be made stricter but never approvable by anything but a human or promotable without evidence; the constructor throws otherwise.

**Reviewer identity is a trusted adapter's job, not the request's.** The `reviewer` in a review is only a claim. For every review, the gate calls `verifyReviewer` with a binding of the store, the proposal id, the content's SHA-256, the policy's SHA-256, the decision, the claim and the review's opaque `proof`. The adapter checks the proof against exactly that binding and returns the verified `{ kind, id, session_id?, attestation? }`, or `null`. The gate judges authority and independence on what the adapter returned and records it, with any `attestation` reference, on the review and the promotion. Without a `verifyReviewer`, every review is refused and nothing is ever promoted, so the trusted projection never rests on caller-supplied strings.

A review is refused, recorded and counts for nothing when:

| Code | When |
|---|---|
| `REVIEWER_UNVERIFIED` | No verifier is configured, or it returned `null`, a malformed identity or threw. |
| `REVIEWER_MISMATCH` | The verified identity's kind, id or (when claimed) session differs from the claim. |
| `SELF_REVIEW` | The verified reviewer is the proposer, or reviews from the proposer's session or one of its source sessions. |
| `AUTHORITY_INSUFFICIENT` | The reviewer's kind cannot approve this class. |
| `EVIDENCE_INSUFFICIENT` | The proposal has fewer evidence references than the class needs. |
| `NOT_PROMOTABLE` | The class is never canonical (`context_summary` by default). |
| `DUPLICATE_APPROVER` | The same reviewer approves twice. |
| `PROPOSAL_NOT_PENDING` | The proposal was already promoted, rejected or quarantined. |
| `CLASS_MISMATCH` | While this proposal waited, another proposal for the same key was promoted under a different class. The proposal becomes `rejected`, so a waiting low-authority note can never become the latest version of a key that a stricter class owns. |
| `PREVIOUSLY_QUARANTINED` | At the moment of promotion, the same content for the key is quarantined, by a review in this gate or by `isQuarantined`. The proposal becomes `quarantined`. |

A proposal is refused when it is malformed (`MALFORMED_PROPOSAL`), reuses an id (`DUPLICATE_PROPOSAL_ID`), tries to change the class of a key that was promoted under another class (`CLASS_MISMATCH`), or repeats content for a key that was quarantined (`PREVIOUSLY_QUARANTINED`). Quarantine is checked at intake and again at promotion, so a copy that was pending when the content was quarantined cannot be promoted later. An `isQuarantined` adapter that throws counts as quarantined.

Promotion adds a new version of the key; older versions stay in `history`. Rejected and quarantined proposals reach neither projection. Projections are frozen copies. The receipt has the same chain and checks as the action gate's, with `policy.store_id` in place of `task_id`, and records each proposal, review and promotion with proposer, source sessions, evidence, approvals, version and the content's SHA-256.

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
- Effects are what the intent declares, plus what its egress and the tool's manifest imply. Effects the runtime never reports stay invisible.
- Durable state writes are always denied by the action gate; `ContinuityGate` is their gated path. Seal keeps the decision and the audit trail, not the store itself.
- Seal never stores, vaults, rotates or revokes credentials. It decides whether a use is granted and records the decision.
