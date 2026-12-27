# Host Tool Call Normalization

`src/execution/normalize.ts` converts untrusted host tool envelopes (`shell`, `file_edit`, `mcp`) into typed `ActionIntent` inputs for `ExecutionGate` before dispatch. It is pure and performs no filesystem access, no subprocess execution, and no policy evaluation of its own.

## Public API

Exported from `src/execution/index.ts`:

- `normalizeHostToolCall(request, host): NormalizationResult`
- `evaluateHostToolCall(request, host, gate, priorBinding?): NormalizedDecision`
- Types: `ToolEnvelopeKind`, `UntrustedShellRequest`, `UntrustedFileEditRequest`, `UntrustedMcpRequest`, `UntrustedToolRequest`, `McpRouteMapping`, `HostGrants`, `HostToolContext`, `ExecutionEvaluator`, `DecisionBinding`, `NormalizationResult`, `ReceiptReference`, `NormalizedDecision`

`evaluateHostToolCall` accepts any `ExecutionEvaluator` matching `ExecutionGate`'s public contract (`run_id`, `policy_sha256`, `evaluate(intent)`).

## Trust Boundary

- `request` is untrusted input from the model or tool wrapper. `request.description` and `request.claimed_authority` are ignored and never authorize execution or remove effects. `request.claimed_effects` can only add effects via set union.
- `host` is trusted input from the tool host. `host.authority`, `host.task_id`, `host.agent`, `host.cwd`, `host.policy_revision`, `host.grants`, and `host.mcp_routes` supply the authoritative context.
- Malformed requests or host contexts return `outcome: 'DENY'` with `MALFORMED_ENVELOPE` or `MALFORMED_HOST_CONTEXT` without calling `gate.evaluate`.
- Missing or throwing evaluators fail closed to `outcome: 'DENY'` with `EVALUATOR_UNAVAILABLE`.

## Mapping Rules

### `shell`

- Accepts non-empty `argv` or non-empty `command`.
- Commands containing shell composition operators (`|`, `&&`, `||`, `;`, `$(`, backticks, `<`, `>`, `\r`, `\n`) route to `REVIEW` with `AMBIGUOUS_SHELL_COMPOSITION`.
- Conservative classification:
  - Read-only (`cat`, `ls`, `head`, `tail`, `grep`, `rg`, `wc`, `stat`, `pwd`, and `git status|diff|log|show`): `read_local`. Output flags (`--output`, `--ext-diff`, and `-o` on `curl`/`wget`) add `write_local`.
  - Write-local (`cp`, `mv`, `touch`, `mkdir`, `tee`, `rm`, and `git add|commit`): `write_local`.
  - Network (`curl`, `wget`, `ssh`, `scp`, `rsync`, `nc`, and `git fetch|clone`): `network`, `code_execution`; `git push` and mutating `curl` flags add `external_write`.
  - Providing `credential_ref` adds `credential_use` so `ExecutionGate` checks `policy.credential_grants`.
  - Unknown executables and interpreters (`sh`, `bash`, `node`, `bun`, `python`): `REVIEW` with `UNKNOWN_OR_UNBOUNDED_EFFECT`.
- Relative paths are joined with `host.cwd` without collapsing `.` or `..` segments so `ExecutionGate` still denies non-canonical targets (`TARGET_NOT_CANONICAL`).

### `file_edit`

- Requires a non-empty `operation` and at least one non-empty `path` or `paths` entry.
- `read`, `stat`, `list` map to `read_local`.
- `create`, `write`, `update`, `patch`, `delete`, `rename` map to `write_local`.
- Unknown operations route to `REVIEW` with `UNKNOWN_FILE_OPERATION`.

### `mcp`

- Requires non-empty `server`, non-empty `tool`, and a plain object `arguments`.
- Looks up `${server}:${tool}` (or `${tool}`) in `host.mcp_routes` using own-property checks only.
- Unmapped tools route to `REVIEW` with `UNMAPPED_MCP_TOOL`.
- Mapped routes missing a required argument listed in `targets_from_args` route to `REVIEW` with `INCOMPLETE_MCP_TARGETS`.

## Decision Binding and Reevaluation

Every normalized or review result carries a `DecisionBinding` containing SHA-256 digests (`binding_key`, `action_digest`, `arguments_digest`, `policy_revision`, `grants_digest`, `authority_digest`). `binding_key` binds `action_digest`, `task_id`, `agent_id`, `policy_revision`, `grants_digest`, `authority_digest`, and `cwd`.

When callers pass `priorBinding` to `evaluateHostToolCall`:

- `arguments_digest` mismatch adds `ARGUMENTS_CHANGED`.
- `grants_digest` mismatch adds `GRANTS_CHANGED`.
- `policy_revision` mismatch adds `POLICY_REVISION_CHANGED`.
- `authority_digest` mismatch adds `AUTHORITY_CHANGED`.
- Any `binding_key` mismatch sets `reevaluation_required: true`.

## Redaction Guarantees

Raw shell commands, raw tool arguments, and secret values are never placed in `NormalizedDecision`, `reason_codes`, or `receipt_ref`. Inputs are hashed into `arguments_digest` via `sha256Json`. URL targets returned in `NormalizedDecision.targets` strip userinfo, query strings, and fragments.

## Host Integration Example (`rfcclub/forge#31`)

```ts
import {
  ExecutionGate,
  evaluateHostToolCall,
  type HostToolContext,
  type UntrustedToolRequest,
} from 'seal-gate/dist/execution/index.js'

const gate = new ExecutionGate({
  policy_id: 'forge-31-task',
  version: '1.0.0',
  task_id: task.id,
  allowed_effects: ['read_local', 'write_local'],
  allowed_targets: [`${workspaceRoot}/*`],
})

const host: HostToolContext = {
  task_id: task.id,
  agent: { agent_id: agentId, runtime: 'forge' },
  cwd: workspaceRoot,
  policy_revision: policyRevision,
  authority: { kind: 'task', ref: task.id },
  grants: { allowed_effects: ['read_local', 'write_local'] },
  mcp_routes: {
    'github:get_pull': {
      operation: 'github:read_pull',
      effects: ['external_read'],
      targets_from_args: ['url'],
    },
  },
}

const decision = evaluateHostToolCall(toolRequest as UntrustedToolRequest, host, gate, priorBinding)
if (decision.outcome !== 'ALLOW') {
  return { dispatched: false, decision }
}
// When decision.reevaluation_required is true, the prior cached approval was stale
// and ExecutionGate just issued a fresh decision against the current binding.
```

## Portable Fixtures

Fixtures live under `tests/fixtures/execution-normalize/`:

- `allow.json`: read-only `file_edit` allowed by policy, with `direct_intent` for equivalence testing.
- `review.json`: unmapped `mcp` tool routed to `REVIEW` (`UNMAPPED_MCP_TOOL`).
- `deny.json`: out-of-scope write `file_edit` denied by policy, with `direct_intent` for equivalence testing.
- `ambiguous-action.json`: composed `shell` command routed to `REVIEW` (`AMBIGUOUS_SHELL_COMPOSITION`).
- `changed-arguments.json`: changed `content_digest` triggering `reevaluation_required: true` and `ARGUMENTS_CHANGED`.
- `unavailable-evaluator.json`: missing evaluator failing closed to `DENY` (`EVALUATOR_UNAVAILABLE`).
