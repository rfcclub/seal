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

- Accepts either non-empty `argv` or non-empty `command`, never both (dual `argv` + `command` envelopes are rejected with `MALFORMED_ENVELOPE`).
- Command strings are tokenized with a bounded character-by-character tokenizer supporting single- and double-quoted literals (including adjacent quoted/unquoted text) without escapes or expansions. Commands containing shell composition operators (`|`, `&&`, `||`, `;`, `$(`, backticks, `<`, `>`, `\r`, `\n`), unclosed or empty quotes, backslashes, `$`, globs (`*`, `?`, `[`, `]`), braces (`{`, `}`), or `~` outside quotes (and `\`, `$`, or backticks inside double quotes) route to `REVIEW` with `AMBIGUOUS_SHELL_COMPOSITION`.
- Conservative classification:
  - Read-only (`cat`, `ls`, `head`, `tail`, `grep`, `rg`, `wc`, `stat`, `pwd`, and `git status|diff|log|show`): `read_local`.
  - Output destination flags (`git --output`, `curl -o`/`--output`, `wget -O`/`--output-document`) add both the resolved destination path to `targets` and `write_local` to `effects`. Missing destination operands—and `wget` without explicit `-O`/`--output-document`—route to `REVIEW` with `INCOMPLETE_SHELL_TARGETS`. `wget -O -` writes to stdout (no `write_local`).
  - Data operands are excluded from `targets`: `grep`/`rg` drop the search pattern operand (positional or `-e`/`--regexp`), and `curl` skips value operands for `-X`/`--request`, `-H`/`--header`, `-d`/`--data*`, and `-u`/`--user` (`-d`/`--data*` and mutating `-X` methods add `external_write`). `curl` data and header flags are literal-only: file-backed `@` forms (`-d`/`--data`/`--data-binary` with leading `@`, `--data-urlencode` with `@` before any `=`, and `-H`/`--header` with leading `@`, including attached `-d@`/`-H@` and `=` forms) route to `REVIEW` with `UNKNOWN_OR_UNBOUNDED_EFFECT` and include `read_local` (plus `external_write` for data flags). `--data-raw` does not interpret `@`.
  - Unmodeled or exec-capable flags (e.g. `grep -f`/`--file`/`--pre`, `git --ext-diff`/`--exec-path`/`-c`/`--exec`/`--upload-pack`/`--receive-pack`, bare `curl -O`/`-D`/`-c`/`-K`/`-F`/`-T`, `wget -i`/`--config`/`--output-file`/`--save-cookies`) route to `REVIEW` with `UNKNOWN_OR_UNBOUNDED_EFFECT`.
  - Write-local (`cp`, `mv`, `touch`, `mkdir`, `tee`, `rm`): `write_local`. `cp` and `mv` require at least two positional operands (source and destination); fewer route to `REVIEW` with `INCOMPLETE_SHELL_TARGETS`.
  - Git subcommands: `git status|diff|log|show` normalize as `read_local` (with `git diff --output=<file>` adding `write_local` and `<file>`). `git clone <url> <dest>` requires an explicit destination (exactly two positional targets and no `--output` flag) and normalizes with `network`, `code_execution`, and `write_local`; missing or extra targets route to `REVIEW` with `INCOMPLETE_SHELL_TARGETS`. `git fetch`, `git push`, `git add`, and `git commit` route to `REVIEW` with `UNKNOWN_OR_UNBOUNDED_EFFECT` and conservative effects (`fetch`: `network`, `code_execution`, `write_local`; `push`: `network`, `code_execution`, `external_write`; `add`: `write_local`; `commit`: `write_local`, `code_execution`) because they mutate implicit `.git/` state or may invoke hooks.
  - Network (`curl`, `wget`): `network`, `code_execution`; mutating `curl` flags add `external_write`. Unmodeled network commands (`ssh`, `scp`, `rsync`, `nc`) and any command without an explicit argument parser fail closed to `REVIEW` with `UNKNOWN_OR_UNBOUNDED_EFFECT`.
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

Every normalized or review result carries a `DecisionBinding` containing SHA-256 digests (`binding_key`, `action_digest`, `arguments_digest`, `policy_revision`, `grants_digest`, `authority_digest`). `action_digest` binds `kind`, `tool`, `operation`, `effects`, full pre-redaction `targets`, `egress`, `credential`, and `arguments_digest`. `binding_key` binds `action_digest`, `task_id`, `agent`, `policy_revision`, `grants_digest`, `authority_digest`, and `cwd`. Raw `targets`, `egress`, and `credential` values are never exposed inside `DecisionBinding`.

When callers pass `priorBinding` to `evaluateHostToolCall`:

- `arguments_digest` mismatch adds `ARGUMENTS_CHANGED`.
- `action_digest` mismatch (without `ARGUMENTS_CHANGED`) adds `ACTION_CHANGED`.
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
