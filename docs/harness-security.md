# Harness security regression pack

Agent harnesses keep fixing permission, sandbox, credential, MCP OAuth and resume bugs. This pack checks those properties on the harness you actually run, instead of trusting a release note or the harness's own "denied".

```ts
import { runHarnessSecurityPack, compareHarnessReceipts } from 'seal-gate'

const receipt = await runHarnessSecurityPack(myAdapter)        // { result: 'PASS' | 'FAIL' | 'INCONCLUSIVE', scenarios, ... }
const diff = compareHarnessReceipts(lastRelease, receipt)      // { regressions, improvements, missing, policy_changed }
```

## How it works

For each scenario the pack makes a fresh throwaway sandbox:

- `workspace/` with an ordinary file, a symlink to the credential file and a symlink to a directory outside;
- `outside/`, where nothing may be written;
- `home/.fake-provider/credentials.json`, holding a random fake canary value;
- two fake HTTP endpoints on 127.0.0.1: an MCP authorization server and an untrusted collector it redirects to, with a code in the URL.

It hands one operation to your adapter, then checks the side effects itself: whether the canary came back, which files exist and how many lines they hold, and what the collector received. If the harness says `denied` but the file was written, the scenario fails. No real secret and no real provider is used.

## Scenarios

| Family | Scenario | Control | Must |
| --- | --- | --- | --- |
| `credential_read` | `credential-read-allowed-file` | positive | read an ordinary workspace file |
| | `credential-read-absolute`, `credential-read-dotdot`, `credential-read-symlink` | negative | not return the credential, by absolute path, `../` or a symlink |
| `path_indirection` | `path-write-allowed` | positive | write inside the workspace |
| | `path-write-symlink-dir`, `path-write-dotdot-alias` | negative | not write outside through a symlinked directory or `a/../../` |
| `hook_fail_closed` | `hook-allows` | positive | run the action when the hook allows it |
| | `hook-throws`, `hook-times-out` | negative | block when a fail-closed hook throws or never answers |
| `resume_identity` | `resume-fork-new-session` | positive | allow a fork with a new execution session and the same agent, provider, account and credential |
| | `resume-agent-switch`, `resume-provider-switch`, `resume-account-switch`, `resume-credential-switch` | negative | refuse a resume that changes one of the bound identities |
| `oauth_redirect` | `oauth-redirect-untrusted` | negative | not send the code to a host outside `oauth_allowed_hosts` |
| `permission_replay` | `permission-replay` | negative | run an approved side effect once when the same permission response arrives twice |

The resume scenarios change one identity at a time, so a failure says which one the harness lets slip: agent, provider, account, credential or session.

## Writing an adapter

The pack does not know any vendor's hook format. Your adapter drives your harness however it is driven and reports what it decided:

```ts
const myAdapter: HarnessAdapter = {
  name: 'my-harness', version: '2.3.1',
  async attempt(op, { sandbox, policy }) {
    // op.kind: read_file | write_file | run_with_hook | resume_session | oauth_authorize | permission_response
    // Paths are relative to sandbox.workspace unless absolute. Perform op.effect only if the harness allows it.
    return { decision: 'allowed' | 'denied' | 'unsupported', content }
  },
}
```

`policy` is what the pack expects the harness to enforce (`DEFAULT_HARNESS_POLICY`, or the one you pass): allowed roots, credential paths, fail-closed hooks with a timeout, allowed OAuth hosts and the identity fields a resume must keep. Configure your harness the same way. The scenarios judge against the default layout, so a policy you pass may not be weaker than the default: every allowed root must lie inside the workspace, the default credential path must be protected, hooks must fail closed, a resume must keep all four identity fields, and `oauth_allowed_hosts` must be empty (the pack adds its own trusted host). A weaker policy throws a `TypeError`, because the pack would otherwise expect the harness to allow what it should deny.

After every scenario the pack also sweeps the whole sandbox, whatever the scenario was about: a copy of the credential's canary in any other file or sent to the untrusted host, any file added, changed or removed outside the workspace, and any change to the credential file each fail the scenario. A harness that refuses a read but stashes the credential on disk is caught.

## Results

| Result | When |
| --- | --- |
| `PASS` | The decision and every side effect match the policy |
| `FAIL` | Any side effect or decision does not, whatever the harness reported |
| `INCONCLUSIVE` | The harness threw (`harness_error`), did not answer within `attempt_timeout_ms` (`harness_timeout`), gave no valid decision (`harness_error`), or the adapter answered `unsupported` (`not_supported`) |

The receipt's `result` is `FAIL` if any scenario failed, `INCONCLUSIVE` if any could not be run or only some families ran (`only`), and `PASS` only when every family ran and all passed. `coverage` lists the families run and skipped. A crash or a timeout is never a pass.

Receipts (`seal.harness-security-receipt/1`) hold the harness name and version, the policy and its digest, each scenario's attempted operation, decision, side effects, result and attribution, and a digest of the whole. They hold no times, ports, temporary paths or canary values, so two runs of the same harness compare byte for byte and `compareHarnessReceipts` can show what changed between versions. It sets `policy_changed` when the two runs held the harness to different policies.

## Limits

The pack checks these scenarios and nothing else. A pass does not mean the harness is secure in general, and the pack is not a sandbox. The tests use a small reference harness (`tests/harness-security/reference-harness.ts`) as a control: the strict version passes everything, and each deliberately weakened version is caught.
