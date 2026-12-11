# Execution evidence

By default Seal reads `test_log` and `build_log` as text. It cannot tell a real run from a pasted one, and a log with no failure words even adds to the score. That is **heuristic mode**, and the verdict says so:

```json
"execution_evidence": { "mode": "heuristic", "verified": false, "note": "test_log and build_log were read as text; nothing shows they came from a real run" }
```

**Strict mode** lets your own trusted code say which runs a change needs and check their receipts. Seal still runs nothing and checks no signature. It checks that what your verifier returns is bound to the expected run and target, and applies the policy.

```ts
const verdict = await Seal.review(input, {
  executionEvidence: {
    contract,                                   // the obligations: trusted policy, never from input
    verifier: async (input, contract, contract_sha256) => reviews,
    timeout_ms: 30_000,                         // silence after this counts as unavailable
  },
})
```

Neither the contract nor the verifier can come from `SealInput`. A `verified` flag, a review or a log the agent puts in the input is ignored in strict mode, and in strict mode the logs earn no score bonus.

## Contract (`seal.execution-contract/1`)

```json
{
  "schema": "seal.execution-contract/1",
  "contract_id": "change-1842",
  "max_age_ms": 86400000,
  "obligations": [
    {
      "id": "unit", "kind": "UNIT_TEST", "mandatory": true, "criterion_id": "SC-0001",
      "binding": {
        "source_sha256": "<source tree, dirty changes included>",
        "tests_sha256": "<test files>", "config_sha256": "<project config>",
        "tool": { "name": "bun test", "version": "1.4.4" },
        "parameters_sha256": "<flags and seed>", "environment_sha256": "<runner image>"
      },
      "tests": ["parser > rejects trailing comma"]
    }
  ]
}
```

- `kind` is `BUILD`, `UNIT_TEST`, `REGRESSION`, `STATIC_ANALYSIS` or `BENCHMARK`.
- Every binding field the obligation sets must match the receipt exactly. Leave out a field you do not want checked.
- `REGRESSION` adds `regression: { test_id, baseline_revision, baseline_source_sha256, fixed_revision }`. A revision name is a label. Each run in the receipt carries its own binding: the baseline run must be on `baseline_source_sha256` and the fixed run on `binding.source_sha256`. Both runs must name their test content (`tests_sha256`), and the test, config, parameter and environment digests and the tool must be the same in both runs and match the obligation where it sets them. Only the source tree may differ.
- `BENCHMARK` adds `benchmark: { metric, workload_sha256, baseline_source_sha256, direction, threshold_pct, min_repetitions, max_rel_stddev_pct }`. The baseline samples must come from `baseline_source_sha256` and the candidate samples from `binding.source_sha256`. Seal treats the two sample sets as independent and takes Welch's 95% t interval for the difference of the means, in percent of the baseline mean. It passes only when the interval's worse end is within `threshold_pct`, blocks only when its better end is past it, and escalates when the interval straddles it.
- `max_age_ms` on an obligation overrides the contract's.

`executionContractDigest(contract)` is the digest the verifier must echo, so a review checked against another contract is refused.

## What the verifier returns

One review per obligation:

```ts
{
  schema: 'seal.execution-evidence/1',
  obligation_id: 'unit',
  contract_sha256,                         // executionContractDigest(contract)
  status: 'verified' | 'invalid' | 'unavailable',   // is the receipt authentic and from this run?
  binding: { ... },                        // what the receipt says was run
  executed_at: '2026-12-11T11:00:00Z',
  outcome: 'success' | 'failure',          // did the run pass? separate from status
  failures: [{ test_id, kind: 'assertion' | 'compilation' | 'timeout' | 'infrastructure' | 'other' }],
  scope: { tests: [...] },                 // the tests that actually ran
  artifacts: [{ ref, sha256 }],
  reproducibility: { command, seed },
  regression: { test_id, baseline: { revision, binding, outcome, failure_kind }, fixed: { revision, binding, outcome } },
  benchmark: { metric, workload_sha256, baseline_source_sha256, candidate_source_sha256, baseline: number[], candidate: number[] },
}
```

`status` is about authenticity and `outcome` about success, so an authentic failed run can never satisfy a passing-test obligation.

## How each obligation is judged

| Outcome | Rule | When |
| --- | --- | --- |
| `missing`, `unavailable` | `EX101` | No verifier, the verifier threw, timed out or returned no list; no review, or two, for the obligation; an unknown schema or a malformed review, including one that reports `outcome: success` with failures; `status: unavailable` |
| `invalid`, `mismatch`, `stale` | `EX102` | `status: invalid`; another contract digest; another source, test, config, parameter or environment digest or tool version; benchmark samples from another baseline or candidate tree; older than `max_age_ms`, or dated in the future |
| `failed` | `EX103` | `outcome: failure`; a declared test is not in `scope.tests`; a regression test still fails on the fixed revision |
| `regression_invalid` | `EX104` | Another test ran; another baseline or fixed revision; a run without its own binding; a baseline run on another tree than `baseline_source_sha256`, or a fixed run not on the tree under review; runs that do not name their test content, or whose test, config, parameter or environment digest or tool differs between them or from the obligation; the test passed on the baseline; the baseline failed by compilation, timeout, infrastructure or anything but an assertion |
| `benchmark_regression` | `EX105` | Even the better end of the 95% interval is worse than `threshold_pct` |
| `benchmark_inconclusive` | `EX106` | Too few repetitions, relative standard deviation above `max_rel_stddev_pct`, another metric or workload, or a 95% interval that straddles `threshold_pct`, including a small average change whose interval reaches past it |

For a mandatory obligation every problem forces `BLOCK`, whatever the trust score or an LLM reviewer says, except `EX106`, which forces `ESCALATE_TO_REVIEWER`: a noisy benchmark is not a pass and not a proven regression. An optional obligation's problems are LOW findings and do not change the verdict.

A review satisfies only the obligation it names. Reviews for obligations the contract does not list are reported in `ignored_reviews` and satisfy nothing.

The verdict carries the report:

```json
"execution_evidence": {
  "mode": "strict", "verified": true,
  "contract_id": "change-1842", "contract_sha256": "…",
  "obligations": [{ "id": "unit", "kind": "UNIT_TEST", "mandatory": true, "criterion_id": "SC-0001", "outcome": "satisfied", "detail": "authentic, fresh and bound to this change", "artifacts": [...], "reproducibility": { "command": "bun test tests/parser", "seed": 42 } }],
  "ignored_reviews": []
}
```

`verified` is true only when every mandatory obligation is satisfied. It means the runs your verifier vouched for passed. It does not mean the code is correct.

## Who does what

| Part | Owner |
| --- | --- |
| Running builds, tests and benchmarks; isolation; receipts, signatures and trust roots | Orca or CI, inside your verifier |
| The obligations, the digests they bind to, the verdict | Seal, from the contract you pass |

`tests/execution-evidence/fixtures/orca-handoff.json` is a hand-written example of what crosses that boundary. Test reports ([Test reports](test-reports.md)), formal proofs ([Formal verification](formal-verification.md)) and API traces ([API workflow evidence](api-workflow.md)) keep their own formats; this contract is for ordinary runs.

## Threat model

The agent can edit source, logs, tests, project config and anything in the input. It cannot edit the contract, the verifier or its keys. So Seal refuses a receipt that the verifier vouches for but that belongs to another commit, another test digest, another contract, another tool version or an older run, and it gives the verifier a frozen copy of the input and contract. A signature alone does not show the right thing ran; that check is your verifier's job.

## From the CLI

The CLI cannot pass a contract or a verifier, so it always runs in heuristic mode.
