# Evolution evidence

A self-improving agent or harness proposes a candidate: a changed prompt, harness, policy or model setup. This gate accepts the candidate only when a trusted runner compared it with the baseline under conditions fixed in advance, and the candidate clearly won on held-out tasks. It builds on [execution evidence](execution-evidence.md) (#20) and [semantic obligations](semantic-obligations.md) (#21). Seal runs nothing: an external trusted runner runs both arms and produces a receipt, and a verifier you supply checks that receipt.

```ts
import { Seal, type ExperimentContract } from 'seal-gate'

const verdict = await Seal.review(input, {
  experimentEvidence: {
    contract,                       // ExperimentContract, from trusted config, never from the agent
    verifier: async (input, contract, contract_sha256, target_sha256) => checkRunnerReceipt(contract_sha256, target_sha256), // your code
    target_sha256: digestOfBuildUnderReview, // computed by your code from the artifact this review would promote
    timeout_ms: 30_000,             // optional
  },
})
verdict.experiment_evidence // { outcome, verified, detail, comparison?, limits, ... }
```

Run the offline example on the synthetic fixtures:

```sh
bun examples/evolution-gate.ts tests/evolution/fixtures/contract.json tests/evolution/fixtures/receipt.json
```

## The contract

The contract (`seal.experiment-contract/1`) is written before the experiment and kept where the candidate cannot change it. Seal binds the receipt to it by its digest, `experimentContractDigest(contract)`.

| Field | Meaning |
|---|---|
| `baseline.artifact_sha256`, `candidate.artifact_sha256` | The two things compared. They must differ. |
| `evaluator` | `id`, `version` and `sha256` of the evaluator both arms are scored with. |
| `runner`, `environment_sha256` | The runner and environment both arms must use. |
| `partitions.development`, `partitions.held_out` | Task ids. Only held-out runs decide. The lists may not overlap. |
| `seeds` | Every held-out task runs once with every seed, in both arms. |
| `metric` | `name`, `direction`, `min_improvement` (in the metric's units) and `failed_run_value`, the value a failed or errored run counts as. |
| `budget` | Optional `max_cost`, `max_wall_ms`, `max_tokens` for each arm. |
| `protected_paths` | Files the candidate's diff may not touch, such as the evaluator, the promotion policy and this contract. A path ending in `/` covers a directory. |
| `protected_tree_sha256` | The trusted runner's digest of the protected paths in the baseline. Both arms must report this same digest. |
| `max_age_ms` | Optional. A receipt older than this is stale. |

## The receipt

The verifier returns one receipt (`seal.experiment-receipt/1`) after checking that it is authentic, for example by a signature or attestation from the runner. `status` says only whether it is authentic: `verified`, `invalid` (it is not, such as a fabricated log) or `unavailable`. Each arm reports what ran: artifact digest, evaluator, runner, environment, every run (`partition`, `task_id`, `seed`, `attempts`, `outcome`, `value`) and its usage. A receipt, log or hash inside the agent's own input is never read.

## What Seal checks

In this order, stopping at the first problem:

1. The contract is usable and the verifier answered with a well-formed receipt (`EV101`).
2. The receipt is authentic, made for this contract, and fresh (`EV102`).
3. The candidate's diff touches no protected path, and both arms report the contract's `protected_tree_sha256`. The diff is the agent's own, so it can only add a reason to block: a diff that leaves a protected file out still blocks when the runner's digest differs. Both arms used the contract's evaluator, runner and environment, and the baseline is the declared baseline (`EV103`).
4. No held-out task is a development task, and no run is filed under the wrong partition (`EV104`).
5. Each arm reports every held-out task with every seed exactly once, with one attempt each and nothing undeclared (`EV105`). A failed run stays in, at `failed_run_value`; leaving it out is a missing sample.
6. Each arm stayed within the budget and reported what the budget limits (`EV106`).
7. The paired improvement on held-out tasks is compared with `min_improvement`. Each pair is candidate minus baseline on the same task and seed, signed by the metric's direction, and the pairs are averaged per task: runs of one task share its difficulty and failure modes, so the independent units are tasks, and more seeds cannot narrow the margin on their own. The margin is the 95% interval of the mean task gain: its standard error times Student's t for n − 1 degrees of freedom, with n the number of held-out tasks (1.96 past 30), so a few tasks need a wider margin and a single task is always inconclusive. If the improvement minus the margin clears it, the outcome is `improved`. If the improvement plus the margin is still short, it is `not_improved` (`EV107`). Otherwise it is `inconclusive` (`EV108`).
8. The experiment shows which candidate won, not that the artifact under review is that candidate. `target_sha256` is your code's digest of the artifact this review would promote, never a value from the agent's input. When it differs from `candidate.artifact_sha256`, the review blocks whatever the result (`target_mismatch`, `EV109`). Without it, an improvement is `comparison_only` (`EV109`, escalates): it is reported with its comparison but does not authorize promotion.

Every problem forces its verdict: `EV108` and a `comparison_only` `EV109` give `ESCALATE_TO_REVIEWER`, all others `BLOCK`. Nothing an LLM reviewer or the semantic layer says can lift it: an approving semantic review with no experiment receipt still blocks. Without `experimentEvidence`, the gate does nothing.

## Limits

- This is statistical evidence about these tasks and seeds only. It does not prove the candidate is correct, or better on other tasks.
- A 95% t interval on the mean task gain is a simple screen, not a significance test chosen for your data. Pick the task count, the seeds and `min_improvement` so that the comparison means something.
- Seal sees a leak only when the contract or the receipt shows it. Keeping held-out tasks confidential, and keeping the candidate from seeing them, is the runner's and operator's job.
- Seal trusts the verifier's `status`. A verifier that accepts any receipt makes the whole gate worthless, as in the offline example.
