# Evidence assurance

Every code review verdict carries `assurance`, which says what the verdict rests on: for each check, whether it ran, how, who vouches for the result and how strong that is. A `PASS` on logs the producer pasted reads differently from a `PASS` on trusted execution receipts (#22).

The report is additive. It never changes `verdict`, `trust_score`, the findings or whether the LLM reviewer runs. It reads what the checks found and reports it.

```ts
const v = await Seal.review(input, { executionEvidence, reviewedRevision: 'a1b2c3d' })
if (v.verdict === 'PASS' && v.assurance.mandatory_satisfied !== true) {
  // The rules found nothing, but nothing trusted shows the mandatory checks passed.
}
```

## The report

```ts
v.assurance = {
  schema_version: '1',                       // ASSURANCE_SCHEMA_VERSION
  policy: { id: 'seal.review-gate', version }, // the Seal version that judged it
  target_revision: string | null,            // options.reviewedRevision, from trusted code
  entries: AssuranceEntry[],
  coverage: { inventory, mandatory, optional, families },
  mandatory_satisfied: true | false | null,
  score_note: string,                        // trust_score is a heuristic, not a probability
  limitations: string[],
}
```

Each entry:

| Field | Values |
|---|---|
| `check` | A stable name: `semantic-review`, `log:test_log`, `property:<id>`, `execution:<id>`, `experiment:<id>`, `semantic:<obligation_id>`, `semantic-findings`, `spec:<criterion>` |
| `family` | `PROPERTY`, `EXECUTION`, `EXPERIMENT`, `SEMANTIC_OBLIGATION`, `SEMANTIC_PROPOSAL`, `SPEC_CRITERION`, `LOG`, `LLM_REVIEW` |
| `mandatory` | `true` (the policy requires it), `false` (optional) or `null` (not part of the inventory) |
| `status` | `RAN`, `NOT_RUN`, `SKIPPED`, `UNAVAILABLE`, `UNRESOLVED` |
| `method` | `HEURISTIC`, `EXECUTION`, `HUMAN`, `LLM_ADVISORY` |
| `assurance` | `VERIFIED` (a trusted verifier or named human checked it against the current contract), `OBSERVED` (real evidence that does not hold here: stale, or bound to something else), `CLAIMED` (only someone's word: a log, a model, a receipt that failed its check), `NONE` |
| `outcome` | `PASS`, `FAIL`, `UNKNOWN` |
| `authority` | `TRUSTED_VERIFIER`, `ATTESTOR`, `HUMAN`, `PRODUCER`, `MODEL`, or `null` when nothing ran |
| `inventory_source` | On counted checks: `TRUSTED_CALLER` (the caller's own contract or approvals) or `REVIEWED_INPUT` (Property contracts in `input.context`) |
| `contract_sha256`, `target_sha256`, `criterion_id`, `fresh` | When the check has them |

An authentic failing run is `VERIFIED` with outcome `FAIL`. It is strong evidence, of a failure.

## What maps to what

| Source | Mapping |
|---|---|
| LLM reviewer | `RAN` is `CLAIMED`, `LLM_ADVISORY`, outcome always `UNKNOWN`: a model never establishes semantic correctness. Otherwise `NOT_RUN`, `SKIPPED` (auto mode) or `UNAVAILABLE` |
| `test_log`, `build_log` | `CLAIMED`, `HEURISTIC`, authority `PRODUCER`, in strict execution mode too. An empty log is `NOT_RUN` |
| Property contracts | Verified pass, verified fail (too few runs, a failed sample, surviving mutants), stale is `OBSERVED`, a rejected receipt is `CLAIMED`, no verifier is `NOT_RUN`. SHOULD and MAY contracts are `SKIPPED` and count as optional |
| Execution obligations | `satisfied` passes; `failed`, `regression_invalid`, `benchmark_regression` fail; `benchmark_inconclusive` is unknown; `stale` and `mismatch` are `OBSERVED`; `invalid` is `CLAIMED`; `missing` is `NOT_RUN` |
| Experiment | `improved` passes; `not_improved`, `protected_change`, `leak`, `over_budget`, `target_mismatch` fail; `inconclusive` and `comparison_only` are unknown; binding and sample problems are `OBSERVED`; `invalid` is `CLAIMED` |
| Semantic candidates | An approved obligation is mandatory: cleared passes, a reproduced violation fails, open is `UNRESOLVED`. An unapproved proposal is a `SEMANTIC_PROPOSAL`, listed but never counted |
| Spec criteria | A level-1 match from an attested test report is `VERIFIED` (authority `ATTESTOR`). At level 0, a failed scenario is an `OBSERVED` failure, a test with no assertions is `OBSERVED` with outcome `UNKNOWN`, and a skipped or unmapped one is `NOT_RUN`. A log or keyword match is `CLAIMED`. Listed, not counted |

## Coverage

Only `PROPERTY`, `EXECUTION`, `EXPERIMENT` and `SEMANTIC_OBLIGATION` are counted, because only they have a declared list of checks. `coverage.inventory` is `KNOWN` when at least one of them is present and each has a complete list. Then `mandatory` and `optional` give `{ total, verified_pass, failed, unresolved }`.

When nothing declared a list, or a list is known to be incomplete (the spec declares mandatory Properties the contracts do not cover, the execution contract could not be used, or the semantic reviewer gave no completed review, so nobody knows which obligations it would have raised), `inventory` is `UNKNOWN` and the counts are `null`. Seal never reports a vacuous 100%.

`mandatory_satisfied` is `true` only when the inventory is known, has at least one mandatory check, and every mandatory check is a verified pass. It is `false` when a mandatory check is not, or a mandatory list is known to be incomplete, including a semantic review that `policy.require_review` requires and that did not complete. The reviewer's answer never counts as a pass either way. It is `null` when there is nothing to judge.

Plan reviews run no evidence checks, so their report has no entries and an unknown inventory.

## CLI

The verdict box adds one line, such as:

```
Assurance: mandatory 4/5 verified · L2 not run · 2 logs claimed only
Assurance: no mandatory inventory · L2 not run
```

`--json` prints the whole report.

## Limits

A verified check shows that a trusted verifier accepted the evidence for one contract. It proves no more than the check covers. Coverage counts only what the caller or the input declared, so a check nobody declared is invisible here. `trust_score` stays a heuristic summary of rule findings and evidence fields, not a probability that the change is correct.
