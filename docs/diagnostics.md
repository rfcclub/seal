# Typed diagnostics

Every verdict carries `diagnostics`, a machine-readable account of why each finding fired and what kind of repair can resolve it. A harness can pick its next step from it without parsing evidence text. Diagnostics describe; they never decide. The verdict, the findings and their rule ids are computed exactly as before (#29).

```ts
const v = await Seal.review(input, { propertyEvidenceVerifier })
for (const d of v.diagnostics.items) {
  if (d.typed && d.repair_kind === 'RECOLLECT_EVIDENCE') { /* run the harness again under the same contract */ }
}
```

## The report

```ts
v.diagnostics = {
  schema_version: '1',          // DIAGNOSTICS_SCHEMA_VERSION
  compatibility: string,        // DIAGNOSTICS_COMPATIBILITY
  items: Array<SealDiagnostic | UnmappedDiagnostic>,
}
```

A typed diagnostic:

| Field | Meaning |
|---|---|
| `typed` | `true` |
| `code` | Stable code, such as `SEAL_PROPERTY_RUNS_INSUFFICIENT` |
| `rule_id` | The rule of the finding it explains, such as `PMUST-02` |
| `stage` | `INPUT`, `CONTRACT`, `EVIDENCE` or `POLICY` |
| `cause` | Why the check did not hold, from `DIAGNOSTIC_CAUSES` |
| `obligation_id` | The property, execution obligation or experiment it is about |
| `contract_sha256`, `target_sha256` | The contract and the artifact it is bound to, when known |
| `expected`, `observed` | Flat records of numbers, booleans and strings of at most 200 characters |
| `repair_kind` | The kind of repair, from `REPAIR_KINDS` |
| `required_verification` | The trusted check that must pass again: `PROPERTY_EXECUTION`, `MUTATION`, `EXECUTION`, `EXPERIMENT` or `REVIEW` |
| `blocking`, `required_verdict` | Copied from the finding |

Every finding Seal has no typed diagnosis for still appears, so nothing is hidden:

```ts
{ schema_version: '1', typed: false, code: 'SEAL_UNMAPPED_FINDING', rule_id: string | null, cause: 'UNKNOWN', finding_type: string, blocking: boolean, required_verdict? }
```

It has no repair fields. Today the Property (`PMUST-*`), execution evidence (`EX1xx`) and evolution evidence (`EV1xx`) findings are typed; other rules appear unmapped.

Items are sorted by rule id, obligation, observed values and code, so the same input and verifier results give the same report.

## Causes and repairs

A cause means the same thing in every evidence family. These are told apart on purpose, because each needs a different next step:

| Cause | Meaning | Usual repair |
|---|---|---|
| `NOT_RUN` | No receipt for the obligation, or a required test did not run | `RECOLLECT_EVIDENCE` |
| `ASSERTION_FAILED` | An authentic run failed on its own check (a property counterexample, a failing test) | `FIX_IMPLEMENTATION` |
| `BUILD_FAILED` | An authentic run failed to compile, by the receipt's own failure kind | `FIX_IMPLEMENTATION` |
| `EXECUTION_FAILED` | An authentic run failed and the receipt does not say why | `REQUEST_REVIEW` |
| `TIMEOUT`, `INFRASTRUCTURE_FAILURE` | The run broke for reasons outside the change | `RECOLLECT_EVIDENCE` |
| `INSUFFICIENT_RUNS` | Fewer runs or repetitions than the contract requires | `RECOLLECT_EVIDENCE` |
| `VERIFIER_MISSING`, `VERIFIER_UNAVAILABLE` | No trusted verifier, or it threw, timed out or could not check | `RESTORE_VERIFIER` |
| `MALFORMED` | A contract or a verifier answer Seal cannot read | `PROVIDE_CONTRACT` at the contract stage, otherwise `RESTORE_VERIFIER` |
| `NOT_AUTHENTIC` | The verifier rejected the receipt | `RECOLLECT_EVIDENCE` |
| `STALE` | The receipt is too old, or was produced for an older contract | `RECOLLECT_EVIDENCE` |
| `BINDING_MISMATCH` | The run was on another tree, tool, evaluator or environment | `RECOLLECT_EVIDENCE` |
| `MUTANT_SURVIVED`, `NO_MEANINGFUL_KILL` | The tests do not catch a seeded fault | `STRENGTHEN_TESTS` |
| `EQUIVALENCE_UNVERIFIED` | A mutant is claimed equivalent without a verified signature | `REQUEST_REVIEW` |
| `REGRESSION_NOT_SHOWN` | The regression test did not fail on the baseline by assertion | `STRENGTHEN_TESTS` |
| `PERFORMANCE_REGRESSION`, `NOT_IMPROVED`, `OVER_BUDGET`, `PROTECTED_CHANGE` | The change itself is worse, not better, too costly, or touches protected files | `FIX_IMPLEMENTATION` |
| `INCONCLUSIVE` | The comparison cannot decide either way | `RECOLLECT_EVIDENCE` |
| `MISSING` | A contract, sample set or target digest is absent | depends on what is absent, such as `PROVIDE_TARGET` |
| `TARGET_MISMATCH` | The artifact under review is not the one the evidence is about | `REQUEST_REVIEW` |

A cause comes only from what the trusted receipt states. A failed run whose receipt gives no failure kind for it, such as a failed fixed run of a regression test with no matching entry in `failures`, is `EXECUTION_FAILED`, not `ASSERTION_FAILED`. In execution diagnostics `target_sha256` is the source tree the obligation declares, never the one a receipt reports.

A repair kind is a category for the harness to act on, never a command. Running longer cannot resolve `ASSERTION_FAILED`; fixing code cannot resolve `VERIFIER_UNAVAILABLE`.

Example: a property contract requires 1000 runs and the verifier reports 200 completed.

```json
{
  "schema_version": "1", "typed": true, "code": "SEAL_PROPERTY_RUNS_INSUFFICIENT", "rule_id": "PMUST-02",
  "stage": "EVIDENCE", "cause": "INSUFFICIENT_RUNS", "obligation_id": "p-cap", "contract_sha256": "…",
  "expected": { "completed_runs_min": 1000 }, "observed": { "completed_runs": 200 },
  "repair_kind": "RECOLLECT_EVIDENCE", "required_verification": "PROPERTY_EXECUTION",
  "blocking": true, "required_verdict": "BLOCK"
}
```

## Trust

Only Seal's own policy code creates typed diagnostics. Each is recorded when it is made, and only those records count. So:

- Diagnostics, `verified` or `resolved` fields in the reviewed input are ignored.
- An extension's finding never carries a typed diagnostic, even when it claims `source: 'core'` or copies one out of an earlier verdict; it appears as `SEAL_UNMAPPED_FINDING`.
- Verifier text, such as a counterexample reference, is kept as a short string value. It never becomes a code, a cause or a repair kind.
- The findings in `blocking_issues`, `non_blocking_issues`, `deterministic_findings` and `llm_findings` do not carry diagnostics; the report is the one place they appear.
