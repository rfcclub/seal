# API workflow evidence

Seal can gate a change to a business-critical REST workflow (an order moving through `NEW -> PAID -> SHIPPED | REFUNDED`, say) on two kinds of evidence, kept apart:

- **Model proof**: a state-machine prover shows the workflow model keeps its invariants (never ship before payment, never refund a shipped order). This is formal evidence of `evidence_kind: model_proof`, checked as in [Formal verification](formal-verification.md). It says nothing about the code.
- **API traces**: a runner drives a real build of the API through operation sequences and records what happened. A trace is evidence about one build, not a proof.

Seal never turns a model proof into an implementation proof, and never counts traces as a proof.

## Who does what

| Part | Owner |
| --- | --- |
| Writing the workflow model and its contracts | Orca (or another runner) |
| Generating operation sequences, running them, resetting the environment, shrinking a failure | Orca (or another runner) |
| Checking traces against the policy's model, coverage, staleness, profiles, the CI receipt | Seal |

Seal has no HTTP client, crawler or test generator. It reads what the runner recorded.

## Trace format (`seal.api-trace/1`)

```json
{
  "schema": "seal.api-trace/1",
  "trace_id": "refund-after-ship",
  "workflow_id": "order",
  "model_sha256": "<workflowModelDigest(model)>",
  "target": { "revision": "abc123", "sha256": "<hash of the API build>", "framework": "spring-boot" },
  "environment": { "reset": "POST /reset before the run", "isolated": true, "seed": 7, "external_dependencies": [] },
  "recorded_at": "2026-12-11T10:00:00Z",
  "steps": [
    {
      "operation": "refund",
      "identity": { "subject": "support", "roles": ["support"] },
      "request": { "method": "POST", "path": "/orders/1/refund" },
      "response": { "status": 200 },
      "expected_state": "SHIPPED",
      "observed_state": "REFUNDED",
      "side_effects": [{ "name": "refunds issued", "expected": 0, "observed": 1 }]
    }
  ],
  "replay_command": "bun tests/workflow/orders-runner.ts --bug create:customer pay:customer ship:warehouse refund:support",
  "minimized": true
}
```

- `environment.isolated` must be true: a trace from a shared environment may not replay, so Seal rejects it. List anything the run depended on outside the API (a payment sandbox, a mail catcher) in `external_dependencies`, and say in `reset` how the store was emptied.
- `expected_state` is what the runner's model thought. Seal recomputes the expected state from the policy's model and rejects a trace whose runner disagrees, so a runner with a wrong model cannot make a bug pass.
- `seed`, `replay_command` and `minimized` are carried into the report so a failure can be replayed.

## How a trace is judged

Seal walks the trace from the creating operation, using the policy's model:

- An allowed transition must get a 2xx response, end in the model's next state, and match every side effect.
- A forbidden attempt (wrong state, or a caller without the role) must get a 4xx, and the state must not move. A 2xx or a 5xx is a failure.
- Judging stops at the first failing step, and every problem at that step is reported with the step number and the replay command.

## Who vouches for a trace

A trace is written by the runner, so what it says about itself (that it ran isolated, when it was recorded, what the API answered) is a claim. Coverage only counts from a trace the host recorded itself. The host passes `verifyTrace`, which gets a binding of the trace id, `sha256Json` of the exact trace, the workflow id and the policy's model and target digests, and returns its record of that run: the trace digest it recorded, whether it ran the trace isolated, when, and which runner. `traceVerifierFromAttestations(records)` builds one from a list of such records.

- No record, a record for another build or model, or a verifier that throws or answers off the shape: the trace is listed under `unattested` and counts no coverage.
- A record of different bytes: the same, with the reason that the host recorded different contents.
- With a record, the host's `isolated` and `recorded_at` decide isolation and age, not the trace's own fields.
- A failing step blocks whether or not the trace is attested. A failure is adverse evidence, so dropping it would let a bad build through.

## Policy

```ts
evaluateApiWorkflow({ traces, formal_evidence }, {
  profile: 'integration_trace_required',   // or 'model_proof_required', 'both_required'
  model,                                   // the workflow model Seal judges against
  target_sha256,                           // the build under review
  required_transitions,                    // default: every transition of the model
  required_forbidden: [{ operation: 'refund', from: 'SHIPPED' }, { operation: 'ship', from: 'PAID', role: 'customer' }],
  max_trace_age_ms: 7 * 24 * 3600 * 1000,
  on_missing_coverage: 'escalate',         // or 'block'
  formal,                                  // a FormalPolicy whose requirements are all model_proof, model_sha256: workflowModelDigest(model)
}, new Date(), { verifyChecker, verifyTrace }) // the trusted checker verifier, and the host's record of the runs
```

| Situation | Verdict |
| --- | --- |
| Any trace that passes the structural checks fails, attested or not | `BLOCK`, whatever the profile |
| A required model proof is not `PASS` | that verdict (`ESCALATE_TO_REVIEWER` or `BLOCK`) |
| Required traces missing, or required coverage missing | `ESCALATE_TO_REVIEWER`, or `BLOCK` with `on_missing_coverage: 'block'` |
| A trace was rejected (malformed, duplicate id, other workflow, not isolated, model disagreement) | at least `ESCALATE_TO_REVIEWER` |
| A trace the host has no record of, or a record of other bytes | at least `ESCALATE_TO_REVIEWER`; it counts no coverage |
| Everything required is there and passes | `PASS` |

Stale traces (another build, another model version, older than `max_trace_age_ms`) are listed and not counted. Coverage is a count of what was exercised; it does not mean the workflow is fully verified.

A `formal` policy that asks for `source_proof` is refused: a workflow model proof is a model proof. Its `model_sha256` must be `workflowModelDigest` of the policy's own `model`, or the policy is refused, so under `both_required` the proof and the traces are about the same model. A model proof counts only when the `verifyChecker` passed as the fourth argument confirms its checker; without one it reads `CHECKER_UNVERIFIED` and the model proof is not `PASS`.

## CI receipt

`formatApiWorkflowReceipt(report)` prints Markdown for a check or PR comment: the verdict, the model proof and its properties, the traces accepted, stale and rejected, transitions and refusals covered and missing, each failure with its replay command, and artifact hashes.

## Fixtures

`tests/workflow` holds a small order API (`fixtures/orders/OrderApi.java`, the JDK's own HTTP server, no dependencies) and a runner (`orders-runner.ts`) standing in for Orca. Started with `-Dorders.bug=refund-after-ship`, the API lets support refund a shipped order. The tests show the correct build passing with full coverage, and the buggy build blocked with the sequence shrunk to `create -> pay -> ship -> refund`. The live tests are skipped when `javac` or `java` is missing.

The fixture is not a Spring Boot or ASP.NET Core app; the trace format does not depend on the framework, and a fixture for one of those can follow.
