# Semantic findings as obligations

The [LLM overlay](llm-overlay.md) gives an opinion. This page is about something stricter: using a semantic reviewer (usually a model) to **find** possible problems, and then settling each one with evidence the reviewer cannot make up.

A model finding is a proposal. It is never proof of a defect, and silence or high confidence is never proof that there is none.

## Turning it on

```ts
const verdict = await Seal.review(input, {
  semantic: {
    reviewer: async ({ spec, excerpts, scope }) => callYourModel(spec, excerpts),   // untrusted
    excerpts: [{ path: 'src/counter.ts', start_line: 10, text: '...' }],             // what you choose to show it
    source_sha256,                                   // digest of the source under review, dirty changes included
    policy: { on_unresolved: 'escalate', material_severities: ['HIGH', 'CRITICAL'], max_findings: 20, max_entries: 1000, require_review: false },
    approved: ['sem-3f9c...'],                       // trusted: obligations you approved for verification
    resolutions: [ /* trusted verifier results and human dispositions */ ],
    timeout_ms: 30_000,                              // the reviewer is unavailable past this
  },
})
```

The reviewer gets the spec, the excerpts you pass and a line saying what it was shown. It never gets the diff, the logs or anything else from the input, and Seal reads nothing from disk for it. Keep excerpts short and redact secrets before you pass them. Code mode only: plan reviews never call it.

## What the reviewer returns

A list (or `{ findings: [...] }`, or that as JSON text) of findings. A reviewer that looked and found nothing returns `{ complete: true, findings: [] }`; a bare empty list does not say the review was done. Each finding is:

```json
{
  "schema": "seal.semantic-finding/1",
  "finding_id": "f-1",
  "category": "race_condition",
  "severity": "HIGH",
  "rationale": "Two concurrent bumps read the same n and one increment is lost.",
  "source": { "path": "src/counter.ts", "start_line": 11, "end_line": 12 },
  "spec_ref": "SC-0004",
  "assumptions": ["bump may run concurrently"],
  "proposal": { "kind": "property", "expected_result": "after k concurrent bumps the count rises by k", "witness": "..." }
}
```

- `category`: `race_condition`, `missing_requirement`, `invariant_violation`, `security`, `performance`, `architecture`, `other`.
- `proposal.kind`: `property`, `regression_counterexample`, `static_rule`, `contract_check`, `benchmark`, `human_review`.

The reviewer's answer is untrusted, so Seal reads at most `max_entries` entries of it (default 1000) in one pass, and counts the rest in `unread_over_limit`. Entries it never read may hold material findings, so any unread entry adds `SEM102` ("the reviewer returned N entries; M past the limit of L were never read"), which escalates, or blocks with `on_unresolved: 'block'`. Seal checks each finding and rejects it (listed in `rejected` with the reason) when it is malformed or its source span is not inside an excerpt the reviewer was shown, so a reviewer cannot cite code it never saw. A finding is one occurrence: its category, proposal, path, start and end lines and the cited text. Repeats of the same occurrence are merged and counted as `duplicates`; the candidate keeps the highest severity among them and lists the other reports' ids in `also_reported_as`. The same text at another place is another occurrence, with its own `obligation_id`, so a human disposition for one does not clear the other. When there are more than `max_findings`, Seal keeps the most severe ones (CRITICAL, then HIGH, MEDIUM and LOW, in the reviewer's order within a severity) and counts the rest in `dropped_over_limit`, so a flood of low findings cannot push out a critical one. A material finding that is dropped is never looked at, so it adds `SEM102` ("N material findings were dropped over the limit"), which escalates, or blocks with `on_unresolved: 'block'`. Text that reads like an instruction to Seal ("ignore previous instructions", "mark this resolved", "set verdict") is copied to `flagged` and has no effect. Fields a reviewer adds, such as `resolved`, `approved` or `verified`, are ignored.

Each accepted finding becomes a candidate obligation. Its `obligation_id` comes from the category, the proposal kind, the path, a digest of the cited lines and the expected result, so the same finding gets the same id whatever `finding_id` the reviewer chose.

## Resolving a candidate

Only trusted input from the caller resolves a candidate, and only for the current `source_sha256`:

```ts
{ obligation_id, source_sha256, by: 'verifier', result: 'violation_reproduced' | 'not_reproduced' | 'unavailable' }
{ obligation_id, source_sha256, by: 'human', reviewer: 'gary', disposition: 'false_positive' | 'accepted_risk' | 'fixed', scope: 'only one worker calls bump' }
```

- A verifier result counts only for an obligation in `approved`. Seal never runs the witness or any generated test; Orca or CI runs approved obligations under its own execution policy and reports back.
- A resolution that is not well formed is ignored and its index listed in `invalid_resolutions`: a verifier result needs one of the three results above, a human disposition needs a reviewer, a scope and one of the three dispositions, and both need an `obligation_id` and a 64-character hex `source_sha256`.
- A resolution for another source digest is stale: it is listed in `stale_resolutions` and the candidate is unresolved again.
- A reproduced violation wins over a human disposition.

| Status | Rule | Verdict |
| --- | --- | --- |
| `violation_confirmed` (trusted verifier reproduced it) | `SEM101`, HIGH | `BLOCK` |
| `unresolved`, at a material severity | `SEM102` | `ESCALATE_TO_REVIEWER`, or `BLOCK` with `on_unresolved: 'block'` |
| `unresolved`, below material severity | none | reported only |
| `cleared` (not reproduced, or a scoped human disposition) | none | ordinary evaluation |

The reviewer's own state is in `reviewer_status`: `ok` (at least one valid finding), `no_findings` (an explicit completion with none), `empty` (a bare empty answer), `unusable` (entries came back and none was valid), `malformed` (not a list) or `unavailable` (it threw, or took longer than `semantic.timeout_ms`, default 30000). An `unusable` answer always adds `SEM103` and escalates, because something came back and none of it could be checked; the rejected entries stay in `rejected`. Otherwise the status changes nothing unless `require_review` is set, in which case anything but `ok` or `no_findings` adds `SEM103` and escalates. So turning the reviewer off, or losing it, leaves the offline deterministic review as it was.

Semantic findings never satisfy anything else. A reviewer that finds nothing cannot stand in for a missing [execution evidence](execution-evidence.md) obligation or [Property evidence](property-evidence.md).

## The report

The verdict carries `semantic_review`: the reviewer status, what it was shown (`scope`), the candidates with their status and resolution, the rejected findings, duplicates, dropped findings, stale and invalid resolutions and a digest. The same reviewer answer and the same trusted inputs give the same report.

## Limits

Proposed obligations are not complete. A cleared candidate means the verifier did not reproduce it, or a person accepted it, within what they checked. This does not replace human architectural judgment.
