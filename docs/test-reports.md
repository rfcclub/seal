# Test reports

Seal can read machine-readable test reports instead of guessing coverage from a plain-text log. It reads JUnit XML (including the export of Godot's GUT) and .NET `dotnet test` TRX, and binds acceptance criteria to the tests that ran by their ids.

```ts
import { Seal, attestTestReportsByDigest } from 'seal-gate'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'

const report = (path: string, format: 'junit' | 'trx') => {
  const content = readFileSync(path, 'utf8')
  // Record the hash where the tests ran, and pass it along with the file.
  return { format, content, sha256: createHash('sha256').update(content).digest('hex'), label: path }
}

const verdict = await Seal.review({
  artifact_type: 'code_diff',
  spec: '- SC-0001: the door opens when the room is cleared\n- SC-0003: saving then respawning restores the checkpoint\n',
  output: summary,
  evidence: {
    test_log: '', build_log: '', diff, references: [],
    test_reports: [report('gut/junit.xml', 'junit'), report('TestResults/game.trx', 'trx')],
  },
  risk_hint: null,
}, {
  // What the CI job that ran the tests recorded, read from that job, not from the evidence:
  // [{ format, sha256, revision, spec_sha256, run_id }] for each report it wrote.
  attestTestReport: attestTestReportsByDigest(ciRecords),
  // The revision under review, from your own checkout or CI context.
  reviewedRevision: headSha,
})
```

## Hashes and attestation

Each report carries the SHA-256 of its content. Seal reads a report only when the hash is there and matches. A report with no hash, a different hash, a document type declaration, malformed XML or an unknown format is refused whole and reported as `SV102`, a blocking finding, whether or not there is a spec.

That hash only shows the report arrived intact: whoever wrote the report can compute it too. So a report counts as coverage only when the calling application attests it, with the `attestTestReport` option of `Seal.review`, and integrity alone is not enough: the report must come from running the revision under review against the spec under review. Seal asks the attestor about each report with its format and digest, the `reviewedRevision` option and the SHA-256 of the spec. `attestTestReportsByDigest(list)` builds an attestor from the `{ format, sha256, revision, spec_sha256, run_id }` records the CI job that ran the tests wrote; format, digest, revision and spec must all match. Without `reviewedRevision`, no report counts as coverage. An attestor that throws or answers anything but `true` attests nothing.

- An attested report covers criteria as described below.
- A report that is readable but not attested covers nothing: its criteria fall back to the plain-text `test_log` checks, and the result's assumptions name the report.
- A failing test counts against the change in any readable report, attested or not.

## Ids

A criterion's ids are `SC-n`, `AC-n`, `REQ-n` or `CRITERION-n`. In test names and class names Seal also accepts an underscore or nothing between the letters and the number, with an underscore allowed around the id, so `test_sc_0001_door_opens`, `SC_0003_SaveThenRespawn` and `SC0003` all count as `SC-0001` or `SC-0003`. The number is kept as written: `SC-1` and `SC-0001` are different ids.

## What each report says

| In the report | Seal reads |
| --- | --- |
| JUnit `<testcase>` with no `<failure>`, `<error>` or `<skipped>` and no status, or GUT `status="pass"` | passed, with GUT's `assertions` count when present |
| JUnit `<failure>`, GUT `status="fail"` | failed |
| JUnit `<error>` | error |
| JUnit `<skipped>`, GUT `status="pending"` or `"risky"`, or any other status that does not say pass | skipped |
| TRX `outcome="Passed"` | passed (TRX counts no assertions) |
| TRX `outcome="Failed"` | failed |
| TRX `Error`, `Timeout`, `Aborted` | error |
| any other TRX outcome (`NotExecuted`, `Inconclusive`, ...) | skipped |

For each id, `bindScenarios` gives one status: `failed` if any test for it failed or errored in any report, `passed` if a test passed with at least one assertion (or in a report that counts none), `no_assertions` if it passed only with zero assertions, `not_run` if it was only skipped, and `missing` if no test names it.

## Findings

- Every id of a criterion `passed` in attested reports: the criterion is covered, with `match_type: 'test_report'`, and no `SV101`.
- Any id `failed` in any readable report: `SV103`, a blocking finding about the code. The criterion is not covered, and it gets no `SV101`: running more tests does not fix a failing one.
- Otherwise, if any id has a test in an attested report: `SV101`, which says which id passed with no assertions, was skipped, or has no test.
- No id has a test in an attested report: Seal falls back to the plain-text `test_log` checks, as before.

Reports are evidence of what ran, not proofs. Formal results go through [Formal verification evidence](formal-verification.md). gdp-wired reads no GDScript or C#, so Godot and C# state machines are listed as unsupported there; their tests come in through these reports.
