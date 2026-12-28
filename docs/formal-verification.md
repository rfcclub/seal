# Formal verification evidence

Seal does not prove anything itself. It reads evidence from provers you already run, and decides whether a formal-proof requirement is met. The decision is deterministic and never depends on a model.

```ts
import { checkerVerifierFromAttestations, evaluateFormalEvidence, formatFormalSummary, replayVerifierFromAttestations } from 'seal-gate'

const report = evaluateFormalEvidence(evidence, {
  required: [{ property_id: 'withdraw-never-negative', contract_id: 'account-withdraw', contract_sha256: '…', requires: 'source_proof' }],
  source_sha256: '…',   // the code under review now
  model_sha256: '…',    // optional: the model under review, if model proofs are accepted
}, {
  verifyChecker: checkerVerifierFromAttestations(checks),    // written by a checker step CI runs itself
  verifyReplay: replayVerifierFromAttestations(replays),     // written by a replay step CI runs itself
})
console.log(formatFormalSummary(report))
```

From the command line:

```
seal formal evidence.json [more.json …] --policy formal-policy.json [--checker-attestations checks.json] [--replay-attestations replays.json] [--json]
```

It exits 0 when every required property is proven, 1 when one is not, and 2 when the policy or evidence cannot be read.

## The evidence

Each piece of evidence is one prover run, schema `seal.formal-evidence/1`:

| Field | What it holds |
|---|---|
| `evidence_kind` | `source_proof` (the code), `model_proof` (a model of it) or `api_test` (behavior, not proof) |
| `contract` | `id` and `sha256` of the contract or spec |
| `target` | `revision` and `sha256` of the code, or of the model for a model proof |
| `prover` | `name`, `version`, `configuration_sha256` |
| `invocation` | `command`, `args`, optional `timeout_ms` |
| `assumptions` | what the result depends on: overflow, library models, bounds, ignored features |
| `scope` | `properties` checked, optional `files` and `excluded` |
| `results` | per property: `status`, and `checker` or `counterexample` where the status needs one |
| `reproducibility` | `replay_command`, `environment_sha256`, `seed`, `artifacts` |
| `trust_boundary` | required for a model proof: `implementation_gap`, what separates the model from the code |

Evidence that does not match the schema is refused whole, listed under `rejected_evidence`, and blocks the gate: an input Seal cannot read is never outweighed by the proofs it can. Fixtures for every status and kind are in `tests/formal/fixtures/`.

## Statuses and verdicts

| Status | Counts as | Report verdict |
|---|---|---|
| `PROVEN_CHECKED` with the same contract hash and source (or model) hash, whose `checker` a trusted verifier confirms | proven | `PASS` when every required property is proven |
| `PROVEN_CHECKED` that passes the hash checks but that no trusted verifier confirmed (`CHECKER_UNVERIFIED`) | not proven | `ESCALATE_TO_REVIEWER` |
| `COUNTEREXAMPLE_CONFIRMED` with its artifact and `replayed: true`, that a trusted replay confirms | refuted | `BLOCK` |
| `COUNTEREXAMPLE_CONFIRMED` that passes those checks but that no trusted replay confirmed (`REPLAY_UNVERIFIED`) | not proven | `ESCALATE_TO_REVIEWER`, even beside a proof from another run |
| `PROVEN_CHECKED` or `COUNTEREXAMPLE_CONFIRMED` that fails any of those checks, a proof whose verifier names another checker than the evidence claims, or `INVALID_EVIDENCE` | invalid | `BLOCK` |
| evidence refused by the schema | rejected | `BLOCK` |
| `UNKNOWN`, `TIMEOUT`, `UNSUPPORTED`, `TOOL_ERROR` | not proven | `ESCALATE_TO_REVIEWER` |
| no evidence (`MISSING`) | not proven | `ESCALATE_TO_REVIEWER` |

There is no silent pass: a missing prover, an unknown result or a timeout never counts as proof, and is not a failure either.

When several runs cover one property, a refutation wins, then invalid evidence, then an unconfirmed counterexample, then a proof. A policy must require at least one property; one that requires nothing is refused rather than passing anything. A proof never hides another run's invalid evidence.

## Who confirms the checker

The `checker` block in the evidence is a claim the run makes about itself, so it never makes a proof count by itself. `evaluateFormalEvidence(evidence, policy, { verifyChecker })` asks a host adapter about each claimed proof that already matches the policy. The adapter gets a `CheckerBinding`: the property, the policy's contract and target hashes, the evidence kind, the prover, the certificate hash, the claimed checker and the digest of the evidence. It returns the checker it confirms, or `null`.

- No verifier, a `null` answer, a throw or a malformed answer: the proof reads `CHECKER_UNVERIFIED` and is not proven.
- A confirmed checker other than the one the evidence claims: the evidence is invalid.

`checkerVerifierFromAttestations(list)` builds a verifier from the records of a checker step that CI runs itself. Each record names `property_id`, `contract_sha256`, `target_sha256`, `evidence_sha256`, `certificate_sha256` and `checker { name, version }`, and a proof is confirmed only when the property and all four hashes match. `evidence_sha256` is the canonical digest of the evidence document (the same digest the report lists under `evidence_sha256`), so a record covers the exact prover, configuration, assumptions and evidence kind the checker step saw, not only the certificate. On the command line, pass that file with `--checker-attestations <file>`; without it, no proof counts.

## Who confirms a counterexample

`replayed: true` in the evidence is the producer's report. `evaluateFormalEvidence` asks `verifyReplay` about each reported counterexample that already matches the policy, with a `ReplayBinding`: the property, the policy's contract and target hashes, the evidence kind, the artifact and its hash, and the evidence digest. It answers `{ replayed: true }` or `null`. A confirmed counterexample is a refutation and blocks. One that no trusted replay confirmed reads `REPLAY_UNVERIFIED`: it is not called a refutation, but it still stops a pass. `replayVerifierFromAttestations(list)` builds the verifier from records naming `property_id`, `contract_sha256`, `target_sha256`, `evidence_sha256`, `counterexample_sha256` and `replayed: true`; the command line takes them with `--replay-attestations <file>`.

## Model, source and tests

- A model proof proves the model. It satisfies a requirement only when that requirement says `requires: 'model_proof'`, and the report keeps its `implementation_gap`. It never stands in for a `source_proof`.
- An API test is listed under `tested_only` and never counts as proof, whatever status it reports.

## The report

`evaluateFormalEvidence` returns `verdict`, one entry per required property (outcome, status, evidence kind, prover, assumptions and reasons), `rejected_evidence`, `tested_only`, the `artifacts` to keep for replay (counterexamples included), and `policy_sha256`, `evidence_sha256` and `report_sha256`. The same evidence and policy always give the same report hash.

`formatFormalSummary` prints the same for a CI log: what was proven and for which revision, under which assumptions, what was only tested, and what was rejected.

## Running a verifier

Seal can also produce the evidence by running an external verifier through an adapter. Adapters are untrusted evidence producers: whatever they report still goes through `evaluateFormalEvidence`, so a proof only counts when its hashes match the policy and a trusted verifier confirms its checker (see [Who confirms the checker](#who-confirms-the-checker)), and a counterexample is a refutation only when a trusted replay confirms it.

```ts
import { checkerVerifierFromAttestations, evaluateFormalEvidence, gdpWiredAdapter, runVerifier, targetDigest } from 'seal-gate'

const job = {
  contract: { id: 'counter', sha256: contractSha },
  target: { revision: commit, language: 'java', files: [{ path: 'src/Counter.java', sha256: fileSha }] },
  properties: ['used never passes the cap'],
  limits: { timeout_ms: 120_000 },
}
// sandboxedIO: the host's own executor, which isolates the tool's filesystem and network (see below).
const run = await runVerifier(gdpWiredAdapter({ version: '0.66.0', bin: 'npx', binArgs: ['gdp-wired'] }), job, sandboxedIO)
if (run.status === 'ran') {
  const report = evaluateFormalEvidence([run.evidence], {
    required: [{ property_id: 'used never passes the cap', contract_id: 'counter', contract_sha256: contractSha, requires: 'model_proof' }],
    source_sha256: treeSha,
    model_sha256: targetDigest(job.target.files),
  }, { verifyChecker: checkerVerifierFromAttestations(attestations) })
}
```

`runVerifier` checks the job, asks the adapter whether its tool is installed, runs it under one bound for the whole job, and bundles the result as `seal.formal-evidence/1`.

The bound is enforced by `runVerifier`, not by the adapter. Discovery and verification share one deadline; an adapter that has not answered by then is abandoned and every property it left is `TIMEOUT`. Every tool call is capped at the time left and refused once none is left, and when the job ends, for any reason, every tool it started is stopped. `nodeVerifierIO` starts each tool in its own process group without a shell, caps what it reads back, and kills the whole group at the deadline, on abort and when the tool exits.

Containment is the host's to give. A `VerifierIO` declares its `containment`; `runVerifier` refuses to run a producer unless it declares an isolated filesystem and no network, or the caller passes `{ allow_uncontained: true }`. Then every result carries the assumption that the verifier ran without an isolated filesystem or network. `nodeVerifierIO` gives no such sandbox and declares `{ filesystem: 'shared', network: 'open' }`.

The evidence:

- `prover` carries the tool's pinned version and a `configuration_sha256` over the adapter, its options and its limits.
- `target.sha256` is `targetDigest(files)`, so a policy can name the same files. Seal hashes each file itself (relative to `cwd` when the job gives one) before the run and refuses a job whose declared hashes do not match. It hashes them again after the run: if a file changed, every claimed proof or counterexample becomes `INVALID_EVIDENCE`.
- `assumptions` start with the adapter's standing limitations and add what the tool reported.
- Every required property gets exactly one result. When the adapter reports more than one, a counterexample wins and any other disagreement is `TOOL_ERROR`. What the tool did not report is `UNKNOWN`, or `TIMEOUT` when the bound ran out. An adapter that crashes or reports an unknown status gives `TOOL_ERROR`, never a proof.
- A tool that is not installed returns `{ status: 'skipped' }` with no evidence, so external tools stay optional. Nobody needs Java, .NET or gdp-wired unless they enable that adapter.

Processes are started without a shell. The same job and the same tool output always give the same evidence.

### Adapters

| Adapter | Status | Evidence | Checking | Notes |
| --- | --- | --- | --- | --- |
| `gdp-wired` | external | `model_proof` | independent kernel (`gdp-wired-check`) | Laws about stateful rules read from TypeScript, Java, Kotlin, Python and other code. Seal runs the user's installed gdp-wired and does not vendor it. |
| `openjml` | unsupported | `source_proof` | proof search only | Planned. Its message format and exit codes have to be pinned against a real install before Seal maps them. |
| `csharp-direct` | unsupported | none | none | No direct verifier for pre-existing C# was evaluated. Dafny compiled to C# verifies the Dafny source, not hand-written C#, and is not reported as C# verification. |

`VERIFIER_CAPABILITIES` holds the same table, with each tool's supported and unsupported constructs and its limitations.

### gdp-wired

The adapter runs `gdp-wired check <files> --json --no-propose --ms <per-law ms> --cert <dir>`, then checks each certificate with `gdp-wired-check --json <snapshot>`, which uses the kernel alone. The kernel never gets the producer's path: once the producer has exited, the host's `snapshotFile` copies the certificate, a regular file inside this run's certificate directory opened without following links, to a read-only place outside the producer's reach, and the certificate's SHA-256 in the evidence is of that copy. A link, a directory or a file outside the directory is not checked, and neither is anything when the certificate directory is itself a link, is not a directory, resolves through a link or is replaced while the copy is made, since a link there could point at an earlier run's certificates. The mapping:

| gdp-wired says | Seal records |
| --- | --- |
| proven, certificate accepted by the kernel for this law | `PROVEN_CHECKED`, with the certificate's SHA-256 |
| proven, certificate refused, accepted only for other laws, outside this run's certificate directory, not a regular file the host could snapshot, or changed while it was checked | `INVALID_EVIDENCE` (the gate blocks) |
| proven, no certificate | `UNKNOWN` |
| broken, with a run replayed on the code | `COUNTEREXAMPLE_CONFIRMED` (the gate blocks) |
| broken, not replayed | `UNKNOWN` |
| unknown after a wall deadline or work limit | `TIMEOUT` |
| not read | `UNSUPPORTED`; what the extractor left out becomes an assumption |
| no law with the contract's property name | `UNKNOWN` (the contract and the code do not match) |

A gdp-wired proof is a `model_proof`: it proves the rule gdp-wired reads from the code, and the rule is checked against the code by running both, not proven equal to it. Require `model_proof` for these properties, with `model_sha256: targetDigest(files)`. A requirement for `source_proof` is never met by it.

The gdp-wired CLI prints no version, so the adapter needs one pinned in its options and records that one.

### Fixtures

`tests/formal/fixtures/java/Counter.java` states two laws as gdp-wired comments; `CounterBroken.java` is the same class with the cap check removed. `tests/formal/fixtures/gdp-wired/recorded.json` holds outputs for six cases: a checked proof, a replayed counterexample, an unreplayed one, a refused certificate, a timeout, and a law the extractor could not read. A missing law covers contract/code mismatch. These outputs are written by hand in the shapes of gdp-wired 0.66's JSON, not captured from a run. When a JDK is present, a test compiles both classes and replays the counterexample on them. Set `GDP_WIRED_BIN` (and optionally `GDP_WIRED_CHECK_BIN`, `GDP_WIRED_VERSION`) to run the same fixtures through an installed gdp-wired.

### Tool limits to keep in mind

- Floating point and machine-integer overflow are outside most of these models unless the rule or spec states them.
- Heap mutation and aliasing are modelled only as far as the tool's state or frame conditions reach.
- Concurrency between steps is not modelled by any adapter here.
- Library calls are assumptions: they are answered by specs or models, not verified.
- Proof search is not proof checking. Only a result an independent checker accepted can be `PROVEN_CHECKED`.

## Limits

- `evaluateFormalEvidence` checks that the evidence is consistent with the policy and that a trusted verifier confirms the checker. It does not run the prover or the checker, and it cannot tell whether a prover's own soundness assumptions hold for your code.
- Checker and replay attestations are only as good as the step that wrote them. Write them from a checker and a replay that CI runs itself, not from the prover's output.
- The hashes are only as good as whoever computed them. Compute `source_sha256` and `model_sha256` in trusted CI, not from the evidence.

### Automatic review scope and negative controls

For a unified diff, missing-law detection (FM-005) examines added, removed and context lines in the affected hunks, including three lines of surrounding source context for additions. It falls back to the full readable file when hunk counts or new-side source do not match. All production law annotations in candidate source files still run against the full source. A keyword outside the reviewed hunks is reported as an advisory when no laws are present. **Known limitation:** stateful behavior may depend on unchanged code farther from the hunk than the surrounding context. A stateful keyword in that distant code alone produces an advisory rather than FM-005; a change that affects such a rule indirectly may therefore escape missing-law detection. Reviewers should examine those advisories and trace the affected behavior.

An operator can explicitly require a negative control with `seal code change.diff --formal required --negative-control-policy /path/outside/repository/controls.json`. The file must be supplied by the operator, outside the reviewed root and absent from the reviewed diff. The equivalent library option is `formal.negativeControlPolicy`. Do not populate this option from the artifact under review. Example policy:

```json
{"negative_controls":[{"path":"fixtures/broken-counter.ts","law":"cap holds"}]}
```

Each entry names a regular fixture inside a fixture directory and exactly one declared law. Seal executes the control in a separate verifier job. Only a confirmed replayed counterexample satisfies the control. Missing, proved, unreplayed, invalid and unavailable results block the gate. Control outcomes are listed separately in `formal_verification.negative_controls`; production proofs and refutations retain their ordinary meaning. An undeclared fixture continues to follow the existing production/test path selection rules.
