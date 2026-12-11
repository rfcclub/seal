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

## Limits

- Seal checks that the evidence is consistent with the policy and that a trusted verifier confirms the checker. It does not run the prover or the checker, and it cannot tell whether a prover's own soundness assumptions hold for your code.
- Checker and replay attestations are only as good as the step that wrote them. Write them from a checker and a replay that CI runs itself, not from the prover's output.
- The hashes are only as good as whoever computed them. Compute `source_sha256` and `model_sha256` in trusted CI, not from the evidence.
