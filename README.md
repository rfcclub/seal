# seal-gate

[![CI](https://github.com/rfcclub/seal/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/rfcclub/seal/actions/workflows/ci.yml)
[![Release](https://github.com/rfcclub/seal/actions/workflows/release.yml/badge.svg?branch=master)](https://github.com/rfcclub/seal/actions/workflows/release.yml)

Seal is a quality gate for AI output. You give it a piece of text (an agent's summary of its work, a description of a code change, a plan, a design) and, optionally, evidence such as a test log, a build log or a diff. It returns a verdict (`PASS`, `PASS_WITH_WARNINGS`, `REVISE`, `ESCALATE_TO_REVIEWER` or `BLOCK`), a trust score from 0 to 100, and a list of findings.

The core is deterministic: regular expressions and fixed rules, no network, the same input gives the same verdict. An optional LLM reviewer can be added on top for a second opinion. The package ships a CLI (`seal`) and a TypeScript library.

This is the `0.6.1` release. See [Known limitations](#known-limitations) before using Seal as a gate.

## What Seal is, and what it is not

Seal is:

- a set of heuristic checks on text: missing evidence for a claim, a bug fix without a regression test, a destructive command with no confirmation, a migration with no rollback plan, a plan that contradicts itself, and similar;
- a verdict you can wire into a script, a hook or an agent loop so that something stops or goes back for revision;
- usable with plain files and no account of any kind.

Seal is not:

- a test runner, linter, type checker or static analyzer. It never runs your code and does not read your repository. The CLI reads only the files you name;
- a proof of correctness. It looks at words. The regression check (TW203) wants a recorded failing run followed by a passing run of the same test, but it reads that from text, so it cannot tell a real run from a pasted one. To require real runs, pass your own trusted verifier ([Execution evidence](docs/execution-evidence.md));
- a GitHub tool. Seal has no GitHub integration. Orca, a separate tool, has optional GitHub commands (see [Family](docs/family.md)).

## Install

Requirements: Node.js `>=22.5.0`. The `seal` command and the library run on every Node version in that range (the CLI was checked by hand on 22.12.0, 22.17.1, 22.18.0, 23.11.0, 24.1.0 and 24.2.0, and the quick start below was run on Node 26.5.0). Both also work under Bun 1.3.14. Releases before `0.6.0-beta.1` printed nothing on some Node versions; see [Troubleshooting](docs/troubleshooting.md#fixed-problems).

```sh
npm install https://github.com/rfcclub/seal/releases/download/v0.6.1/seal-gate-0.6.1.tgz
npx --no-install seal --version
```

The `0.6.1` package is distributed through [GitHub Releases](https://github.com/rfcclub/seal/releases/tag/v0.6.1), not the npm registry. You can also download the tarball and its `.sha256` file, verify them with `shasum -a 256 -c seal-gate-0.6.1.tgz.sha256`, then run `npm install ./seal-gate-0.6.1.tgz`.

## Quick start

This quick start uses the installed tarball. Once it is installed, the checks below run locally without a GitHub account, API key or agent.

Create three small files:

```sh
mkdir seal-demo && cd seal-demo
npm init -y
npm install https://github.com/rfcclub/seal/releases/download/v0.6.1/seal-gate-0.6.1.tgz

printf 'Added a helper that trims whitespace from user names.\n' > change.md

cat > plan.md <<'EOF'
# Plan

## Goals

- Trim whitespace from user names (AC-1)
- Reject empty names (AC-2)

## Steps

1. Implement the trim helper.
2. Add one test for each of AC-1 and AC-2.
EOF

cat > criteria.json <<'EOF'
[
  { "id": "AC-1", "text": "Trim whitespace from user names" },
  { "id": "AC-2", "text": "Reject empty names" }
]
EOF
```

**1. Review a text artifact.** `review` lets you pick the artifact type. A `design` has no test-evidence rule, so a plain description passes:

```sh
npx seal review change.md --artifact-type design
echo $?
```

```text
Seal reviewing change.md (design)...

┌─ Seal v0.6.1 Verdict ──────────────────────┐
│  PASS  (trust: 100)  ██████████
│  Risk: MEDIUM
│  PASS (trust_score=100, risk=MEDIUM): 0 blocking, 1 non-blocking, 0 fabricated
│
│  Non-blocking:
│    ⚠ L2 unreviewed — semantic issues may exist
│  Next: Proceed
└────────────────────────────────────────────┘
0
```

That finding has no rule id, so it prints without a bracket. It is the standing note that no LLM reviewed the semantics.

**2. Review a code change.** `code` treats the file as a code change summary:

```sh
npx seal code change.md
echo $?
```

It returns `REVISE` (trust 85), one blocking finding `TW201` ("Implementation artifact has no test evidence"), and exit code 1. This is expected, not a mistake in your file: **the CLI sends no test log, build log or diff, and has no option to supply them**, so `seal code` and `seal <file>` can never reach `PASS`. To give Seal evidence, use the [library](docs/api.md).

**3. Review a plan against locked acceptance criteria.**

```sh
npx seal plan plan.md --locked-criteria criteria.json     # PASS, trust 100, exit 0
npx seal plan plan.md                                     # ESCALATE_TO_REVIEWER, exit 1
```

Without locked criteria, Seal cannot measure coverage, so it escalates (finding `PR002`).

**4. Machine-readable output.**

```sh
npx seal review change.md --artifact-type design --json
```

This prints the full verdict object (fields in [CLI reference](docs/cli.md#json-output)). Use `--json` in scripts. The formatted output has terminal colour codes unless `NO_COLOR` is set.

**5. Use the library with evidence.** Save as `lib.mjs`:

```js
import { Seal } from 'seal-gate'

const verdict = await Seal.review({
  artifact_type: 'code_diff',
  spec: null,
  output: 'Added a helper that trims whitespace from user names.',
  evidence: {
    test_log: 'PASS trims whitespace\nPASS rejects empty name: error case',
    build_log: 'tsc: 0 errors',
    diff: '',
    references: [],
  },
  risk_hint: null,
})
console.log(verdict.verdict, verdict.trust_score, verdict.risk_level)
console.log(verdict.next_action)
```

```text
PASS 100 MEDIUM
Proceed
```

Remove the `test_log` line and the same call returns `REVISE` with `TW201`.

**6. Optional: the LLM overlay, against a server on your own machine.** The reviewer needs no third-party account: any OpenAI-compatible endpoint works, and Seal has no default provider. [LLM overlay](docs/llm-overlay.md#try-it-without-any-account) has a 20-line fake reviewer (`fake-llm.mjs`) to run locally. With it listening on port 8787:

```sh
npx seal review change.md --artifact-type design \
  --llm --llm-base-url http://127.0.0.1:8787/v1 --llm-model local
```

```text
│  PASS  (trust: 100)  ██████████
│  Non-blocking:
│    ⚠ Empty-name handling is not described
```

The reviewer's finding is listed but the verdict is unchanged (see [what the reviewer can change](docs/llm-overlay.md#what-the-reviewer-can-change)). Without `--llm-base-url` and `--llm-model` (or `SEAL_LLM_BASE_URL` and `SEAL_LLM_MODEL`) the command exits 2 with "Nothing was sent".

## Two ways to use Seal

**Local workflow (the default).** Plain files in, verdict out. You run `seal` or `Seal.review()` yourself or from your own scripts. It needs no GitHub, no agents, no API key and no network. Everything in the quick start above is this workflow. Start with [Concepts](docs/concepts.md), [CLI reference](docs/cli.md) and [Library API](docs/api.md).

**Agent and git workflow (optional).** Seal sits inside an unattended agent loop: Claude Code or Qwen Code hooks that gate tool calls and final messages, or the Orca harness calling Seal on plans and code diffs, possibly in a pipeline that also uses GitHub issues and review bots. Seal itself does not talk to GitHub; the GitHub parts belong to Orca. See [Agent hooks and Orca](docs/agent-hooks.md) and [Family](docs/family.md). The optional LLM reviewer is a separate opt-in and sends text to whichever OpenAI-compatible endpoint you configure; read [LLM overlay](docs/llm-overlay.md) before enabling it.

## Documentation

| Page | Contents |
|---|---|
| [Concepts](docs/concepts.md) | Artifact types, verdicts, score and bands, risk, evidence, trust memory |
| [CLI reference](docs/cli.md) | Every command, option, exit code and the JSON output |
| [Rules](docs/rules.md) | Every rule id, what it checks, deduction and effect |
| [LLM overlay](docs/llm-overlay.md) | Endpoint configuration, key handling, modes, exactly what is sent, a local demo |
| [Adjudicator](docs/adjudicator.md) | Optional decision model that confirms or sets aside rule hits, under checks Seal verifies |
| [Library API](docs/api.md) | `Seal`, `TrustMemory`, extensions, types, what is and is not public |
| [Mandatory Property evidence](docs/property-evidence.md) | The blocking policy for Property blocks in specs |
| [Agent execution policy](docs/execution-policy.md) | `ExecutionGate`: pre-action checks for tool-using agents and the hash-chained receipt |
| [Formal verification evidence](docs/formal-verification.md) | `evaluateFormalEvidence` and `seal formal`: decide proof requirements from prover evidence; `runVerifier` and the gdp-wired adapter produce that evidence |
| [Test reports](docs/test-reports.md) | `evidence.test_reports`: JUnit (Godot GUT) and .NET TRX reports, bound to criteria by id; only reports the calling application attests count as coverage |
| [Execution evidence](docs/execution-evidence.md) | Strict mode: build, test, regression, static analysis and benchmark obligations checked through a trusted verifier, not read from logs |
| [Harness security pack](docs/harness-security.md) | Credential, path, hook, resume, OAuth redirect and permission replay checks against your agent harness, with deterministic receipts |
| [Semantic obligations](docs/semantic-obligations.md) | Model findings as proposals with source spans, settled only by a trusted verifier or a scoped human disposition |
| [Evolution evidence](docs/evolution-evidence.md) | Accept a self-improvement candidate only on a trusted held-out comparison with its baseline under fixed conditions |
| [Evidence assurance](docs/assurance.md) | `verdict.assurance`: whether each check was verified, only claimed or not run, and coverage of the mandatory checks, without changing the verdict |
| [Typed diagnostics](docs/diagnostics.md) | `verdict.diagnostics`: why each finding fired and what kind of repair resolves it, in a fixed vocabulary a harness can act on |
| [API workflow evidence](docs/api-workflow.md) | REST workflow traces checked against a state-machine model, kept apart from model proofs, with coverage and replay |
| [Python](docs/python.md) | Calling Seal from Python |
| [Agent hooks and Orca](docs/agent-hooks.md) | Hooks and the agent/git workflow |
| [Family](docs/family.md) | Orca, Pilotfish, Hammerhead and how they relate |
| [Troubleshooting](docs/troubleshooting.md) | Symptoms, causes, and the full list of known problems |
| [Eval corpus](eval/README.md) | Real inputs with labelled answers; `bun run eval` counts false positives and false negatives per rule |

## Known limitations

- **The CLI cannot supply evidence**, so `seal code` always returns at least `REVISE` (`TW201`).
- **The optional LLM reviewer does not change the verdict by default**, except through one low-confidence rule (`CL403`); its findings are advisory. `--llm-policy required` makes a missing, failed or MEDIUM+ review escalate to a person. Plan reviews run none and say so in `l2_review`. If no key variable is named, `--llm` still sends your text to the endpoint you configured, without an `Authorization` header. See [LLM overlay](docs/llm-overlay.md).
- `--risk` only accepts upper-case values (`HIGH`, not `high`), contrary to the help text.
- `--agent-id` has no effect in the CLI; trust memory works only through the library.
- Overconfidence-language deductions are reported in `score_breakdown` but never lower `trust_score`.
- The npm package does not include `hooks/`, and it does include the test files under `src/drift/__tests__`. `dist/adapters/openai-provider.js` is present but not exported from the entry point and is unsupported.
- There is no Python package. See [Python](docs/python.md).

More detail and the remaining items are in [Troubleshooting](docs/troubleshooting.md#known-problems).

## Releasing

Releases follow GitHub milestones and ship together with orca, seal, hammerhead and pilotfish. See [Releasing](docs/releasing.md).

## License

MIT. See [LICENSE](LICENSE).
