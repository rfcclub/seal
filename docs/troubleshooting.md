# Troubleshooting

## Symptoms

### `seal code` always returns REVISE with TW201

Expected. The CLI sends empty evidence, so "Implementation artifact has no test evidence" always fires for `code_diff` and `llm_response`. Use `seal review file --artifact-type design` (or `test_plan`, `migration`) if the text is not an implementation, `seal plan` for plans, or the [library](api.md) to supply a test log.

### `--llm` exits 2 with "--llm needs an endpoint"

Seal has no default provider, URL or model. Give both `--llm-base-url <url>` and `--llm-model <name>`, or set `SEAL_LLM_BASE_URL` and `SEAL_LLM_MODEL`. Nothing was sent. See [LLM overlay](llm-overlay.md#turning-it-on).

### `--llm` exits 2 with "--llm takes no value"

You wrote `--llm <something>` (for example `--llm somename`, or `seal --llm code file.md`, where `code` is read as the value). `--llm` is a plain switch; name the endpoint with `--llm-base-url` and `--llm-model`, and put `--llm` after the file or before another `--` option.

### An option exits 2 with "--x needs a value"

Every option except `--json`, `--version`, `--help` and `--llm` takes a value, and the value must not start with `--`. Nothing was sent and no file was read.

### `--llm` prints "LLM reviewer failed — L2 unreviewed" or a tip about the key

The endpoint was unreachable, answered with an HTTP error, no completion or something that is not a complete review, timed out, or the variable named by `--llm-key-env` is not set (in that case nothing was sent). `l2_review.error_code` in `--json` output says which (`network`, `http_error` with `http_status`, `no_content`, `invalid_json`, `invalid_response`, `timeout`, `key_missing`). The provider's response body is never printed; check the endpoint's own logs for it. The review itself is unaffected. Otherwise the request was sent, with no `Authorization` header unless you named a key variable: see [LLM overlay](llm-overlay.md#api-key-handling).

### `--llm` makes no difference on `seal plan`

Right: plan reviews never call the reviewer. The flags are still validated, so a missing endpoint still exits 2.

### The verdict is PASS but `blocking_issues` is not empty

With an LLM reviewer on, findings from it (for example a HIGH "missing requirement") are listed in `blocking_issues` but do not change the verdict or score. Look at `llm_findings` and decide yourself.

### `trust_score` and `score_breakdown.final` differ

`score_breakdown` restates the pieces and is informational. `overconfidence_deductions` is reported there but subtracted from neither number ([#45](https://github.com/rfcclub/seal/issues/45)). Use `trust_score` and `verdict`. See [Rules](rules.md#overconfidence-language-rules-code-mode).

### E001 fires on a sentence like "I tested it"

The words "verified" and "tested" count as a test-result claim. Either supply a test log, or reword.

### TW203 fires on a bug fix whose test did fail first

TW203 wants fail-before/pass-after evidence, and the finding lists which piece is missing. Name the test in both runs, label the sections `RED` and `GREEN`, or pass `evidence.red_green`. See [Rules](rules.md#what-satisfies-tw203). The word "regression" in the log does not satisfy it.

### TW205 fires and looks wrong

The finding names the matched token and its line. The flag looks only at added or changed lines (and removed non-comment lines, as `RK-HIGH-REMOVED`), not at unchanged context. If your diff holds unrelated files, name the files under review in `context.scope_files`. Changed lines of documentation files do not set the flag (or any other rule), and the skipped files are listed in `advisory_notes`; see [Documentation and test files](rules.md#documentation-and-test-files). A diff that is not in unified format is scanned whole. A unified diff pasted into `output` after a description is read the same way as `evidence.diff`, so its context lines do not count either; the description itself is still read as prose. See [Rules](rules.md#what-sets-the-auth-flag-tw205).

### `--spec` or `--locked-criteria` exits 2

The path is empty, the file was not found or cannot be read (a directory, for example), or the criteria file is not a JSON array. Check the path (it is resolved from the current directory). An empty criteria array is accepted; without criteria a plan escalates with `PR002`.

### A review with a spec containing "#### Property:" blocks returns BLOCK

Mandatory Property blocks need a trusted verifier that only the library can be given. From the CLI such a spec always ends in `PMUST-01` and `BLOCK` (tested). See [Mandatory Property evidence](property-evidence.md).

### Exit code 1 and I do not know why

Exit 1 covers both a non-passing verdict and a runtime error. Run with `--json`: a verdict means the gate said no; an error message on stderr and no JSON means the CLI failed.

### I see ESCALATE_TO_HUMAN

That is the verdict name before 0.6.0-beta.0. Something in your pipeline is using an older Seal (an older Orca bundle, for example). Accept both names, or update. See [Concepts](concepts.md#verdicts).

### `require('seal-gate')` fails

The package is ESM only. Use `import` (or `await import('seal-gate')`).

### Colour codes in logs

Set `NO_COLOR` to any non-empty value, or use `--json`.

## Known problems

Everything below was confirmed against `0.6.0-beta.1` (a build of this branch) or, for the rules, `0.6.0-beta.0`, whose rules are unchanged. Open GitHub issues are linked.

| # | Problem | Where documented |
|---|---|---|
| 1 | Mutation-probe kills are judged from output text for runners other than `bun test`, so assertion failures cannot be attributed exactly there. For `bun test` the probe marks the test's own `expect` failures (`assertion_evidence: 'bun'`). | [API](api.md#spec-coverage-and-mutation-probe-helpers) |
| 2 | The CLI cannot supply evidence; `seal code` always gets `TW201`. | [CLI](cli.md) |
| 3 | `--agent-id` does nothing; `--artifact-type` works only with `review`; `seal --llm code file.md` reads `code` as the value of `--llm` and exits 2. | [CLI](cli.md) |
| 4 | Under the default `optional` policy, LLM findings are advisory (`non_blocking_issues`) and do not affect the verdict (except `CL403`); `--llm-policy required` makes them escalate. Plan reviews run no L2 review and report `l2_review.status` `NOT_SUPPORTED`. | [LLM overlay](llm-overlay.md) |
| 5 | Fixed: `CL-B/C/D/E` phrases inside code fences ([#43](https://github.com/rfcclub/seal/issues/43)), `CL-D01` never firing ([#44](https://github.com/rfcclub/seal/issues/44)), `score_breakdown.final` subtracting overconfidence points that `trust_score` does not ([#45](https://github.com/rfcclub/seal/issues/45)). | [Rules](rules.md) |
| 6 | Plan-mode rule `PR003` cannot fire; `PR004` runs only through `Seal.withFalsification` in the library ([#46](https://github.com/rfcclub/seal/issues/46)), not from the CLI; `PR001` matches phrases in different sections without checking that they name the same object; `PR-HB-01/02/03` end as `BLOCK`. | [Rules](rules.md) |
| 7 | Runtime errors share exit code 1 with failing verdicts. | [CLI](cli.md) |
| 8 | The hooks are not in the npm package; they hard-code agent names and example paths; `qwen-drift-guard.ts` has a broken import; the Stop hooks report the first blocking finding (often `TW201`) as the reason. | [Agent hooks](agent-hooks.md) |
| 9 | The npm package ships the `src/drift/__tests__` test files and `docs/`, but not `hooks/`; `dist/adapters/openai-provider.js` is present but not exported from the entry point and is unsupported. | [Library API](api.md#what-is-public), [LLM overlay](llm-overlay.md#not-supported) |
| 10 | Risk is `LOW` only when the operator says so (`seal --risk low` or the `operatorLowRisk` option) and no risk word matched; a `LOW` `risk_hint` in the input does not lower it ([#47](https://github.com/rfcclub/seal/issues/47)). | [Concepts](concepts.md#risk) |
| 11 | No Python package exists. | [Python](python.md) |
| 12 | The rule-activation table in the source is computed but never used. | [Rules](rules.md) |
| 13 | The `Seal` object is global state: extensions cannot be removed, and the LLM reviewer and trust memory persist across calls. | [API](api.md) |

## Fixed problems

- **The `seal` command printed nothing and exited 0 on Node 22.17 and older, 23.x and 24.0 to 24.1** (issue #22 (archived), closed; fixed in [#23](https://github.com/rfcclub/seal/pull/23), included in `0.6.0-beta.1`). The entry guard used `import.meta.main`, which those Node versions do not define, so even `--version` printed nothing. The CLI now finds its own entry path and runs on every Node in `engines` (`>=22.5.0`). If you still see silent exit 0 with empty output, you have an older package (`0.6.0-beta.0` or earlier): upgrade. In a script, never treat exit 0 with empty output as a pass; parse the `--json` output and require a `verdict` field.
- **The LLM overlay used to default to a specific vendor** (bare `--llm` posted your text to it, and a custom base URL could borrow that vendor's key variable). Fixed in the same change: no default provider, URL, model or key variable; see [LLM overlay](llm-overlay.md).

Two more observations on the output: `fabricated_evidence` and the integrity check are part of the result shape, but in all test runs `fabricated_evidence` was empty (no built-in code-mode rule attaches file and line citations to verify), and the CLI never prints `trust_memory_summary`.
