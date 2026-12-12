# Adjudicator

The adjudicator is an optional decision model that reviews what the deterministic rules flagged ([#63](https://github.com/rfcclub/seal/issues/63)). It is **off by default**; with none registered, Seal behaves exactly as before and makes no network call for it.

The rules match words. They cannot tell a phrase that is used from one that is only named ([#59](https://github.com/rfcclub/seal/issues/59)), a comment or test fixture from code ([#60](https://github.com/rfcclub/seal/issues/60)), or credential code from ordinary code ([#62](https://github.com/rfcclub/seal/issues/62)). The adjudicator answers those questions, and Seal checks each answer before it uses it.

The [LLM overlay](llm-overlay.md) is a different thing: it adds findings of its own and cannot touch a rule's hit. The two can run together; the overlay is still called once per review.

## Turning it on

Library only (the CLI has no flag for it yet):

```js
import { Seal, createAdjudicator } from 'seal-gate'

Seal.withAdjudicator(createAdjudicator({ baseUrl: 'https://llm.example.com/v1', model: 'my-model', apiKeyEnv: 'MY_LLM_KEY' }))
Seal.withAdjudicator(myAdapter, { mode: 'flags' })            // only when a blocking rule fired
Seal.withAdjudicator(myAdapter, { applyDismissals: true })    // let checked dismissals lower a verdict
Seal.withAdjudicator(null)                                    // off
```

`createAdjudicator` takes the same options as `createReviewer` (`baseUrl`, `model`, `apiKey`, `apiKeyEnv`, `timeoutMs`) and talks to any OpenAI-compatible chat-completions endpoint. It sends the output, the diff (each cut at 60,000 characters) and the flags, marked as untrusted text. Like the overlay, it sends your text to the endpoint you name.

The adjudicator is process-wide, like `withLLM`. It runs on code reviews only; plan reviews never call it.

| Mode | Called when |
|---|---|
| `always` (default) | every code review whose deterministic verdict is not `BLOCK`, so it can also raise a change that no rule flagged |
| `flags` | only when a blocking rule fired |

## The deterministic verdict is the floor by default

A dismissal that passes Seal's checks is still the model's judgment: a quoted span, a comment prefix or a test path shows the shape of a mention, comment or fixture, not that the rule was wrong. So by default accepted dismissals are **advice**: they are listed under `adjudication.dismissed`, a note goes into `advisory_notes`, and the verdict does not change.

`applyDismissals: true` is the operator's decision to let checked dismissals count. Set it only from trusted code, as with `operatorLowRisk`; nothing in the reviewed input can turn it on. Even then a `BLOCK` is never lowered. Raises always apply, because they can only make a verdict stricter.

## What it may answer

An adapter implements `adjudicate({ input, flags, verdict, risk_level })` and returns:

```json
{
  "dismiss": [{ "flag_id": "F1", "rule_id": "CL-C01", "line": "exact line", "phrase": "secure", "reason": "mention" }],
  "raise":   [{ "line": "exact added line", "reason": "checks a credential grant" }]
}
```

## What Seal checks

A dismissal answers one rule at one place. It must name a `rule_id` that fired in the deterministic pass, and Seal must be able to bind that rule to one occurrence:

| Answer | Rules | Accepted only when | Effect (with `applyDismissals`) |
|---|---|---|---|
| dismiss, `mention` | `E001`–`E004`, `CL-B01`, `CL-C01`, `CL-D01`, `CL-D02`, `CL-E01` | the line is a prose line of `output`, the phrase sits inside backticks or double quotes on it, and that quoted span holds the text the rule flagged | that rule skips its hit inside the span |
| dismiss, `comment` | `TW205` | the line is an added diff line, sets the auth risk flag, and is a comment from start to end in its file's language (by extension; an unknown file gets none): a line comment (`//` in C-like files, `#` in Python, shell, YAML and the like, `--` in SQL); `/*` or `<!--` with nothing after its terminator; a lone `*/`; or a `*` continuation below a row that starts an open block comment | that line's `RK-HIGH` match is set aside |
| dismiss, `fixture` | `TW205` | the line is an added line of a test file (the [#32](rules.md#documentation-and-test-files) definition) and sets the auth risk flag | that line's `RK-HIGH` match is set aside |
| raise | — | the line is an added line of a file that is neither a test nor documentation | counts as an auth match (`RK-ADJ`): risk at least `HIGH`, and `TW205` asks for unauthorized/forbidden test evidence |

Since [#59](https://github.com/rfcclub/seal/issues/59) the deterministic pass already sets aside a quoted phrase with a naming cue around it ([rules](rules.md)). A `mention` dismissal is for a quoted phrase without such a cue.

Since [#60](https://github.com/rfcclub/seal/issues/60) the deterministic pass runs the same comment check on every added line, so an added comment-only line no longer sets the auth flag and a `comment` dismissal has nothing left to set aside. The answer is still accepted and checked the same way.

Since [#62](https://github.com/rfcclub/seal/issues/62) the deterministic pass also flags credential, secret and permission-grant words ([rules](rules.md#what-sets-the-auth-flag-tw205)), so a raise is for a security-relevant line written without any of them.

The line is matched after trimming. Removed lines and context lines cannot be dismissed. Other rules fire on the text as a whole (`CL402`, `AX501`, `AX502`, `RK-CRITICAL`) or on no single line (`TW201`, `TW203`), so a dismissal of one of them is rejected and kept as advice. Anything that fails a check is listed under `rejected` with the reason, and the finding stays.

The input is never edited. A dismissal sets aside one occurrence for one rule, and every other rule still reads the line: a test-file string set aside for `TW205` still counts for `RK-CRITICAL` and `AX501`, and a quoted phrase set aside for `CL-C01` still counts for `E003`.

Limits on what the model can do:

- It never lowers `BLOCK`: a review that is `BLOCK` before adjudication is not sent to the adapter.
- Without `applyDismissals` it cannot lower a verdict at all. With it, only through dismissals that passed the checks above.
- A raise can only make the verdict stricter.
- A failing adapter (error, timeout, an answer that is not an object) leaves the deterministic verdict as it was, with status `FAILED` and a note in `assumptions_detected`.

What the checks cannot do: Seal can verify that a phrase is quoted, not that it is *only* named. `This change is "safe to deploy".` is a real claim in quotes; under `applyDismissals`, a model that calls it a mention gets it set aside for `E003`. The prompt of `createAdjudicator` tells the model not to, and the dismissal is recorded, but the judgment is the model's. The same holds for a test-file line the model calls a fixture. Turn on `applyDismissals` only for a model you trust with that judgment, and read `adjudication.dismissed` when a verdict changed.

## The `adjudication` field

Present on every code-review verdict while an adjudicator is registered:

| Field | Meaning |
|---|---|
| `status` | `COMPLETED`, `SKIPPED` (with `skip_reason`) or `FAILED` (with `error`) |
| `dismissals_applied` | whether accepted dismissals changed the review (`applyDismissals`) or were kept as advice |
| `verdict_before`, `trust_score_before`, `risk_level_before` | the deterministic result before adjudication |
| `dismissed` | accepted dismissals: `rule_id`, `line`, `reason`, `where` (`output` or `diff`), `file`, `phrase` |
| `raised` | accepted raises: `line`, `file`, `reason` |
| `rejected` | answers that failed a check: `kind`, `rule_id`, `line`, `reason`, `why` |

Trust memory records one entry per review, the final verdict.
