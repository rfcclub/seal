# Adjudicator

The adjudicator is an optional decision model that reviews what the deterministic rules flagged ([#63](https://github.com/rfcclub/seal/issues/63)). It is **off by default**; with none registered, Seal behaves exactly as before and makes no network call for it.

The rules match words. They cannot tell a phrase that is used from one that is only named ([#59](https://github.com/rfcclub/seal/issues/59)), a comment or test fixture from code ([#60](https://github.com/rfcclub/seal/issues/60)), or credential code from ordinary code ([#62](https://github.com/rfcclub/seal/issues/62)). The adjudicator answers those questions, and Seal checks each answer before it uses it.

The [LLM overlay](llm-overlay.md) is a different thing: it adds findings of its own and cannot touch a rule's hit. The two can run together; the overlay is still called once per review.

## Turning it on

Library only (the CLI has no flag for it yet):

```js
import { Seal, createAdjudicator } from 'seal-gate'

Seal.withAdjudicator(createAdjudicator({ baseUrl: 'https://llm.example.com/v1', model: 'my-model', apiKeyEnv: 'MY_LLM_KEY' }))
Seal.withAdjudicator(myAdapter, { mode: 'flags' })   // only when a blocking rule fired
Seal.withAdjudicator(null)                             // off
```

`createAdjudicator` takes the same options as `createReviewer` (`baseUrl`, `model`, `apiKey`, `apiKeyEnv`, `timeoutMs`) and talks to any OpenAI-compatible chat-completions endpoint. It sends the output, the diff (each cut at 60,000 characters) and the flags, marked as untrusted text. Like the overlay, it sends your text to the endpoint you name.

The adjudicator is process-wide, like `withLLM`. It runs on code reviews only; plan reviews never call it.

| Mode | Called when |
|---|---|
| `always` (default) | every code review whose deterministic verdict is not `BLOCK`, so it can also raise a change that no rule flagged |
| `flags` | only when a blocking rule fired |

## What it may answer

An adapter implements `adjudicate({ input, flags, verdict, risk_level })` and returns:

```json
{
  "dismiss": [{ "flag_id": "F1", "line": "exact line", "phrase": "rm -rf", "reason": "mention" }],
  "raise":   [{ "line": "exact added line", "reason": "checks a credential grant" }]
}
```

## What Seal checks

| Answer | Accepted only when | Effect |
|---|---|---|
| dismiss, `mention` | the line is a prose line of `output` and the phrase sits inside backticks or double quotes on it | the quoted span becomes `` `…` `` |
| dismiss, `comment` | the line is an added diff line and is comment-only (`//`, `/*`, `*`, `*/`, `#`, `<!--`, `--`) | the added line is emptied |
| dismiss, `fixture` | the line is an added line of a test file (the [#32](rules.md#documentation-and-test-files) definition) | the added line is emptied |
| raise | the line is an added line of a file that is neither a test nor documentation | counts as an auth match (`RK-ADJ`): risk at least `HIGH`, and `TW205` asks for unauthorized/forbidden test evidence |

The line is matched after trimming. Removed lines and context lines cannot be dismissed. Anything that fails a check is listed under `rejected` with the reason, and the finding stays.

After the checks, the whole deterministic pass runs again on the text that is left, with the raised lines added as auth matches. No rule is turned off; the rules read less text. An emptied line stays a row of its hunk, so line numbers and hunk counts do not move.

Limits on what the model can do:

- It never lowers `BLOCK`: a review that is `BLOCK` before adjudication is not sent to the adapter.
- It can lower a verdict only through dismissals that passed the checks above. A raise can only make the verdict stricter.
- A failing adapter (error, timeout, an answer that is not an object) leaves the deterministic verdict as it was, with status `FAILED` and a note in `assumptions_detected`.

What the checks cannot do: Seal can verify that a phrase is quoted, not that it is *only* named. `This change is "safe to deploy".` is a real claim in quotes; a model that calls it a mention gets it set aside. The prompt of `createAdjudicator` tells the model not to, and the dismissal is recorded, but the judgment is the model's. The same holds for a test-file line the model calls a fixture. Pick a model you trust with that judgment, and read `adjudication.dismissed` when a verdict changed.

## The `adjudication` field

Present on every code-review verdict while an adjudicator is registered:

| Field | Meaning |
|---|---|
| `status` | `COMPLETED`, `SKIPPED` (with `skip_reason`) or `FAILED` (with `error`) |
| `verdict_before`, `trust_score_before`, `risk_level_before` | the deterministic result before adjudication |
| `dismissed` | accepted dismissals: `line`, `reason`, `where` (`output` or `diff`), `file`, `phrase` |
| `raised` | accepted raises: `line`, `file`, `reason` |
| `rejected` | answers that failed a check: `kind`, `line`, `reason`, `why` |

Trust memory records one entry per review, the final verdict.
