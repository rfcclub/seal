# Eval corpus

A fixed set of real inputs with the answer a careful reviewer would give, so a rule change can be measured: did false positives or false negatives go up or down, and for which rule? See issue [#80](https://github.com/rfcclub/seal/issues/80).

```sh
bun run eval                     # per rule, per case and overall counts
bun run eval --json report.json  # the same as JSON, to diff two Seal versions
bun run eval --write-baseline    # record the current numbers in eval/baseline.json
```

The runner exits 0 whatever Seal gets wrong. It measures; it does not gate. It runs in its own process, because Seal keeps process-wide state (LLM overlay, adjudicator, extensions) that would change the counts; tests call it the same way.

Treat the corpus as a regression set: it shows whether a change moves Seal toward or away from these labels. It is not independent proof of Seal's accuracy, because the labels are judgments about these exact inputs (for example, counts-only test logs), written by the author of the PRs.

## What is counted

Each case runs through `Seal.review` with no LLM, no adjudicator and no extensions.

- **Flags:** the rule ids of Seal's core findings, each counted once per case. A rule that fires and is not in `expected.flags` is a false positive; a rule in `expected.flags` that does not fire is a false negative. Findings without a rule id (such as the "L2 unreviewed" note) are not scored.
- **Verdict:** compared by level, PASS = PASS_WITH_WARNINGS < REVISE < ESCALATE_TO_REVIEWER < BLOCK. Stricter than expected is a false positive (too strict), more lenient is a false negative (too lenient). PASS and PASS_WITH_WARNINGS share a level because which one Seal picks comes from score arithmetic, not from a reviewer's decision.

## Baseline

`eval/baseline.json` holds the counts on the current corpus, and `tests/eval/corpus.test.ts` fails when they change. That is the point: a PR that changes a rule runs `bun run eval --write-baseline` and commits the new baseline, and the diff of that file shows exactly which cases it fixed or broke. A PR that only adds cases does the same.

## Case format

One JSON file per case in `eval/corpus/`, named `<id>.json`. The input can sit in the case file, or in a separate file named by a path relative to the case file. The 18 PR cases keep theirs gzipped in `eval/inputs/<id>.json.gz` (a PR's diff and logs are large), so the case files that hold the labels stay small enough to review. Read one with `gunzip -c eval/inputs/pr-026.json.gz`.

```jsonc
{
  "id": "pr-026",
  "source": { "repo": "rfcclub/seal", "pr": 26, "url": "...", "merge_commit": "...", "spec_issue": 19 },
  "input": "../inputs/pr-026.json.gz", // or the SealInput object itself, exactly as passed to Seal.review
  "expected": {
    "verdict": "REVISE",
    "flags": ["TW203", "SV101"],
    "reason": "Why, from reading the diff, so a reviewer can disagree with the label."
  },
  "labelled_by": "who wrote the label, and when"
}
```

## Adding a case from a merged PR

The first 18 cases are the PRs merged on Dec 11 (#26 to #57), built the same way as the run that found #59 to #62:

- `output`: the PR title, a blank line, the PR body.
- `spec`: the linked issue's title, a blank line, its body.
- `evidence.diff`: the PR diff (`gh api repos/rfcclub/seal/pulls/N -H 'Accept: application/vnd.github.v3.diff'`).
- `evidence.build_log`: `npm run build` at the merge commit, with its exit code.
- `evidence.test_log`: the summary lines of `bun run test` at the merge commit (pass, skip, fail counts). Counts only, so SV101 is expected wherever the spec lists criteria.
- `evidence.references`: empty. `risk_hint`: null.
- `context.scope_files`: the files the diff changes.

Then label it from the diff, not from what Seal said: which rules should fire on this exact input, and the verdict a reviewer would give. Write the reason in a sentence or two. When the input itself is thin (for example, a bug fix whose test log has no RED/GREEN record), label what is right for that input: TW203 is a true positive there even though the fix was tested.

Inputs from other projects are welcome too, as long as they can be published. Never add a case whose text or diff holds secrets or private data.

## Who labelled the first cases

The 18 labels in this first version were written by Claude, the same agent that wrote those PRs. They agree with a careful reading of each diff as far as Claude can tell, but an author grading its own work is the weak point here: a human or an independent reviewer should spot-check them, starting with the cases where Seal and the label disagree.
