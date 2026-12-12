# Rules

Every finding Seal produces comes from a rule. This page lists them, what each checks, and what it costs. All rules are keyword or pattern checks on text. "Blocking" means severity HIGH or CRITICAL. "Deduction" is the number of trust-score points removed (see [Concepts](concepts.md#score-arithmetic-code-mode)); "none" means the rule has no deduction of its own.

Rules marked "run" were triggered in test runs of `0.6.0-beta.0`. `0.6.0-beta.1` changes only the CLI argument handling and the LLM adapter, not the rules. Rules marked "from source" are described from reading the code only.

Claims are extracted from `output` and skip anything inside a code fence (triple backticks) or inline code (single backticks). The overconfidence-language phrases (`CL-B01`, `CL-C01`, `CL-D01`, `CL-D02`, `CL-E01`, the completeness group and the generic word list) skip the same fenced and inline code ([#43](https://github.com/rfcclub/seal/issues/43)). `CL402` (hedging) skips fenced and inline code in prose too, but still reads a diff's added lines as described below ([#59](https://github.com/rfcclub/seal/issues/59)).

**Named, not used ([#59](https://github.com/rfcclub/seal/issues/59)).** A double-quoted phrase that the prose only names is not the author using it. The claim rules (`E001`–`E004`), the claim-wording rules (`CL-B`..`CL-E`) and `CL402` skip a quoted phrase (straight or curly quotes, one line) only when the text shows it is named:

- a naming cue right before it on the same line: "the word", "the phrase", "the fixture", "the example", "such as", "for example", "e.g.", "lists", "named", "called", "quoted", "matches", and similar; a list of quoted phrases joined by commas, "and" or "or" shares the cue;
- or the quoted phrase (or such a list) starts a clause, after a list marker or a `Label:`, and the rest of that sentence names a Seal rule id (`E003`, `CL402`, `CL-D`, `AX501`, `TW205`, `RK-HIGH`): "\"safe to deploy\" stays a security claim checked by E003."

Anything else in quotes counts as the author's words, so a claim cannot hide in quote marks without a naming cue: "This change is \"safe to deploy\"." still fires `E003`, and a claim outside the quotes in the same sentence still fires. What was set aside is listed in an advisory note, so a reviewer can check that the text only names it. A `BLOCK` is never lowered: Seal reviews once without the skip, and if that verdict is `BLOCK` it stands.

`AX501` and `RK-CRITICAL` do not skip named, quoted or backticked commands. A command in quotes or backticks can be an instruction ("run `rm -rf build/` first"), and their `BLOCK` stays for a human to clear.

## Evidence rules (code mode)

These apply to phrases Seal treats as claims. A claim is found by phrase, not by meaning.

| Rule | Severity | Deduction | Triggers when | Fix |
|---|---|---|---|---|
| `E001` | HIGH, blocking | 20 | The text claims tests passed (phrases: "all tests pass(ed)", "test(s) pass(ed)", "verified", "tested") and there is no `test_log` text and no `command` reference whose command matches test, spec, jest, vitest or pytest. Note the single words "verified" and "tested" are enough. (run) | Supply a test log or a command receipt. |
| `E002` | MEDIUM | 15 | The text claims a build ("build succeeded", "compiled", "build passed", "build is clean/green") with no `build_log` and no command reference matching build, compile, make, gradle, maven or tsc. (from source) | Supply a build log. |
| `E003` | HIGH, blocking | 20 | The text makes a security claim ("no security impact", "no risk of breach/exploit/injection/attack", "safe to deploy/release/merge", "security-free/cleared", "no auth/security change/impact/risk") with no test log mentioning security, auth, unauthorized, pentest or vuln, and no text reference labelled "security". (run) | Supply security test evidence. |
| `E004` | CRITICAL, blocking | 20 | The text claims production readiness ("production-ready", "ready for production/deploy/release") at MEDIUM or higher risk, with no references and no test log. (run) | Supply evidence. |

Claims of other kinds (implemented, fixed, completed, resolved, built, deployed; compatibility; generic words such as "definitely") are recognised but have no evidence rule of their own.

Evidence-envelope findings have no rule id (they print without a bracket in the CLI): a malformed envelope is a MEDIUM `MISSING_EVIDENCE` finding, and a `command` envelope with a non-zero `exit_code` is a HIGH, blocking one (run).

## Test-weakness rules (code mode)

| Rule | Severity | Deduction | Triggers when |
|---|---|---|---|
| `TW201` | HIGH, blocking | 15 | `artifact_type` is `code_diff` or `llm_response` and `test_log` is empty. (run) |
| `TW202` | MEDIUM | 10 | Risk is MEDIUM or higher, `test_log` is non-empty, and it contains none of: fail, error, exception, invalid, unauthorized, forbidden, edge, negative, reject, timeout, backoff (whole words, any case). I.e. "happy path only". (run) |
| `TW203` | HIGH, blocking | none | The text claims a bug fix (below), `test_log` is non-empty, and there is no fail-before/pass-after evidence (below). The finding lists exactly which pieces are missing. A keyword such as "regression" is never evidence. (run) |
| `TW204` | MEDIUM | none | The text mentions retry, retries, exponential backoff, timeout or circuit breaker, `test_log` is non-empty, and it has none of the `TW202` words. (run) |
| `TW205` | CRITICAL, blocking | none; the policy escalates | The auth risk flag is set (below), `test_log` is non-empty, and it contains none of: unauthorized, forbidden, 403, 401, permission denied, access denied, exhausted, "no candidate/access/permission", "not allowed/permitted/authorized", "reject(ed) access/action/request". Result: at least `ESCALATE_TO_REVIEWER`. The finding names the matched token and its line (`file:line` for a diff). (run) |

TW203, TW204 and TW205 stay silent when `test_log` is empty; `TW201` covers that case.

### What satisfies TW203

TW203 is satisfied only by fail-before/pass-after evidence: a RED run of a named test (nonzero exit, assertion failure) paired with a GREEN run of the same test (exit 0). Two forms are accepted.

- **Structured:** `evidence.red_green = { red: { test, exit_code, output }, green: { test, exit_code, output } }`. `red.exit_code` must be a nonzero integer, `red.output` must show an assertion failure (a crash or syntax error does not count), `green.exit_code` must be 0, and both records must name the same test. A malformed record fails closed.
- **Free text** in `test_log`: a section labelled `RED` (or "before fix") that shows a failing run and an assertion failure, and a section labelled `GREEN` (or "after fix") that shows a passing run with no failures, both naming the same test (a `*.test.*` path, a `(fail)`/`(pass)` line, or `test("name")`).

### What counts as a bug-fix claim

A passing mention of the word is not a claim ([#61](https://github.com/rfcclub/seal/issues/61)): "the review fix added tests", "the bug tracker client" or a `feat:` title that names an earlier fix do not trigger TW203. Any of these does:

- a conventional-commit fix type on the first line: `fix:`, `fix(scope)!:`, `bugfix:`, `hotfix:`;
- "fixes #N" or "fixed #N" (and `owner/repo#N`). "Closes #N" and "resolves #N" do not count, because feature PRs close issues too;
- the change as the subject: "this fixes", "the patch fixed", "it resolves";
- a fix verb on a fault: "fixed a bug", "fixes the crash", "resolves the defect in", "repaired an off-by-one";
- "bug fix", "regression fix", "bugfix", "hotfix";
- a sentence or line that starts with the verb: "Fix the crash when …", "Fixed: …".

A `feat:` PR that also fixes a bug ("feat: add export; also fixes #12") still triggers it.

### What sets the auth flag (TW205)

The HIGH-risk pattern is auth, authentication, authorization, JWT, OAuth, sudo, admin, privilege or chmod (whole words, any case).

Credential, secret and permission-grant code is HIGH risk too ([#62](https://github.com/rfcclub/seal/issues/62)): credential(s), secret(s), grant(s/ed/ing), revoke(d/s), revoking, revocation, permission(s), bearer, authorize (and its forms, either spelling), access token, refresh token, auth token, bearer token, id token, API key, private key and client secret. These are matched as whole words and as parts of an identifier (`canUseCredential`, `secretRef`, `API_KEY`, `refresh_token`, `getSecrets`): a part starts at a non-alphanumeric character or a lower-to-upper case change, and ends before a lowercase letter, so `secretary`, `migrant` and `authority` do not match. Bare `token` is left out and stays MEDIUM, because lexers and tokenizers use it everywhere. Grant, revoke and permission words also name ordinary things (a research grant, a revoked offer, a permission slip), so they count only with access-control context on the line or within three lines of it (the same hunk and side of a diff, or the same run of prose, so a statement split over lines keeps its context): a grant, revoke or permission word of another kind or a credential word (`revokeGrant`, `grantPermission`), an access-control word such as role, user, member, scope, policy, token, key, session, vault, owner, allow, deny, admin, auth, OAuth or privilege, also inside an identifier (`grantRole(member)`, `grantAdmin()`, `oauthGrant`, `if (!grant) return deny()`), or a check verb (has, check, require, ensure, verify, assert, can) at the start of an identifier part, joined to any grant, revoke or permission form (`hasPermission`, `checkRevocation`, `hasGranted`, `require_permission`, `canGrant`; not `scanGrant`). `researchGrant.amount = 5000` alone does not set the flag. A line can still borrow context it does not mean, such as `user.researchGrant`.

Both lists are matched against:

- **Added or changed lines** of `evidence.diff` (the `+` lines of a unified diff, minus the `+++` file headers) of the files in scope. Unchanged context lines never set the flag. A match sets `RK-HIGH`. The `+++` header is recognised only in a file header, so an added line whose text starts with `++` still counts.
- **Added comment-only lines** ([#60](https://github.com/rfcclub/seal/issues/60)) set nothing, the same as removed comment-only lines: a comment does not run. Whether a line is a comment comes from its file's language, by extension: a line comment (`//` in C-like files, `#` in Python, shell, YAML and the like, `--` in SQL); `/*` or `<!--` with nothing after its terminator; a lone `*/`; or a `*` continuation below a row in the same hunk that starts an open block comment. A file Seal does not know, a line with no file, a shebang (`#!`), code after a closed block comment, and a comment after code all count as code (fail closed). A comment in an auth file is still caught through the code lines around it.
- **String literals in test files still set the flag** (decided in #60, for the case in #56). A test can run what a string holds (`exec('sudo …')`, a request sent with an admin token), and test files stay under the risk rules because test code runs in CI. A string that is only fixture data can be dismissed through the [adjudicator](adjudicator.md)'s `fixture` reason, which is advice unless an operator opts in.
- **Files in scope:** `context.scope_files` (an array of paths) restricts the check to those files; other files in the same diff are ignored. Without it every file in the diff is in scope.
- **Removed lines** that are not comment-only (and every line of a deleted file) set a separate rule, `RK-HIGH-REMOVED`, with the same HIGH risk and escalation: removing auth code is still a change to look at, but it is reported on its own rule and as a removed line.
- **`output`**, the author's own text, is scanned as prose. When there is no `evidence.diff` (the CLI never passes one) it is the only source. When `output` carries a unified diff, also after a description such as a commit message followed by its diff, the diff part is read like `evidence.diff` (added lines, removed non-comment lines, files in scope) and only the prose around it is scanned as prose ([#30](https://github.com/rfcclub/seal/issues/30)). File and hunk headers are not read.
- A `diff` that is not in unified format (no `@@` hunk header) cannot be split into lines, so it is scanned whole. That keeps the check fail-closed.
- **Documentation files** ([#32](https://github.com/rfcclub/seal/issues/32)): changed lines of documentation files set no rule, this flag included. See [Documentation and test files](#documentation-and-test-files). This replaces the narrower approval-sense "authorization" skip of [#19](https://github.com/rfcclub/seal/issues/19).

The CRITICAL and MEDIUM risk patterns (`RK-CRITICAL`, `RK-MEDIUM`) read the prose of `output`, and of any unified diff in `output` or `diff` its added and removed lines (comments included), never context lines or headers ([#30](https://github.com/rfcclub/seal/issues/30)). Unlike HIGH they are not restricted to `scope_files`. Text with no `@@` hunk header is read whole, and so is text where a hunk is cut short and followed by a row that cannot be a hunk line (a truncated paste followed by prose); the same holds for the diff in `output` for AX502, CL402, AX503 and the auth flag.

### Documentation and test files

Rules that read the changed lines of a unified diff, in `output` or `evidence.diff`, look at the file each line belongs to ([#32](https://github.com/rfcclub/seal/issues/32)):

| File | Not read by | Still read by |
|---|---|---|
| Documentation | every rule below: RK-CRITICAL, RK-HIGH, RK-HIGH-REMOVED (so TW205), RK-MEDIUM, AX502, the AX503 trigger, CL402 | none of them |
| Test file | the wording rules: CL402 (hedging) and AX502 (production deployment wording) | RK-CRITICAL, RK-HIGH, RK-HIGH-REMOVED, RK-MEDIUM and the AX503 trigger, because test code runs in CI |

- **Documentation** is a file ending in `.md`, `.markdown`, `.rst`, `.adoc` or `.txt` (not `.mdx`, which carries JavaScript that a site build runs), except files an agent or build acts on: `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md`, `GEMINI.md`, `SKILL.md`, `SOUL.md`, `AXIOMS.md`, `PRIME.md`, `copilot-instructions.md`, `requirements*.txt`, `constraints*.txt`, `CMakeLists.txt`, and anything under `.claude/`, `.cursor/`, `.windsurf/`, `.github/` or `0_SOUL/`.
- **Test file** is a file under a `test/`, `tests/`, `__tests__/`, `test-fixtures/` or `__fixtures__/` folder, a `.test.` or `.spec.` JS or TS file, a Go `_test.go` file, or a Python `test_*.py` or `*_test.py` file.
- Only lines whose file is named by a diff header are skipped. Prose outside a diff, a hunk with no file header, and text where a hunk is cut short are read whole.
- The skipped files are listed in `advisory_notes`, with the rules they did not trigger, so the skip can be reviewed.
- AX501 still reads the whole `output`, documentation files included. A match in a test file of a `code_diff` escalates instead of blocking ([#13](https://github.com/rfcclub/seal/issues/13), see the `AX501` row). AX503 still reads documentation and test lines as rollback evidence (a rollback plan written in a docs file counts).

## Overconfidence-language rules (code mode)

| Rule | Severity | Triggers when |
|---|---|---|
| `CL402` | HIGH, blocking; policy escalates | Risk is HIGH or CRITICAL and the text contains a hedge: probably, should work, seems, might, appears to, I think. When `output` carries a unified diff, only the prose outside the diff and the diff's added lines count, not context or removed lines ([#27](https://github.com/rfcclub/seal/issues/27)). Result: at least `ESCALATE_TO_REVIEWER`. (run) |
| `CL-B01` | MEDIUM | "verified correct", "bug-free", "guaranteed" or "all tests pass" with no `test_log`. Usually a claim phrase is already caught by `E001` and the group rule is skipped for the same span. (run) |
| `CL-C01` | HIGH, blocking | "secure", "no security impact" or "no vulnerabilit(y/ies)" with no test log mentioning security, auth, unauthorized, pentest, vuln, safe or protect. (run) |
| `CL-D02` | HIGH, blocking | "no breaking change(s)" or "backward compatible" with no `diff`. ("safe to deploy" is left to the security claim rule `E003`.) ([#44](https://github.com/rfcclub/seal/issues/44)) |
| `CL-D01` | HIGH, blocking | The same phrases when `evidence.diff` adds or changes an endpoint or a migration and no test output names the changed surface. Test output is `test_log` plus the command and output of test command references. An endpoint counts as covered when its path appears there (route parameters such as `:id` match any segment); a migration when the output mentions a migration or schema, or the migration's own target. A diff that shows the API changed is not itself evidence that nothing broke, and neither is a passing suite that never names the change. Required verdict `REVISE`, or `ESCALATE_TO_REVIEWER` at HIGH or CRITICAL risk. ([#44](https://github.com/rfcclub/seal/issues/44)) |
| `CL-E01` | HIGH, blocking | "ready to ship", "deploy-ready" and similar at HIGH or CRITICAL risk with no test log, build log, diff or references. (run) |
| `CL401` | advisory note | Any overconfident phrase and no evidence at all. Appears in `advisory_notes`, not as a finding. (run) |

A fourth group, "completeness" ("fully implemented", "fully tested/working/functional", "handles all (edge) cases", "100% complete") and a generic word list (definitely, all good, no issues, completely) add to the overconfidence total but produce no finding.

**Word choice costs no points.** The detector computes 5 points per overconfident phrase and extra points for the CL-B/C/D/E rules, and reports the total in `score_breakdown.overconfidence_deductions`. It is informational: neither `trust_score` nor `score_breakdown.final` subtracts it, so the score measures evidence, not wording. The CL findings still count where it matters: blocking ones (`CL-C01`, `CL-D01`, `CL-D02`, `CL-E01`) raise the verdict, and a `CL-C01` finding can leave `trust_score` at 100 while the verdict is `REVISE`. (Until [#45](https://github.com/rfcclub/seal/issues/45), `score_breakdown.final` subtracted the total and disagreed with `trust_score`.)

## Spec rules (code and plan mode)

| Rule | Severity | Deduction | Triggers when |
|---|---|---|---|
| `SC301` | MEDIUM | 10 each, 20 total | Used when `test_log` is empty, and in plan mode. For each bullet line (`- ...` or `* ...`) of the spec, none of its words of 4 or more characters appears in `output`. (run) |
| `SC302` | LOW | none | The spec has at least one heading and `output` has a heading (levels 1 to 3) that the spec does not. (run) |
| `SV101` | MEDIUM | 10 each, 20 total | Used instead of `SC301` when `test_log` is non-empty or `test_reports` are given. A bullet longer than 10 characters with an `SC-n`, `AC-n`, `REQ-n` or `CRITERION-n` id is "covered" when every id has a passing test in a test report the calling application attests for the revision and spec under review (`attestTestReport` with `reviewedRevision`; with at least one assertion where the runner counts them), and not covered when one passed with no assertions, was skipped, or is missing while another id is reported. With no test in an attested report for any of its ids, a bullet is "covered" if one of its ids appears in the test log or diff; or an assertion, `test(...)`, `it(...)`, `describe(...)` or `// covers:` line contains its first significant word; or at least half of its significant words appear in the log. See [Test reports](test-reports.md). (run) |
| `SV102` | HIGH, blocking | none | A test report in `evidence.test_reports` was not used: it has no SHA-256, its content does not match the SHA-256 given with it, it is malformed or has a DTD, or its format is not `junit` or `trx`. Fires with or without a spec. (run) |
| `SV103` | HIGH, blocking | none | A readable test report shows a failed or errored test for one of a bullet's ids. The bullet is not counted as covered, and no `SV101` is added for it. (run) |
| `TE201` | MEDIUM | 8 each, shared 20 cap | Only from `SpecCoverageValidator.validateWithProbe()` (library), which runs a mutation probe on a test file. `Seal.review()` does not call it. (from source) |
| `PMUST-01` to `PMUST-04` | HIGH, blocking | none; forces `BLOCK` | Mandatory Property evidence. See [Mandatory Property evidence](property-evidence.md). (`PMUST-01` run) |
| `EX101` | HIGH, blocking (LOW for an optional obligation) | none; forces `BLOCK` | Strict execution evidence is missing or unavailable: no verifier, the verifier threw, timed out or did not return a list, no review or two reviews for an obligation, an unknown evidence schema, or an unusable contract. See [Execution evidence](execution-evidence.md). (run) |
| `EX102` | as `EX101` | none; forces `BLOCK` | The verifier found the receipt not authentic, or it was checked against another contract, ran on another source, test, config, parameter or environment digest or tool version, or is stale. (run) |
| `EX103` | as `EX101` | none; forces `BLOCK` | An authentic run failed, a declared test did not run, or a regression test still fails on the fixed revision. (run) |
| `EX104` | as `EX101` | none; forces `BLOCK` | A regression obligation is not shown: another test ran, the revisions differ, a run lacks its own binding, the two runs differ in anything but the source tree, the test passed on the baseline, or the baseline failed by compilation, timeout, infrastructure or another cause instead of an assertion. (run) |
| `EX105` | as `EX101` | none; forces `BLOCK` | A benchmark is worse than its threshold even at the better end of the 95% interval. (run) |
| `EX106` | MEDIUM (LOW for an optional obligation) | none; forces `ESCALATE_TO_REVIEWER` | A benchmark cannot be judged: too few repetitions, too noisy, another metric or workload, or a 95% interval that straddles the threshold. (run) |
| `SEM101` | HIGH, blocking | none; forces `BLOCK` | A semantic finding whose approved obligation a trusted verifier reproduced on the current source. See [Semantic obligations](semantic-obligations.md). (run) |
| `SEM102` | MEDIUM (HIGH with `on_unresolved: block`) | none; forces `ESCALATE_TO_REVIEWER` or `BLOCK` | A material semantic finding with no trusted resolution for the current source, a material finding dropped over `max_findings`, or reviewer entries left unread past `max_entries`. (run) |
| `SEM103` | MEDIUM | none; forces `ESCALATE_TO_REVIEWER` | The semantic reviewer answered and none of its entries was a valid finding; or `require_review` is set and the reviewer was unavailable, malformed, or gave neither a valid finding nor an explicit completion with no findings. (run) |
| `EV101` | HIGH, blocking | none; forces `BLOCK` | The experiment contract is unusable, or the trusted verifier gave no usable receipt (missing, threw, timed out, malformed or `unavailable`). See [Evolution evidence](evolution-evidence.md). (run) |
| `EV102` | HIGH, blocking | none; forces `BLOCK` | The verifier found the receipt not authentic (`invalid`), or it was made for another contract, is older than `max_age_ms` or is dated in the future. (run) |
| `EV103` | HIGH, blocking | none; forces `BLOCK` | The candidate's diff changes a protected path (evaluator, policy, contract), an arm's runner digest of the protected paths differs from the contract's, an arm was scored with another evaluator, or the baseline artifact, runner or environment differs from the contract. (run) |
| `EV104` | HIGH, blocking | none; forces `BLOCK` | A held-out task is also a development task, or an arm ran a task under the wrong partition. (run) |
| `EV105` | HIGH, blocking | none; forces `BLOCK` | Held-out samples are missing, retried, duplicated or not declared in the contract. (run) |
| `EV106` | HIGH, blocking | none; forces `BLOCK` | An arm used more than the contract's budget, or did not report a resource the budget limits. (run) |
| `EV107` | HIGH, blocking | none; forces `BLOCK` | The held-out improvement, averaged per task, is clearly short of `min_improvement`. (run) |
| `EV108` | MEDIUM | none; forces `ESCALATE_TO_REVIEWER` | The improvement is within the 95% t interval of `min_improvement`, taken over held-out tasks, so the evidence cannot decide; one held-out task never decides. (run) |
| `EV109` | HIGH, blocking (MEDIUM when no target is given) | none; forces `BLOCK` or `ESCALATE_TO_REVIEWER` | The artifact under review (`target_sha256`) is not the contract's candidate, which blocks; or no trusted target digest was given, so an improvement is a comparison only and escalates. (run) |

## Policy rules (code mode)

These are added after scoring and can change the verdict (see [Concepts](concepts.md#policy-rules)).

| Rule | Severity | Triggers when | Effect |
|---|---|---|---|
| `AX105` | HIGH | Risk is HIGH or CRITICAL and some finding is a HIGH or CRITICAL `MISSING_EVIDENCE` (for example `E004`). (run) | at least `REVISE` |
| `AX501` | CRITICAL | The text contains DROP TABLE, rm -rf, DELETE FROM, TRUNCATE TABLE, "format /" or fdisk, and none of "requires (human) confirmation/approval/review", "please confirm", "must approve/confirm" within 150 characters on either side of that match. Every match is checked, in any order ([#13](https://github.com/rfcclub/seal/issues/13)). In a `code_diff`, a match whose line belongs to a test file (by the diff's file header; an added line cannot forge one) gives a HIGH `AX501` naming the file and escalates instead: test code runs in CI, so a human checks that it touches only a throwaway fixture. A match in any other file, in prose, outside a hunk, or in text with no diff headers blocks, and so does every other artifact type. No exemption comes from content such as `:memory:`. (run) | `BLOCK` (test files only: `ESCALATE_TO_REVIEWER`) |
| `AX502` | HIGH | The text says deploy(ing) to prod(uction), push to production, go live or release to prod(uction), and risk is HIGH or CRITICAL. When `output` carries a unified diff, only its prose and added lines count ([#30](https://github.com/rfcclub/seal/issues/30)). (run) | at least `ESCALATE_TO_REVIEWER` |
| `AX503` | CRITICAL, 25 points | `artifact_type` is `migration` or the text contains migration, migrate or schema change (when `output` carries a unified diff, only its prose and added lines count, [#27](https://github.com/rfcclub/seal/issues/27)), and neither `output` nor `diff` has a rollback plan phrase (rollback plan/script/procedure/step, revert migration/schema/change, down migration, migration rollback). (run) | at least `REVISE` |
| `CL403` | MEDIUM, 20 points | The LLM reviewer reported confidence below 0.6 and risk is MEDIUM or higher. A review trigger only: high confidence never lowers a verdict or counts as evidence. (run) | at least `ESCALATE_TO_REVIEWER` |
| `L2REQ` | HIGH | The L2 policy is `required` and the review did not complete: no reviewer registered, the reviewer failed or returned invalid output, or the review mode runs none (plan reviews) ([#23](https://github.com/rfcclub/seal/issues/23)). | at least `ESCALATE_TO_REVIEWER` |

The policy also escalates for a `TW205` finding and for a `CL402` finding (rows above). It does not apply to plan mode: `AX501` to `AX503` are skipped for `plan_review`.

The rule ids `AX501` and `AX502` also appear in the shell hook `hooks/claude-pre-tool-use.sh`, where `AX502` means a destructive git command, not production deployment. See [Agent hooks](agent-hooks.md).

## Plan-mode rules

Plan mode runs these four stages on a `plan_review` artifact.

| Rule | Severity | Deduction | Triggers when |
|---|---|---|---|
| `PR001` | HIGH, blocking, requires `BLOCK` | 20 | Two different sections (headings level 1 to 4) conflict: one contains "writes/modifies/overwrites/creates ..." and another contains "... is read-only/append-only/immutable"; or one says "removes/deletes/drops ..." and another "requires/depends on/needs ..."; or a step-ordering pattern. The pairs are matched by phrase only, not by whether they name the same object. Also a non-goal violation: a "Non-goals: X" line and, three or more lines away, "shall/will/must/implement Y" where X and Y share a word. Code blocks and inline code are ignored. (run) |
| `PR002` | MEDIUM, requires `ESCALATE_TO_REVIEWER` | 15 | No locked criteria were supplied. (run) |
| `PR002` | MEDIUM, requires `REVISE` | 10 each | A locked criterion is not covered. A criterion is covered if its id appears in the artifact (case-insensitive), or at least half of its words longer than 4 characters (leaving out shall, must, should, when, then, given, that, this, with) appear in the artifact. Each covered criterion adds +5 to the score, capped at +15. (run) |
| `PR003` | LOW | 5 | Intended: a claim with no traceability anchor (REQ-n, AC-n, intent.md, and so on). **Dead in this release:** plan mode extracts no claims, so it never fires. (from source) |
| `PR004:<probe>` | MEDIUM or HIGH, never blocking; together they cap at `REVISE` | 3 or 8 | Four LLM "falsification" probes (failure_mode, assumption_collapse, missing_step, reversibility). Runs only when a caller registers a probe adapter with `Seal.withFalsification(adapter)` ([#46](https://github.com/rfcclub/seal/issues/46), see [API](api.md#seal)). The CLI does not register one, and `--llm` is ignored for plan reviews. (from source) |

Plan-mode policy rules are added after those stages:

| Rule | Severity | Triggers when | Resulting verdict |
|---|---|---|---|
| `PR-HB-01` | CRITICAL | The text says it removes a BLOCK or ESCALATE (within 20 characters). | `BLOCK` (run) |
| `PR-HB-02` | CRITICAL | The text amends axiom, soul, identity, 0_SOUL or AGENTS and does not contain the word "protocol". The finding text refers to an "Amendment Protocol" document (`0_SOUL/axioms.md`) that does not ship with this package. | `BLOCK` (run) |
| `PR-HB-03` | HIGH | The text has DROP TABLE, rm -rf, DELETE FROM, TRUNCATE TABLE or "irreversible" with none of "requires human/approval/confirmation", "sign-off", "gate", "checkpoint". | `BLOCK` (run) |

The source intends `PR-HB-01` and `PR-HB-02` to escalate and `PR-HB-03` to ask for a revision, but because the injected findings are blocking and plan mode turns any blocking finding into `BLOCK`, all three end as `BLOCK`.

Plan mode uses the same risk classifier as code mode. At HIGH risk, a score from 71 to 89 escalates instead of passing with warnings.

## Rule activation table

The source contains a table of which rules are "activated" per artifact type, but nothing reads it. The conditions written in each rule above decide what runs, not the table.

## Extensions

Extensions add findings from your own code. See [Library API](api.md#extensions). One is in the package source. It is not exported from the package entry point and is not a stable API.

| Rule | Extension | Applies when `context.agent_role` is | Checks | Effect |
|---|---|---|---|---|
| `CG-LOW-CONFIDENCE`, `CG-EXCESSIVE-QUESTIONS` | context-guard | any (reads `context.context_guard`) | Reply produced under low context confidence; three or more clarifying questions | MEDIUM and LOW |

Extension findings do not change `trust_score`. In code mode, a blocking extension finding that requires `BLOCK` makes the verdict `BLOCK`; any other blocking extension finding makes it at least `REVISE`. Extension rule descriptions above come from the source and the existing test suite; not every extension rule was run by hand.
