# Releasing seal

A release is a GitHub milestone, not an issue. The milestone says what goes into
the release, and closing it is the decision to release.

1. Create a milestone named after the next version, with a leading `v`:
   `v0.6.0-beta.3`, or a version without a pre-release part for a stable release.
2. Put the issues and pull requests that belong in the release on that milestone.
   Move anything that will not make it to a later milestone.
3. On master, set `version` in `package.json` to the same version, without the `v`.
4. Close the milestone once it has no open issues or pull requests.

## How a release runs

Closing the milestone runs the Release workflow (`.github/workflows/release.yml`), which
calls `scripts/release-milestone.sh`. It releases the commit that was at the tip of master
when the milestone closed, even if master moves on while the job waits to start.

It stops with an error, and releases nothing, when:

- the milestone title is not `v` plus the version in `package.json` at that commit,
- the milestone still has an open issue or pull request,
- a tag with that name already exists and points to a different commit.

A milestone whose title is not a version (for example `forge prep`) is skipped
without error, so milestones can still be used for planning.

When the checks pass, the workflow builds and tests the commit, packs `seal-gate`, pushes the tag and
fills a draft GitHub Release whose notes list the milestone's closed issues and pull
requests, with the tarball and its sha256 attached and checked. Only then does it publish the release. A version with a pre-release part
(`-beta.3`) is marked as a pre-release.

### When a release fails

Every step can be rerun. A tag that already points to the same commit is reused, a draft
release is filled in again, and a release that is already published is left alone.

- To retry a failed run, use **Re-run failed jobs** on it. It releases the same commit.
- To start a release by hand, run the Release workflow and give it the milestone title
  and the full commit SHA to release. To finish a half-done release, give the commit its
  tag points to.

The release steps are tested in `scripts/test-release-milestone.sh` (run in CI), against a
local git remote and a fake GitHub API.

Publishing to npm is off. The step is in the workflow, commented out, and stays that
way until the owner decides to publish.

## Releasing together

Orca, seal, hammerhead and pilotfish release as one train. Each repo keeps its own
version number, and each train has one milestone in every repo. The milestone
description names the other three milestones of the same train, for example:

| Repo | Milestone |
|---|---|
| [orca](https://github.com/rfcclub/orca/milestones) | v1.7.0-beta.3 |
| [seal](https://github.com/rfcclub/seal/milestones) | v0.6.0-beta.3 |
| [hammerhead](https://github.com/rfcclub/hammerhead/milestones) | v0.5.0-beta.6 |
| [pilotfish](https://github.com/rfcclub/pilotfish/milestones) | v0.2.0-beta.9 |

Release in this order:

1. **seal** and **hammerhead**, in either order. Neither depends on the others.
2. **pilotfish**. It tests against a published orca (a dev dependency), not the one
   being released, so the orca ↔ pilotfish loop does not block it.
3. **orca**, last. Orca bundles the other three from `vendor/`. Before closing orca's
   milestone, replace each vendored tarball with the one attached to that repo's
   GitHub Release for this train. Orca's release refuses to run while a vendored
   tarball has no matching release.

Each release attaches the `npm pack` tarball and its sha256, which is what orca vendors.
When a train ships, open the next milestone in all four repos.
