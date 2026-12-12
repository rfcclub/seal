# Releasing seal

A release is a GitHub milestone, not an issue. The milestone says what goes into
the release, and closing it is the decision to release.

1. Create a milestone named after the next version, with a leading `v`:
   `v0.6.0-beta.3`, or a version without a pre-release part for a stable release.
2. Put the issues and pull requests that belong in the release on that milestone.
   Move anything that will not make it to a later milestone.
3. On master, set `version` in `package.json` to the same version, without the `v`.
4. Close the milestone once it has no open issues or pull requests.

Closing the milestone runs the Release workflow (`.github/workflows/release.yml`). It
stops with an error, and releases nothing, when:

- the milestone title is not `v` plus the version in `package.json` on master,
- the milestone still has an open issue or pull request,
- a tag with that name already exists.

A milestone whose title is not a version (for example `forge prep`) is skipped
without error, so milestones can still be used for planning.

When the checks pass, the workflow builds and tests master, packs `seal-gate`, tags
master with the milestone title, and creates a GitHub Release whose notes list the
milestone's closed issues and pull requests, with the tarball and its sha256 attached.
A version with a pre-release part (`-beta.3`) is marked as a pre-release.

To rerun a release, for example after fixing a failed test on master, run the
Release workflow by hand and give it the milestone title.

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
