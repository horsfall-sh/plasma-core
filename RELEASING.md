# Releasing

A publication is any push of new release content to the public repository. Each one has:

1. a version bump, set once in the workspace `Cargo.toml` (the lock files follow);
2. a dated changelog entry in [CHANGELOG.md](CHANGELOG.md), `## [X.Y.Z] - YYYY-MM-DD`;
3. a signed, annotated tag `vX.Y.Z` on the released commit;
4. a GitHub release for that tag, with the changelog entry as its notes.

## Which change bumps what

| Change | Bump |
|---|---|
| The wire format changes, so that older peers cannot interoperate | MAJOR |
| Features are added over the same wire | MINOR |
| A fix, or a change to documents, checks or build only | PATCH |
| A version to be proven in use before it is final | `X.Y.Z-rc.N`; a defect found in it is fixed in `rc.N+1` |

MAJOR is the wire version (see [CHANGELOG.md](CHANGELOG.md)); a test holds the two equal.

## Wording

Commit messages and pages on `integration/next` say "the maintainer" and "a reviewer", not the
name of a person or an agent. The licence files keep the licensor's name.

## A published tag is permanent

A published tag never moves, is never deleted and its version is never used again. A bad
release is fixed by the next version.

## Before the tag

1. Every check and review has passed on one commit, the one to be tagged.
2. On that commit, run `ci/release-check.sh <remote published to>`. It refuses a version that
   already has a tag, here or on that remote, and a version with no dated changelog entry.
3. Tag that commit and no other: `git tag -s vX.Y.Z <commit>`.
4. `./ci.sh` on the tagged commit also checks that the tag matches `Cargo.toml`.
