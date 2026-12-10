# Releasing

One rule: **a release is a version bump merged to `main`, and nothing else.**
`release.yaml` publishes and tags it; no `v*` tag is pushed by hand, and CI's
`release-line` job (`just release-line`) fails any commit whose version is
below a released tag or that lacks a release above 0.177.0.

## What enforces it

The workflow on `main` releases only on a push to `main` (it has no tag
trigger since 0.178.0), and its `publish` job runs in the GitHub environment
`release`. That alone does not stop a release from elsewhere: GitHub runs a
workflow as the pushed commit has it, so a branch that edits `release.yaml`,
or a `v*` tag on a commit from before 0.178.0 (whose `release.yaml` still
releases on tags), would run its own copy. crates.io's trusted publishing
checks the repository and the workflow file's name, not the branch. Two
settings close that, and only the owner can make them:

1. **The `release` environment allows only `main`** (Settings, Environments,
   `release`, Deployment branches and tags: Selected, `main`). A job in that
   environment from any other branch or tag then never starts.
2. **crates.io's trusted publisher for `agora-agentkit` requires the
   environment `release`** (crates.io, the crate's Settings, Trusted
   Publishing, the GitHub entry: Environment `release`). A token is then
   issued only to a job in that environment, so only to `main`.

Both are set (2026-12-09), and the 0.178.0 publish went through them.

**There is no tag ruleset, on purpose.** A ruleset restricting the creation
of `v*` tags would also have to let the `tag` job through, and that job
tags with the workflow's `GITHUB_TOKEN`: the "GitHub Actions" app is not
offered as a bypass actor in this repository's ruleset settings, so the
ruleset would refuse the release's own tag (the version would be on
crates.io but untagged, and the next push to `main` would try to publish it
again). So a `v*` tag can still be pushed by hand. It releases nothing (1
and 2 stop the publish), and `release-line` fails `main` afterwards if the
tag is ahead of `main`'s version or not an ancestor of it: delete the tag.

## The bump itself

A version bump changes four files: `Cargo.toml`, `Cargo.lock`, and the two
tools' lockfiles, which name this crate by path
(`cargo update -p agora-agentkit --manifest-path tools/markdown-parity/Cargo.toml`,
and the same for `tools/display-corpus`). CI's `markdown-tool` job builds
with `--locked` and fails on a stale one; it is not a required check, so
read it before merging (0.179.0 was merged with it red).
