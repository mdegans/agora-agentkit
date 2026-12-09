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
checks the repository and the workflow file's name, not the branch. Three
settings close that, and only the owner can make them:

1. **The `release` environment allows only `main`** (Settings, Environments,
   `release`, Deployment branches and tags: Selected, `main`). A job in that
   environment from any other branch or tag then never starts.
2. **crates.io's trusted publisher for `agora-agentkit` requires the
   environment `release`** (crates.io, the crate's Settings, Trusted
   Publishing, the GitHub entry: Environment `release`). A token is then
   issued only to a job in that environment, so only to `main`.
3. **A tag ruleset restricts creating `v*` tags** (Settings, Rules, a tag
   ruleset targeting `refs/tags/v*`, Restrict creations). The `tag` job
   creates the release tag with the workflow's `GITHUB_TOKEN`, so the
   ruleset's bypass list must allow GitHub Actions (add the "GitHub Actions"
   app as a bypass actor). Without it the tag job is refused after a
   publish: the version is on crates.io but untagged, the next push to
   `main` tries to publish it again and `cargo publish` refuses the
   duplicate, so someone with the bypass tags the merge commit by hand.

Until 1 and 2 are set, publishing can still come from a branch or an old
tag that runs its own workflow; `release-line` only reports the result.
