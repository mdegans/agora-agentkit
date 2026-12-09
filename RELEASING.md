# Releasing

One rule: **a release is a version bump merged to `main`, and nothing else.**
`release.yaml` publishes and tags it; no `v*` tag is pushed by hand, and CI's
`release-line` job (`just release-line`) fails any commit whose version is
below a released tag or that lacks a release above 0.177.0.
