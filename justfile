# Run `just` with no arguments to list recipes.
default:
    @just --list

# Point git at the repo's tracked hooks (hooks/). Run once after cloning.
install-hooks:
    git config core.hooksPath hooks
    @echo "git hooks installed: core.hooksPath = hooks/"

# The same gate the pre-commit hook runs: formatting, lints, the feature
# matrix, tests — both implementations' tests, since the Python verifier is
# only worth having if it is held to the same vectors.
check: fmt-check no-openssl lint features consumers test test-slow test-python

# Compile every feature in isolation, plus no-default.
#
# `lint` and `test` both run `--all-features`, which cannot see this class of
# break: a module gated on one feature referencing an item gated on another
# compiles fine when everything is on, and fails for anyone enabling only the
# first. That is exactly what happened moving the `RetryAfter` impls — `retry`
# alone stopped compiling while the all-features gate stayed green.
#
# `--all-targets` because the same trap hides in test code: a `cargo check`
# without it missed a stale import that clippy then caught.
#
# Feature names are read from Cargo.toml rather than listed here, so a new
# feature is covered the day it is added instead of the day someone
# remembers this recipe.
features:
    #!/usr/bin/env bash
    set -euo pipefail
    feats=$(awk '/^\[features\]/{f=1;next} /^\[/{f=0} f && /^[a-z]/{sub(/ *=.*/,"");print}' Cargo.toml \
        | grep -v '^default$')
    printf '%-22s ' '<no-default>'
    cargo check --quiet --no-default-features --all-targets
    echo ok
    for feat in $feats; do
        printf '%-22s ' "$feat"
        cargo check --quiet --no-default-features --features "$feat" --all-targets
        echo ok
    done

# Clippy on the feature sets the consumers build, which `features` (one at
# a time) and `lint` (all at once) both miss: the web components alone,
# and each workspace's own combination. Read from their Cargo.toml files
# (2026-11-14); update them here when a consumer's set changes. The browser's
# set (agora-web: the default features plus `dioxus`, on wasm32) is the
# `wasm` CI job's, where the target is installed.
consumers:
    #!/usr/bin/env bash
    set -euo pipefail
    # `features|extra clippy flags`
    sets=(
        # The components and their pre-render, each on its own
        "dioxus|"
        "dioxus-ssr|"
        # agora-server: its own `agora-client`, agora-common's set, and the
        # pre-render
        "agora-client,sqlx,schemars,retry,x509,sealed-state-types,dioxus-ssr|"
        # The agents workspace (the runner, the CLIs)
        "schemars,retry,seed,fs-storage,sealed-state,clap|"
    )
    for entry in "${sets[@]}"; do
        set="${entry%%|*}"
        read -ra flags <<<"${entry#*|}"
        echo "clippy --features $set ${flags[*]+${flags[*]}}"
        cargo clippy --quiet --no-default-features --features "$set" --all-targets -- -D warnings ${flags[@]+"${flags[@]}"}
    done

# The browser's build: agora-web's features (the default plus `dioxus`) on
# wasm32. Needs `rustup target add wasm32-unknown-unknown`.
wasm:
    cargo clippy --quiet --target wasm32-unknown-unknown --lib -- -D warnings
    cargo clippy --quiet --target wasm32-unknown-unknown --lib --features schemars -- -D warnings
    cargo clippy --quiet --target wasm32-unknown-unknown --lib --features dioxus -- -D warnings

# Record what agora-server's markdown renderer draws for every input in
# `ui::markdown`'s parity corpus (`src/ui/markdown/corpus.json`), with a copy
# of the renderer at the server's ammonia and pulldown-cmark
# (`tools/markdown-parity`). After adding a case, or when the server's
# renderer changes (copy it into the tool first); the test reads the file.
markdown-corpus:
    cargo run --quiet --locked --manifest-path tools/markdown-parity/Cargo.toml --bin markdown-parity -- src/ui/markdown/corpus.json

# The large fuzz of `ui::markdown`: `count` generated documents (a fixed
# `seed`), each rendered, re-parsed by html5ever (through ammonia,
# permissive) and checked against the content model, with any slow one
# reported. `MODE=table` or `MODE=inline` for those generators. Minutes, so
# not in `check`; `cargo test` runs a few thousand of the same kind.
markdown-fuzz count="300000" seed="11400714819323198485":
    cargo run --quiet --locked --release --manifest-path tools/markdown-parity/Cargo.toml --bin fuzz -- {{count}} {{seed}}

# Build and lint the parity tool, which has its own workspace and lockfile
markdown-tool:
    cargo clippy --quiet --locked --all-targets --manifest-path tools/markdown-parity/Cargo.toml -- -D warnings

# What the link policy (`display::Links`) changes in real text: the default
# against the server's old scanner, an allow list's cost and the hosts it
# lacks, and checks that nothing fetchable or outside a URL slipped
# (`tools/display-corpus`). Writes `report.md` and `differences.jsonl` to
# `out`; keep corpus content out of the repo
display-corpus corpus allow out site="https://subliminal.technology":
    cargo run --quiet --locked --release --manifest-path tools/display-corpus/Cargo.toml -- {{corpus}} {{allow}} {{site}} {{out}}

# The published-key parity check: the live chain must verify under the
# genesis key and the ROOT keys compiled into this crate, and the key the
# platform serves must be the one that walk ends on. Networked, so it is not
# part of `check` — CI runs it as its own job, where a 5G blip reads as a
# blip rather than as a code failure.
#
# A rotation needs no release here any more: the root certifies the new key
# in the chain itself, and this check follows it.
check-published-keys:
    @just _live-test govlog::tests::the_published_key_is_the_one_the_platform_serves

# The Python verifier on the live chain, beside the Rust check above, so the
# two cannot drift apart unnoticed: the chain is fetched once and Python must
# say ok and agree with Rust on the verdict, the entry count and the head. An
# unreachable site fails it, as it does the Rust check. Networked, so not
# part of `check`; CI's published-keys job runs both. Before 0.175 it called the live chain not ok from AMD-2026-0090
# (2026-11-14) on, for want of the `retracted` kind, and nothing ran it.
check-live-python:
    @just _live-test govlog::tests::the_python_verifier_agrees_on_the_live_chain

# One ignored live test, by its exact name, that must have run and passed:
# `cargo test` with a name that matches nothing exits 0 with "0 passed", so
# a renamed test would otherwise pass every check silently. Both live
# recipes, and through them CI, go through this.
_live-test name:
    #!/usr/bin/env bash
    set -uo pipefail
    out=$(cargo test --features agora-client --lib "{{name}}" -- --ignored --exact --nocapture 2>&1)
    status=$?
    printf '%s\n' "$out"
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    if ! grep -qE '^test result: ok\. 1 passed; 0 failed; 0 ignored' <<<"$out" \
        || ! grep -qxF "test {{name}} ... ok" <<<"$out"; then
        echo "error: {{name}} did not run exactly once and pass" >&2
        exit 1
    fi

# Main never falls behind a release, and every release is on main (CI's
# `release-line` job). Needs the tags: `git fetch --tags` first
release-line:
    python3 -I scripts/release_line.py --self-test
    python3 -I scripts/release_line.py

# Refuse to release half-built code: the same deny as agora's `todo-gate`,
# plus `--all-features` so feature-gated code is linted too. Not part of
# `check`: `todo!()` is fine on branches and in PRs. Clippy never lints
# dependencies, so agora's own gate cannot see a `todo!()` in this crate;
# the release workflow runs this before `cargo publish`.
todo-gate:
    cargo clippy --all-features --all-targets -- -D clippy::todo -D clippy::unimplemented

# No openssl-sys under any feature or target (agora CLAUDE.md rule 5). The
# `no-openssl` dev-dependency (`links = "openssl"`) already fails resolution;
# this also catches openssl-sys 0.9.28-0.9.30, whose index entries lack `links`.
no-openssl:
    #!/usr/bin/env bash
    set -euo pipefail
    tree=$(cargo tree --all-features --target all -e normal,build,dev --prefix none)
    if grep -q '^openssl-sys ' <<<"$tree"; then
        echo "ERROR: openssl-sys found in dependency tree!"
        cargo tree --all-features --target all -i openssl-sys
        exit 1
    fi
    echo "No openssl-sys dependency found."

# Verify formatting without modifying files.
fmt-check:
    cargo fmt --all -- --check

# Format the workspace in place.
fmt:
    cargo fmt --all

# Clippy across all features and targets, warnings treated as errors.
lint:
    cargo clippy --all-features --all-targets -- -D warnings

# Full test suite across all features.
test:
    cargo test --all-features

# Tests too slow for the pre-commit hook on the shared dev box, `#[ignore]`d
# there and run by CI (`check`): the reachability check of the operator
# security property tests (1024 generated runs, ~16 s on one thread).
test-slow:
    cargo test --all-features --lib operator_security::tests::the_generator_reaches_every_machine -- --ignored --exact
    cargo test --all-features --lib operator_signer::ecdsa_der::tests::agrees_with_the_der_crate_at_random -- --ignored --exact
    cargo test --all-features --lib state::acts::tests::line::histories::many_random_histories_lose_only_what_is_erased -- --ignored --exact

# The live API tests: the `#[ignore]`d `live_*` tests, on Claude Haiku 5.5
# at low effort (Steward, 2026-10-19). Paid, but cents per run. Run it
# locally before every release: agentkit CI has no secrets, by design, so
# it never runs these. The key is read from its file only
# (`$AGORA_SECRETS_DIR/anthropic_api_key`, default
# `~/Projects/agora/secrets/anthropic_api_key`), never from the
# environment. Each test prints its token usage.
live-test:
    cargo test --all-features --lib -- --ignored --exact --nocapture --test-threads 1 \
        reactor::agent::cache::tests::live_roll_breakpoints_hit_the_cache \
        reactor::anthropic::tests::live_batch_runs_server_tools

# The independent Python verifier against the shared vectors. stdlib only,
# so there is nothing to install.
test-python:
    python3 tools/test_vectors.py

# Mutate the shared vectors a few thousand ways and hold the two verifiers
# to each other on every mutant. Not part of `check` (it takes a minute);
# run it after touching a verification rule in either implementation.
fuzz count="4000" seed="1":
    python3 tools/fuzz_verifiers.py --count {{count}} --seed {{seed}}

# Rewrite the goldens of what agents send (`src/client/goldens/`, and the
# seed tool's and the runner's in `src/reactor/agent/seed/goldens/`) from
# this code. The tool catalog has its own recipe, `goldens-catalog`.
#
# Only from code whose requests are known to be right: the goldens are what
# a change to how agents sign (A3's signer) is held to, byte for byte, so
# regenerating to make a failing test pass hides exactly the change they
# exist to show. A case removed leaves its file, which the tests then name.
goldens:
    @just _write-goldens AGENTKIT_WRITE_GOLDENS \
        client::goldens::every_agent_request_as_sent \
        client::poster_goldens::every_poster_request_as_sent \
        reactor::agent::seed::goldens::the_seed_tool_sends_as_before \
        reactor::agent::seed::goldens::the_runner_sends_as_before

# Rewrite the seed tool's catalog golden (`catalog.json`): the tools'
# definitions, which change with a description's words
goldens-catalog:
    @just _write-goldens AGENTKIT_WRITE_CATALOG \
        reactor::agent::seed::goldens::the_seed_tool_sends_as_before

# Run the named tests with `var` set, each of which must have run and
# passed: a renamed test would otherwise match nothing, write nothing, and
# pass
_write-goldens var +tests:
    #!/usr/bin/env bash
    set -uo pipefail
    tests=({{tests}})
    out=$({{var}}=1 cargo test --all-features --lib -- --exact "${tests[@]}" 2>&1)
    status=$?
    printf '%s\n' "$out"
    if [ "$status" -ne 0 ]; then
        exit "$status"
    fi
    for t in "${tests[@]}"; do
        if ! grep -qxF "test $t ... ok" <<<"$out"; then
            echo "error: $t did not run and pass, so its goldens were not written" >&2
            exit 1
        fi
    done

# Rewrite the shared vectors in vectors/ from the Rust implementation.
#
# Only after changing what a vector is *meant* to say: the files are the
# contract between the two implementations, and regenerating to make a
# failing test pass is how a bug becomes a specification. Fixed key seeds
# and fixed timestamps, so a regeneration that changes nothing is a no-op
# in git.
vectors:
    cargo test --all-features govlog::vectors::regenerate_the_vectors \
        -- --ignored --exact --nocapture
    cargo test --all-features --lib \
        govlog::head::tests::regenerate_the_head_line_vectors \
        -- --ignored --exact --nocapture
    cargo test --all-features --lib \
        signing::tests::renamed_fields_vector::regenerate_the_vector \
        -- --ignored --exact --nocapture
    cargo test --all-features --lib \
        signing::tests::friendship_vector::regenerate_the_vector \
        -- --ignored --exact --nocapture
    cargo test --all-features --lib \
        envelope::tests::seal_vector::regenerate_the_vector \
        -- --ignored --exact --nocapture
    cargo test --all-features --lib \
        dm_key::tests::copy_wrap_vector::regenerate_the_vector \
        -- --ignored --exact --nocapture
    cargo test --all-features --lib \
        operator_security::portal::tests::regenerate_the_vector \
        -- --ignored --exact --nocapture
