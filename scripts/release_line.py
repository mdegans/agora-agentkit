#!/usr/bin/env python3
"""Main never falls behind a release, and every release is on main.

Two rules, checked on the commit checked out (a pull request's merge, or
main itself):

1. The crate version in Cargo.toml is at least the highest `v*` tag, by
   semver precedence (0.99.0 < 0.100.0; 0.178.0-rc.1 < 0.178.0).
2. Every `v*` tag above BASELINE is an ancestor of the commit.

BASELINE: 0.176.0 and 0.177.0 were released from side branches off v0.175.0
(2026-12-07/08) and can never be ancestors of main; every other of the 174
tags at the time was (checked over all of them, 2026-12-09).

    scripts/release_line.py            # check HEAD
    scripts/release_line.py --self-test
"""

import os
import re
import subprocess
import sys
import tempfile

BASELINE = "0.177.0"

SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


class Version:
    """A semver version, ordered by precedence (build metadata ignored)"""

    def __init__(self, text):
        m = SEMVER.match(text)
        if not m:
            raise ValueError(f"not a semver version: {text!r}")
        self.text = text
        self.core = tuple(int(m.group(i)) for i in (1, 2, 3))
        self.pre = m.group(4).split(".") if m.group(4) else []

    def key(self):
        # A release ranks above its pre-releases; numeric identifiers rank
        # below alphanumeric ones and compare as numbers
        pre = [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in self.pre]
        return (self.core, 0 if self.pre else 1, pre)

    def __lt__(self, other):
        return self.key() < other.key()

    def __eq__(self, other):
        return self.key() == other.key()

    def __le__(self, other):
        return self < other or self == other

    def __str__(self):
        return self.text


def git(*args, cwd=None):
    return subprocess.run(
        ["git", *args], cwd=cwd, check=True, capture_output=True, text=True
    ).stdout


def crate_version(cargo_toml):
    """`version` in the `[package]` table"""
    table = None
    for line in cargo_toml.splitlines():
        line = line.strip()
        if line.startswith("["):
            table = line
        elif table == "[package]":
            m = re.match(r'version\s*=\s*"([^"]+)"', line)
            if m:
                return Version(m.group(1))
    raise ValueError("no version in Cargo.toml's [package]")


def check(cwd=None, rev="HEAD"):
    """The problems with `rev`, as lines; empty when it is on the line"""
    problems = []
    tags = []
    for name in git("tag", "-l", "v*", cwd=cwd).split():
        try:
            tags.append((Version(name[1:]), name))
        except ValueError:
            problems.append(f"tag {name} is not v<semver>")
    version = crate_version(git("show", f"{rev}:Cargo.toml", cwd=cwd))
    if tags:
        highest, name = max(tags, key=lambda t: t[0].key())
        if version < highest:
            problems.append(
                f"Cargo.toml's version {version} is below the released {name}: "
                f"main must carry every release (bump to {highest} or above)"
            )
    baseline = Version(BASELINE)
    for v, name in sorted(tags, key=lambda t: t[0].key()):
        if not baseline < v:
            continue
        ancestor = subprocess.run(
            ["git", "merge-base", "--is-ancestor", name, rev], cwd=cwd
        ).returncode
        if ancestor != 0:
            problems.append(
                f"{name} is not an ancestor of {rev}: it was released from "
                f"a commit main does not have"
            )
    return problems


def self_test():
    order = ["0.9.0", "0.99.0", "0.100.0", "0.178.0-alpha", "0.178.0-alpha.1",
             "0.178.0-alpha.beta", "0.178.0-beta.2", "0.178.0-beta.11",
             "0.178.0-rc.1", "0.178.0", "1.0.0"]
    vs = [Version(v) for v in order]
    for a, b in zip(vs, vs[1:]):
        assert a < b and not b < a, (str(a), str(b))
    assert Version("0.178.0+build.5") == Version("0.178.0")
    for bad in ["0.178", "v0.178.0", "01.2.3", "0.178.0-"]:
        try:
            Version(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} parsed")
    assert str(crate_version('[workspace]\nversion = "9.9.9"\n[package]\n'
                             'name = "x"\nversion = "0.177.0"\n')) == "0.177.0"

    with tempfile.TemporaryDirectory() as d:
        env_git = ["-c", "user.name=t", "-c", "user.email=t@t", "-c",
                   "commit.gpgsign=false", "-c", "tag.gpgsign=false"]

        def commit(version, msg):
            with open(os.path.join(d, "Cargo.toml"), "w") as f:
                f.write(f'[package]\nname = "x"\nversion = "{version}"\n')
            git(*env_git, "add", "Cargo.toml", cwd=d)
            git(*env_git, "commit", "-q", "-m", msg, cwd=d)

        git("init", "-q", "-b", "main", cwd=d)
        commit("0.175.0", "a")
        git("tag", "v0.175.0", cwd=d)
        # The 2026-12 accident: releases from a side branch
        git("checkout", "-q", "-b", "side", cwd=d)
        commit("0.177.0", "side")
        git("tag", "v0.176.0", cwd=d)
        git("tag", "v0.177.0", cwd=d)
        git("checkout", "-q", "main", cwd=d)
        commit("0.176.0", "main behind")
        problems = check(d)
        assert len(problems) == 1 and "below the released v0.177.0" in problems[0], problems
        commit("0.177.0", "main level")
        assert check(d) == [], check(d)
        # A release above the baseline from a side branch fails, however high
        # main's version
        git("checkout", "-q", "side", cwd=d)
        commit("0.178.0", "side again")
        git("tag", "v0.178.0", cwd=d)
        git("checkout", "-q", "main", cwd=d)
        commit("0.179.0", "ahead")
        problems = check(d)
        assert len(problems) == 1 and "v0.178.0 is not an ancestor" in problems[0], problems
        git("tag", "-d", "v0.178.0", cwd=d)
        # Released from main: fine; 0.99 < 0.100 by number
        git("tag", "v0.179.0", cwd=d)
        commit("0.180.0", "next")
        assert check(d) == [], check(d)
        git("tag", "v0.1000.0-rc.1", "HEAD~1", cwd=d)
        problems = check(d)
        assert len(problems) == 1 and "below the released v0.1000.0-rc.1" in problems[0], problems
        git("tag", "-d", "v0.1000.0-rc.1", cwd=d)
        git("tag", "vjunk", cwd=d)
        assert any("vjunk is not v<semver>" in p for p in check(d))
    print("release_line self-test: ok")


def main():
    if sys.argv[1:] == ["--self-test"]:
        self_test()
        return 0
    if sys.argv[1:]:
        print(__doc__, file=sys.stderr)
        return 2
    problems = check()
    for p in problems:
        print(f"release-line: {p}", file=sys.stderr)
    if not problems:
        print("release-line: ok")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
