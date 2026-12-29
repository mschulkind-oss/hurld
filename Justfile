set shell := ["bash", "-euo", "pipefail", "-c"]

default:
    @just --list

setup:
    cargo fetch

check: format lint test

check-ci: lint-ci test

format:
    cargo fmt

lint:
    cargo clippy --all-targets -- -D warnings

lint-ci:
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings

test:
    cargo test
    node --test tests/*.test.js
    node --test tools/release-gate/*.test.mjs
    sh scripts/test-changelog-section.sh

check-cli:
    cargo build
    target_dir="$(cargo metadata --no-deps --format-version 1 | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"; \
    goldfish check "${target_dir:-target}/debug/hurld" --level 3 --probes goldfish.json --good-citizen

build:
    make bpf
    cargo build --release

install:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "${YOLO_VERSION:-}" ]; then
        echo "✗ 'just install' is host-only — refusing inside a jail (YOLO_VERSION set)." >&2
        exit 1
    fi
    make install-user

deploy: install
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -n "${YOLO_VERSION:-}" ]; then
        echo "✗ 'just deploy' is host-only — refusing inside a jail (YOLO_VERSION set)." >&2
        exit 1
    fi
    if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
        systemctl --user daemon-reload
        if systemctl --user is-active --quiet hurld.service; then
            systemctl --user restart hurld.service
            echo "Restarted user service hurld.service"
        elif systemctl --user is-enabled --quiet hurld.service; then
            systemctl --user start hurld.service
            echo "Started enabled user service hurld.service"
        else
            echo "hurld.service installed (not enabled); run: systemctl --user enable --now hurld.service"
        fi
    else
        echo "systemctl --user unavailable; skipping hurld.service restart"
    fi
    "${HOME}/.local/bin/hurld" doctor || true

uninstall:
    make uninstall-user

done: check-ci
    @if [ -n "$(git status --porcelain)" ]; then \
        echo "Working tree is dirty:" >&2; \
        git status --short >&2; \
        exit 1; \
    fi

last-release:
    @git tag --list 'v[0-9]*' --sort=-v:refname | head -1

[positional-arguments]
release *args:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ "$#" -gt 0 ]; then
        echo "error: just release takes no arguments; it reads the newest dated section in CHANGELOG.md" >&2
        exit 2
    fi
    if [ -n "$(git status --porcelain)" ]; then
        echo "error: working tree is dirty; commit or stash changes before releasing" >&2
        exit 1
    fi
    branch=$(git symbolic-ref --short HEAD 2>/dev/null || true)
    if [ "$branch" != "main" ]; then
        echo "error: must release from main (current branch: ${branch:-detached})" >&2
        exit 1
    fi
    version=$(sh scripts/release-version.sh)
    cargo_version=$(awk '
        /^\[package\]/ { in_pkg=1; next }
        /^\[/ { in_pkg=0 }
        in_pkg && /^version[[:space:]]*=/ {
            gsub(/^[^"]*"|".*$/, "")
            print
            exit
        }
    ' Cargo.toml)
    if [ "$cargo_version" != "$version" ]; then
        echo "error: Cargo.toml version ($cargo_version) does not match CHANGELOG.md version ($version)" >&2
        exit 1
    fi
    sh scripts/changelog-section.sh "$version" >/dev/null
    tag="v$version"
    git fetch origin main --tags
    head_sha=$(git rev-parse HEAD)
    origin_sha=$(git rev-parse origin/main)
    if [ "$head_sha" != "$origin_sha" ]; then
        echo "error: HEAD ($head_sha) does not match origin/main ($origin_sha)" >&2
        exit 1
    fi
    if git rev-parse "$tag" >/dev/null 2>&1; then
        tag_sha=$(git rev-parse "$tag^{commit}")
        if [ "$tag_sha" != "$head_sha" ]; then
            echo "error: tag $tag already exists at $tag_sha (HEAD is $head_sha)" >&2
            exit 1
        fi
        echo "Tag $tag already points to HEAD ($head_sha); resuming release-request.yml dispatch..."
    fi
    gh workflow run release-request.yml --ref main -f sha="$head_sha"
    echo "Dispatched release-request.yml for $tag at $head_sha"
