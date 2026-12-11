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

check-cli:
    cargo build
    goldfish check ./target/debug/hurld --level 3 --probes goldfish.json --good-citizen

build:
    make bpf
    cargo build --release

install:
    make install-user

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

release version: check-ci
    @if [ -n "$(git status --porcelain)" ]; then \
        echo "Refusing to release from a dirty working tree." >&2; \
        exit 1; \
    fi
    git tag -a "v{{version}}" -m "Release v{{version}}"
    git push origin "v{{version}}"
