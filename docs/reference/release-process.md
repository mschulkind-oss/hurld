---
status: current
---

# Release Process

`hurld` uses an exact-commit pre-tag release gate. `just release` submits the current clean `HEAD` commit SHA on `main` to `.github/workflows/release-request.yml`. It never creates a local tag or substitutes a newer commit on `main`.

## Preparing a release

1. Write release notes in `CHANGELOG.md` under `## [Unreleased]`, following Keep a Changelog 1.1.0 and Semantic Versioning 2.0.0.
2. Rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD` (UTC date) and leave an empty `## [Unreleased]` section above it.
3. Verify locally with `just done` (runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `node --test tests/*.test.js`, `node --test tools/release-gate/*.test.mjs`, and `sh scripts/test-changelog-section.sh`).
4. Commit and push to `origin/main`.
5. Run `just release` with no arguments from a clean checkout on `main`.

## How the gate works

- **`eligibility`** checks that `sha` is a 40-char hex commit on `origin/main`, extracts the newest dated version from `CHANGELOG.md` via `scripts/release-version.sh`, validates the section prose via `scripts/changelog-section.sh`, and runs `tools/release-gate/release-gate.mjs` to confirm an exact-SHA green `ci.yml` run (`check` job). If missing, it dispatches `ci.yml` with the exact `sha` under the non-cancelling `CI-release-<sha>` concurrency group.
- **`prepare-target`** dry-runs `cargo build --release --locked` and validates release notes with `--link-base`.
- **`tag-and-release`** refuses workflow reruns, re-verifies exact-SHA CI proof, creates annotated tag `vX.Y.Z` at `sha`, pushes the tag, and dispatches `.github/workflows/release.yml`.
- **`release.yml`** verifies the tag resolves to `sha`, builds and packages the `hurld` binary tarball with `SHA256SUMS`, and publishes the GitHub Release.

## Capability boundaries

- `make bpf` and `make check-load` are host-only (they require Linux kernel BTF, `clang`, `bpftool`, and `yeetd`). They are not run on GitHub-hosted CI runners.
- `just release` refuses version arguments, dirty working trees, non-`main` branches, `HEAD != origin/main`, missing/empty changelog sections, and existing tags pointing at a different SHA.
