#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$here/.." && pwd)
relver="$here/release-version.sh"
extract="$here/changelog-section.sh"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT INT TERM

# 1. Real CHANGELOG.md passes release-version.sh and changelog-section.sh.
live_ver=$(sh "$relver" "$root/CHANGELOG.md")
[ -n "$live_ver" ] || { echo "FAIL: release-version.sh returned empty version" >&2; exit 1; }
sh "$extract" "$live_ver" "$root/CHANGELOG.md" >/dev/null

# 2. release-version.sh skips [Unreleased] and picks the newest dated SemVer heading.
cat > "$tmp/good.md" <<'EOF'
# Changelog

## [Unreleased]

## [0.3.0] - 2026-12-12

New streaming diagnostics and [release guide](docs/reference/release-process.md#recovery).

```markdown
[stay-relative](docs/ignored.md)
```

See [external](https://example.com) and [section](#030).

## [0.2.0] - 2026-12-01

Older release.
EOF

got_ver=$(sh "$relver" "$tmp/good.md")
[ "$got_ver" = "0.3.0" ] || { echo "FAIL: expected 0.3.0, got $got_ver" >&2; exit 1; }

# 3. --link-base rewrites relative links and anchors, leaving https:// and fenced code untouched.
rewritten=$(sh "$extract" --link-base "https://github.com/mschulkind-oss/goldfish/blob/v0.3.0" 0.3.0 "$tmp/good.md")
printf '%s\n' "$rewritten" | grep -q "https://github.com/mschulkind-oss/goldfish/blob/v0.3.0/docs/reference/release-process.md#recovery" || {
    echo "FAIL: relative link was not rewritten" >&2; exit 1;
}
printf '%s\n' "$rewritten" | grep -q "https://github.com/mschulkind-oss/goldfish/blob/v0.3.0/CHANGELOG.md#030" || {
    echo "FAIL: anchor link was not rewritten" >&2; exit 1;
}
printf '%s\n' "$rewritten" | grep -q "\[stay-relative\](docs/ignored.md)" || {
    echo "FAIL: fenced code block link was modified" >&2; exit 1;
}
printf '%s\n' "$rewritten" | grep -q "https://example.com" || {
    echo "FAIL: absolute https link was broken" >&2; exit 1;
}

# 4. Negative cases must fail.
expect_fail() {
    name=$1
    shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL: $name succeeded unexpectedly" >&2
        exit 1
    fi
}

cat > "$tmp/no-dated.md" <<'EOF'
## [Unreleased]
Nothing yet.
EOF
expect_fail "missing dated heading" sh "$relver" "$tmp/no-dated.md"

expect_fail "missing version" sh "$extract" 9.9.9 "$tmp/good.md"

cat > "$tmp/empty.md" <<'EOF'
## [0.1.0] - 2026-12-12

## [0.0.1] - 2026-12-01
Initial.
EOF
expect_fail "empty section" sh "$extract" 0.1.0 "$tmp/empty.md"

cat > "$tmp/headings-only.md" <<'EOF'
## [0.1.0] - 2026-12-12
### Added
### Fixed
EOF
expect_fail "headings without content" sh "$extract" 0.1.0 "$tmp/headings-only.md"

for word in "TBD" "TODO" "WIP"; do
    cat > "$tmp/placeholder.md" <<EOF
## [0.1.0] - 2026-12-12
$word
EOF
    expect_fail "placeholder $word" sh "$extract" 0.1.0 "$tmp/placeholder.md"
done

for phrase in \
    "Includes various improvements." \
    "Cleaned up internals under the hood." \
    "We're excited to announce this release."
do
    cat > "$tmp/slop.md" <<EOF
## [0.1.0] - 2026-12-12
$phrase
EOF
    expect_fail "slop phrase ($phrase)" sh "$extract" 0.1.0 "$tmp/slop.md"
done

cat > "$tmp/commits.md" <<'EOF'
## [0.1.0] - 2026-12-12
- feat: add thing
- fix: repair other thing
EOF
expect_fail "commit subject dump" sh "$extract" 0.1.0 "$tmp/commits.md"

echo "PASS test-changelog-section"
