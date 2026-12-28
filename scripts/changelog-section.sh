#!/bin/sh
set -eu

usage="usage: $0 [--link-base <url>] <version> [changelog-file]"
link_base=
if [ "${1:-}" = "--link-base" ]; then
    [ "$#" -ge 2 ] && [ -n "$2" ] || { echo "$usage" >&2; exit 2; }
    link_base=$2
    shift 2
    link_base="${link_base%/}/"
fi

[ "$#" -ge 1 ] || { echo "$usage" >&2; exit 2; }
[ "$#" -le 2 ] || { echo "$usage" >&2; exit 2; }

version=${1#v}
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
file=${2:-$here/../CHANGELOG.md}

[ -n "$version" ] || { echo "$0: empty version" >&2; exit 2; }
[ -r "$file" ] || { echo "$0: cannot read $file" >&2; exit 2; }

version_re=$(printf '%s\n' "$version" | sed 's/[][\\^$.|?*+(){}]/\\&/g')
heading_re="^[[:space:]]*##[[:space:]]*\\[?v?${version_re}\\]?([[:space:]]|\$)"
heading_awk_re=$(printf '%s\n' "$heading_re" | sed 's/\\/\\\\/g')

fail=0
problem() { echo "$@" >&2; fail=1; }

body=$(
    awk -v start="$heading_awk_re" '
        /^[[:space:]]*(```|~~~)/ { fenced = !fenced; if (found) print; next }
        !fenced && $0 ~ start    { found = 1; next }
        found && !fenced && /^[[:space:]]*#{1,2}[^#]/ { exit }
        found { print }
        END { exit(found ? 0 : 1) }
    ' "$file"
) || {
    echo "$0: CHANGELOG.md has no section for $version." >&2
    exit 1
}

body=$(
    printf '%s\n' "$body" | awk '
        /[^[:space:]]/ {
            if (seen) for (i = 1; i <= held; i++) print hold[i]
            held = 0; seen = 1; print; next
        }
        { hold[++held] = $0 }
    '
)

[ -n "$body" ] || { echo "$0: the [$version] section of CHANGELOG.md is empty." >&2; exit 1; }

content=$(
    printf '%s\n' "$body" | awk '
        /^[[:space:]]*<!--/ { if ($0 !~ /-->/) commented = 1; next }
        commented           { if ($0 ~ /-->/) commented = 0; next }
        /^[[:space:]]*#/    { next }
        /^[[:space:]]*$/    { next }
        { print }
    '
)
[ -n "$content" ] || { echo "$0: the [$version] section has headings but no content." >&2; exit 1; }

reduce() {
    sed -e 's/^[[:space:]]*[-*+][[:space:]]*//' \
        -e 's/^[[:space:]]*[0-9][0-9]*\.[[:space:]]*//' \
        -e 's/[][`*_~()<>]//g' \
        -e 's/^[[:space:]]*//' \
        -e 's/[[:space:]]*$//' \
        -e 's/[[:punct:]]*$//' \
        | tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
}

placeholder_re='^(tbd|t\.?b\.?d|to be (determined|written|filled in|done)|todo|to-?do|wip|fixme|xxx|coming soon|write (me|this)|nothing (yet|here)|no changes yet|placeholder|notes|n/a|none|…)$|^$'

unplaceheld=$(printf '%s\n' "$content" | reduce | grep -Eiv "$placeholder_re") || {
    _status=$?
    if [ "$_status" -gt 1 ]; then
        echo "$0: grep rejected placeholder pattern (exit $_status)" >&2
        exit 2
    fi
}
[ -n "$unplaceheld" ] || {
    echo "$0: the [$version] section of CHANGELOG.md is still a placeholder." >&2
    exit 1
}

refuse() {
    _re=$1
    _advice=$2
    _hit=$(printf '%s\n' "$body" | grep -Eio "$_re" | head -1 || true)
    [ -n "$_hit" ] || return 0
    problem "$0: \"$_hit\" — $_advice"
}

refuse 'various (improvements|fixes|changes|updates|enhancements)' 'name them.'
refuse 'misc(ellaneous)?\.? (fixes|changes|improvements|updates)' 'name the fixes.'
refuse 'bug fixes and (other |various )?improvements' 'say which bug and who hit it.'
refuse '(this|the) release (includes|contains|brings)' 'open on the change itself.'
refuse "(we|we'?re|we are) (excited|thrilled|pleased|happy) (to|about)|excited to (announce|share)" 'skip marketing voice.'
refuse 'under the hood' 'name the machinery or cut the sentence.'
refuse 'and (much|lots|plenty) more|and more!' 'finish the list or end it.'
refuse 'full changelog\*{0,2}:' 'write prose instead of pasting compare link.'

commit_re='^[[:space:]]*[-*+][[:space:]]*(feat|fix|docs|chore|refactor|test|perf|ci|build|style|revert)(\([^)]+\))?!?:[[:space:]]'
bullets=$(printf '%s\n' "$content" | grep -Ec '^[[:space:]]*[-*+][[:space:]]' || true)
prose=$(printf '%s\n' "$content" | grep -Evc '^[[:space:]]*[-*+][[:space:]]' || true)
subjects=$(printf '%s\n' "$content" | grep -Ec "$commit_re" || true)

if [ "$prose" -eq 0 ] && [ "$subjects" -ge 1 ] && [ $((subjects * 2)) -ge "$bullets" ]; then
    problem "$0: the [$version] section is a list of commit subjects ($subjects of $bullets bullets)."
fi

[ "$fail" -eq 0 ] || exit 1

if [ -z "$link_base" ]; then
    printf '%s\n' "$body"
    exit 0
fi

printf '%s\n' "$body" | awk -v base="$link_base" '
    function absolute(t) { return t ~ /^[A-Za-z][A-Za-z0-9+.-]*:/ || t ~ /^\/\// }
    function resolve(t) {
        if (absolute(t)) return t
        if (t ~ /^#/) return base "CHANGELOG.md" t
        sub(/^\.\//, "", t); sub(/^\//, "", t)
        return base t
    }
    function inline_links(s,    out, t) {
        out = ""
        while (match(s, /\]\([^)[:space:]]+/)) {
            t = substr(s, RSTART + 2, RLENGTH - 2)
            out = out substr(s, 1, RSTART + 1) resolve(t)
            s = substr(s, RSTART + RLENGTH)
        }
        return out s
    }
    /^[[:space:]]*(```|~~~)/ { fenced = !fenced; print; next }
    fenced { print; next }
    /^ {0,3}\[[^]]+\]:[[:space:]]*[^[:space:]]/ {
        match($0, /\]:[[:space:]]*/)
        head = substr($0, 1, RSTART + RLENGTH - 1)
        rest = substr($0, RSTART + RLENGTH)
        t = rest; sub(/[[:space:]].*$/, "", t)
        print head resolve(t) substr(rest, length(t) + 1)
        next
    }
    {
        n = split($0, piece, "`")
        line = ""
        for (i = 1; i <= n; i++) {
            if (i > 1) line = line "`"
            line = line (i % 2 ? inline_links(piece[i]) : piece[i])
        }
        print line
    }
'
