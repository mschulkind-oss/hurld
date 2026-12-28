#!/bin/sh
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
file=${1:-$here/../CHANGELOG.md}

[ -r "$file" ] || { echo "$0: cannot read $file" >&2; exit 2; }

version=$(
    awk '
        /^[[:space:]]*##[[:space:]]*\[[0-9]+\.[0-9]+\.[0-9]+\][[:space:]]*-[[:space:]]*[0-9]{4}-[0-9]{2}-[0-9]{2}[[:space:]]*$/ {
            line = $0
            sub(/^[[:space:]]*##[[:space:]]*\[/, "", line)
            sub(/\].*$/, "", line)
            print line
            exit
        }
    ' "$file"
)

if [ -z "$version" ]; then
    echo "$0: no dated ## [X.Y.Z] - YYYY-MM-DD release heading found in $file" >&2
    exit 1
fi

printf '%s\n' "$version"
