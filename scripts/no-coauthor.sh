#!/bin/sh
# Reject commit messages that contain a Co-authored-by trailer (any case,
# optional leading whitespace). No existing commit linter can enforce this
# case-insensitively, so this is the single source of truth for the rule.
#
# Usage:
#   scripts/no-coauthor.sh <message-file>   # commit-msg hook / CI
#   git log --format=%B | scripts/no-coauthor.sh   # stdin
#
# Exit status: 0 clean, 1 forbidden trailer found, 2 usage error.
set -eu

pattern='^[[:space:]]*co-authored-by[[:space:]]*:'

if [ "$#" -gt 1 ]; then
    echo "usage: $0 [message-file]" >&2
    exit 2
fi

if [ "$#" -eq 1 ]; then
    [ -r "$1" ] || { echo "no-coauthor: cannot read '$1'" >&2; exit 2; }
    input=$1
else
    input=/dev/stdin
fi

if matches=$(grep -n -i -E -- "$pattern" "$input"); then
    echo "error: Co-authored-by trailers are not allowed in this repository." >&2
    echo "$matches" | sed 's/^/  line /' >&2
    echo "Remove the trailer(s) and try again (see CONTRIBUTING.md)." >&2
    exit 1
fi
exit 0
