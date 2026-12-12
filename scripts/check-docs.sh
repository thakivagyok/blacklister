#!/bin/sh
# Checks the documentation for the mistakes a link checker alone cannot see.
#
#   scripts/check-docs.sh
#
# 1. Every relative link and #fragment in the tracked Markdown files resolves (lychee,
#    offline: external URLs are not fetched).
# 2. docs/requirements.md numbers its requirements 1..N, each once (in any order: a new
#    requirement takes the next number and sits in its area).
# 3. Every `§N` cited anywhere in the repository names an existing requirement.
# 4. Every alert in deploy/prometheus/alerts.yml has a runbook_url whose fragment is a
#    heading of docs/operations/runbooks.md.
#
# The routing rules behind these checks are in AGENTS.md and docs/decisions.md (0012).
set -eu

cd "$(git rev-parse --show-toplevel)"

requirements=docs/requirements.md
runbooks=docs/operations/runbooks.md
alerts=deploy/prometheus/alerts.yml
failed=0

fail() {
    printf 'check-docs: %s\n' "$*" >&2
    failed=1
}

# 1. Links and anchors.
git ls-files -z --cached --others --exclude-standard '*.md' |
    xargs -0 lychee --offline --include-fragments --no-progress || failed=1

# 2. Requirement numbering: list items that start with "N. **".
numbers=$(grep -E '^[0-9]+\. \*\*' "$requirements" | sed -E 's/^([0-9]+)\..*/\1/' | sort -n)
expected=1
for n in $numbers; do
    if [ "$n" -ne "$expected" ]; then
        fail "$requirements: requirement $n found where $expected was expected (numbers run 1..N, each once)"
        expected=$n
    fi
    expected=$((expected + 1))
done
last=$((expected - 1))

# 3. Citations.
for n in $(git grep --untracked -h -o -E '§[0-9]+' -- . ':!Cargo.lock' | sed 's/§//' | sort -un); do
    if [ "$n" -lt 1 ] || [ "$n" -gt "$last" ]; then
        fail "§$n is cited, but $requirements has requirements 1..$last"
    fi
done

# 4. Runbooks.
headings=$(grep -E '^## ' "$runbooks" | sed -E 's/^## +//' | tr '[:upper:]' '[:lower:]')
for alert in $(grep -E '^ *- alert: ' "$alerts" | sed -E 's/^ *- alert: *//'); do
    anchor=$(printf '%s' "$alert" | tr '[:upper:]' '[:lower:]')
    if ! printf '%s\n' "$headings" | grep -qx "$anchor"; then
        fail "alert $alert has no '## $alert' section in $runbooks"
    fi
done
alert_count=$(grep -c -E '^ *- alert: ' "$alerts")
url_count=$(grep -c -E "runbook_url: .*/docs/operations/runbooks\.md#[a-z0-9-]+" "$alerts" || true)
if [ "$alert_count" -ne "$url_count" ]; then
    fail "$alerts has $alert_count alerts but $url_count runbook_url annotations"
fi
for fragment in $(grep -o -E 'runbooks\.md#[a-z0-9-]+' "$alerts" | sed 's/.*#//'); do
    if ! printf '%s\n' "$headings" | grep -qx "$fragment"; then
        fail "runbook_url fragment #$fragment matches no heading in $runbooks"
    fi
done

if [ "$failed" -ne 0 ]; then
    exit 1
fi
printf 'check-docs: ok (%s requirements, %s alerts with runbooks)\n' "$last" "$alert_count"
