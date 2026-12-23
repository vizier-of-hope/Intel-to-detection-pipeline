#!/usr/bin/env bash
# Opens an issue when indicators expire, updates it when the list changes, closes it when none are left.
set -euo pipefail

title="Indicators that have expired or soon will"
list=$(mktemp)
status=0
i2d expiring cases/* > "$list" || status=$?
# 0: none, 1: some, 2: error. A crash also exits with 1, but prints nothing.
if [ "$status" -gt 1 ] || [ ! -s "$list" ]; then
  echo "i2d expiring failed" >&2
  exit 2
fi
cat "$list" >> "${GITHUB_STEP_SUMMARY:-/dev/stdout}"

# Only this workflow's own issue: anyone can open one with the same title.
# 'gh issue list --app' would be shorter, but it missed an issue opened a minute earlier.
issue=$(gh api "repos/{owner}/{repo}/issues?state=open&creator=github-actions%5Bbot%5D&per_page=100" \
  --jq "map(select(.title == \"$title\" and .user.login == \"github-actions[bot]\"))[0].number // empty")

if [ "$status" -eq 0 ]; then
  if [ -n "$issue" ]; then
    gh issue close "$issue" --comment "$(cat "$list")"
  fi
elif [ -z "$issue" ]; then
  gh issue create --title "$title" --body-file "$list"
elif [ "$(gh issue view "$issue" --json body --jq .body | tr -d '\r')" != "$(cat "$list")" ]; then
  gh issue edit "$issue" --body-file "$list"
  # Editing an issue notifies nobody. A comment does.
  gh issue comment "$issue" --body "The list has changed. $(head -n 1 "$list")"
fi
