#!/usr/bin/env bash
# release.yml: is this tag allowed to become an image?
#
# - its name is edukorno-YYYY.MM.N;
# - its commit is on develop;
# - ci passed on that commit. A commit that changed documents alone has no ci
#   run: then the commit before it counts.
#
# From the workflow: GITHUB_REF_NAME, GITHUB_SHA, GITHUB_REPOSITORY, GH_TOKEN.
set -euo pipefail

fail() { echo "::error::$1"; exit 1; }

[[ "$GITHUB_REF_NAME" =~ ^edukorno-20[0-9]{2}\.(0[1-9]|1[0-2])\.(0|[1-9][0-9]*)$ ]] ||
	fail "$GITHUB_REF_NAME is not edukorno-YYYY.MM.N"
git merge-base --is-ancestor "$GITHUB_SHA" origin/develop || fail "$GITHUB_SHA is not on develop"

for sha in $(git rev-list --first-parent -n 30 "$GITHUB_SHA"); do
	state="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs?head_sha=$sha&event=push&per_page=100" --jq '
		[.workflow_runs[] | select(.path | startswith(".github/workflows/ci.yml"))]
		| if length == 0 then "none"
		  elif any(.conclusion == "success") then "success"
		  else (.[0].conclusion // .[0].status) end')"
	case "$state" in
	success) echo "ci passed on $sha"; exit 0 ;;
	none) ;;
	*) fail "ci on $sha: $state. When it is green, run this job again" ;;
	esac
	# Files changed by it, a merge's too (against its first parent).
	# --no-renames: code moved into docs/ is code taken away. quotePath: a name in
	# Bangla as it is, not in quotes.
	code="$(git -c core.quotePath=false diff --no-renames --name-only "$sha^" "$sha" | grep -vE '\.md$|^docs/' || true)"
	[[ -z "$code" ]] || fail "ci never ran on $sha, which changes $(head -1 <<<"$code")"
done
fail "no ci run found in the last 30 commits"
