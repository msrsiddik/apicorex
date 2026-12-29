#!/usr/bin/env bash
# Did ci pass on this commit? A commit that changed documents alone has no ci
# run: then the commit before it counts. Used by release-check.sh and, in
# edukorno-server, by deploy/ops/pipeline.sh.
#
#   ci-green.sh <commit>      in the repo; GITHUB_REPOSITORY and gh's login
#
# Exit 0: it passed. 1: it did not, with the reason. The five service repos have
# this same file.
set -euo pipefail

for sha in $(git rev-list --first-parent -n 30 "$1"); do
	state="$(gh api "repos/$GITHUB_REPOSITORY/actions/runs?head_sha=$sha&event=push&per_page=100" --jq '
		[.workflow_runs[] | select(.path | startswith(".github/workflows/ci.yml"))]
		| if length == 0 then "none"
		  elif any(.conclusion == "success") then "success"
		  else (.[0].conclusion // .[0].status) end')"
	case "$state" in
	success) echo "ci passed on $sha"; exit 0 ;;
	none) ;;
	*) echo "ci on $sha: $state"; exit 1 ;;
	esac
	git rev-parse -q --verify "$sha^" >/dev/null || break # the very first commit
	# Files changed by it, a merge's too (against its first parent).
	# --no-renames: code moved into docs/ is code taken away. quotePath: a name in
	# Bangla as it is, not in quotes.
	code="$(git -c core.quotePath=false diff --no-renames --name-only "$sha^" "$sha" | grep -vE '\.md$|^docs/' || true)"
	[[ -z "$code" ]] || { echo "ci never ran on $sha, which changes $(head -1 <<<"$code")"; exit 1; }
done
echo "no ci run found in the last 30 commits"
exit 1
