#!/usr/bin/env bash
# release.yml: is this tag allowed to become an image for production?
#
# - it is a tag, not a branch (a run started by hand may be given either);
# - its name is edukorno-YYYY.MM.N;
# - its commit is on main;
# - staging ran exactly this commit and passed: the mark "pipeline/staging",
#   which edukorno-server's deploy/ops/pipeline.sh puts there from staging's own
#   record before it moves main;
# - ci passed on it (ci-green.sh).
#
# From the workflow: GITHUB_REF_TYPE, GITHUB_REF_NAME, GITHUB_SHA, GITHUB_REPOSITORY, GH_TOKEN.
# The five service repos have this same file.
set -euo pipefail

fail() { echo "::error::$1"; exit 1; }

[[ "${GITHUB_REF_TYPE:-}" == tag ]] || fail "$GITHUB_REF_NAME is a ${GITHUB_REF_TYPE:-ref of no kind}, not a tag"
[[ "$GITHUB_REF_NAME" =~ ^edukorno-20[0-9]{2}\.(0[1-9]|1[0-2])\.(0|[1-9][0-9]*)$ ]] ||
	fail "$GITHUB_REF_NAME is not edukorno-YYYY.MM.N"
git merge-base --is-ancestor "$GITHUB_SHA" origin/main || fail "$GITHUB_SHA is not on main"
mark="$(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/status?per_page=100" --jq '
	[.statuses[] | select(.context == "pipeline/staging")][0].state // "none"')"
[[ "$mark" == success ]] || fail "staging has not run and passed $GITHUB_SHA (pipeline/staging: $mark)"
why="$("$(dirname "$0")/ci-green.sh" "$GITHUB_SHA")" || fail "$why. When it is green, run this job again"
echo "$why"
