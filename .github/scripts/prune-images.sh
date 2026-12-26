#!/usr/bin/env bash
# release.yml: delete old versions of one image from GHCR.
#
#   prune-images.sh <ghcr.io/owner/name> <how many to keep>
#
# Kept: the newest N releases, and every digest in LIVE_DIGESTS, however old:
# what runs on staging or production and what each would go back to.
# LIVE_DIGESTS is this repo's Actions variable, written after each deploy by
# edukorno-server's deploy/ops/record-live.sh. While it is empty, or names a
# digest GHCR does not have, nothing is deleted.
#
# GH_TOKEN: the workflow's own token. DRY_RUN=1 only says what it would do.
set -euo pipefail

image="${1:?image}" keep="${2:?how many to keep}"
[[ "$keep" =~ ^[1-9][0-9]*$ ]] || { echo "keep: $keep?" >&2; exit 2; }
path="${image#ghcr.io/}"
api="/users/${path%%/*}/packages/container/${path#*/}/versions"

live="$(grep -oE 'sha256:[0-9a-f]{64}' <<<"${LIVE_DIGESTS:-}" | sort -u || true)"
if [[ -z "$live" ]]; then
	echo "Old versions: no deploy record (LIVE_DIGESTS), nothing deleted."
	exit 0
fi

# id, digest, tags; newest first.
all="$(gh api --paginate "$api?per_page=100" --jq '.[] | [.created_at, (.id | tostring), .name, (.metadata.container.tags | join(","))] | @tsv' | sort -r | cut -f2-)"
while read -r digest; do
	grep -qxF "$digest" < <(cut -f2 <<<"$all") || {
		echo "Old versions: the deploy record names $digest, which is not on GHCR. Nothing deleted." >&2
		exit 1
	}
done <<<"$live"

releases=0
while IFS=$'\t' read -r id digest tags; do
	[[ -n "$id" ]] || continue
	if [[ ",$tags" =~ ,20[0-9]{2}\.[0-9]{2}\.[0-9]+ ]]; then
		releases=$((releases + 1))
		((releases > keep)) || continue
	fi
	if grep -qxF "$digest" <<<"$live"; then
		echo "Kept: ${tags:-untagged} $digest (in the deploy record)"
		continue
	fi
	[[ -n "${DRY_RUN:-}" ]] || gh api -X DELETE "$api/$id" >/dev/null
	echo "Deleted: ${tags:-untagged} $digest"
done <<<"$all"
