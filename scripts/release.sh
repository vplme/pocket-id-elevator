#!/usr/bin/env bash
# Release versioning from Conventional Commits PR titles, with git-cliff
# (cliff.toml) doing the bump and the notes.
#
#   scripts/release.sh check-title TITLE
#       Exit 0 if TITLE is a Conventional Commits subject, 1 otherwise.
#   scripts/release.sh next [auto|patch|minor|major]
#       Print the next release tag (vX.Y.Z) for HEAD, or nothing if nothing
#       since the last release calls for one.
#   scripts/release.sh notes TAG
#       Print the release notes for the unreleased changes as TAG.
#
# PRs are squash-merged with the PR title as the commit's subject, so each
# commit on main is one PR and its title decides the version.
set -euo pipefail

types='feat|fix|perf|refactor|docs|test|ci|build|chore|revert|style'
subject_re="^($types)(\([A-Za-z0-9._/-]+\))?!?: [^ ].*"

check_title() {
	[[ $1 =~ $subject_re ]] && return 0
	{
		echo "PR title is not a Conventional Commits subject:"
		echo "  $1"
		echo 'Use "<type>[(scope)][!]: <description>", with type one of:'
		echo "  feat (minor), fix / perf / revert (patch), or"
		echo "  docs, test, ci, build, chore, refactor, style (no release)."
		echo 'A "!" before the colon marks a breaking change.'
	} >&2
	return 1
}

last_tag() {
	git tag --merged HEAD --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n1
}

# git-cliff over the commits since the last release. The explicit range
# matters: without it git-cliff drops past releases with no conventional
# commits (all of them from before the PR-title rule) and, with nothing to
# bump, answers the initial version instead of the last one. Before the first
# release there is no tag to start from, and git-cliff's answer is the
# initial_tag in cliff.toml.
cliff() {
	local last
	last=$(last_tag)
	git-cliff --config "$(dirname "$0")/../cliff.toml" "$@" ${last:+"$last..HEAD"}
}

# git-cliff logs to stderr; show it only when it fails.
bumped() {
	local out log
	log=$(mktemp)
	if ! out=$(cliff --bumped-version "$@" 2>"$log"); then
		cat "$log" >&2
		rm -f "$log"
		echo "git-cliff failed" >&2
		return 1
	fi
	rm -f "$log"
	echo "$out"
}

next() {
	local force=${1:-auto} last tag
	last=$(last_tag)
	case $force in
	auto) tag=$(bumped) ;;
	patch | minor | major)
		if [[ -z $last ]]; then
			tag=$(bumped) # the first release is the initial version
		else
			tag=$(bumped --bump "$force")
		fi
		;;
	*)
		echo "unknown bump: $force" >&2
		return 1
		;;
	esac
	if [[ -z $last ]]; then
		echo "no vX.Y.Z tag yet: first release" >&2
		echo "$tag"
		return 0
	fi
	# With nothing to bump, git-cliff prints the last version again.
	if [[ -z $tag || $tag == "$last" ]]; then
		echo "nothing since $last calls for a release" >&2
		return 0
	fi
	if [[ $(printf '%s\n' "$last" "$tag" | sort -V | tail -n1) != "$tag" ]]; then
		echo "git-cliff proposed $tag, which is not above $last: refusing" >&2
		return 1
	fi
	echo "$tag"
}

case ${1:-} in
check-title) check_title "${2:?title}" ;;
next) next "${2:-auto}" ;;
notes) cliff --unreleased --tag "${2:?tag}" --strip all 2>/dev/null ;;
*)
	sed -n '2,11p' "$0" >&2
	exit 2
	;;
esac
