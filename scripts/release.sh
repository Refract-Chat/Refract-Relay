#!/bin/sh
# Release metadata for the release workflow (.github/workflows/release.yml).
#
#   sh scripts/release.sh meta <out.env>
#
# Runs for a pushed tag, reading what GitHub Actions sets: GITHUB_REF_TYPE (tag), GITHUB_REF_NAME
# (the tag) and GITHUB_SHA (its commit). Writes what is being released as name=value lines, which the
# workflow hands to its later jobs as outputs:
#
#   RELEASE_VERSION    1.9.11 for the tag v1.9.11
#   DOCKER_TAGS        the moving tags the release is also published under: "1.9,latest"
#   RELEASE_PREVIOUS   the release before this one (a tag), or the first commit when there is none; for changelog links
#
# The version comes from the tag alone; the version in package.json is not used.
#
# A tag must be vX.Y.Z, be on main, and be newer than every existing release, otherwise this fails
# and the workflow stops before anything is published. Needs full git history (fetch-depth: 0).
set -eu

SEMVER='^v[0-9]+\.[0-9]+\.[0-9]+$'

die() {
  echo "release.sh: $*" >&2
  exit 1
}

# Every vX.Y.Z tag, newest first. git compares the numbers, so v1.10.0 sorts above v1.9.0.
releases() {
  git tag --list 'v*' --sort=-v:refname | grep -E "$SEMVER" || true
}

first_commit() {
  git rev-list --max-parents=0 HEAD | tail -n 1
}

meta() {
  out=${1:-}
  [ -n "$out" ] || die "usage: release.sh meta <out.env>"
  [ "${GITHUB_REF_TYPE:-}" = tag ] || die "only a pushed tag is released (GITHUB_REF_TYPE is '${GITHUB_REF_TYPE:-}')"
  tag=${GITHUB_REF_NAME:-}

  printf '%s\n' "$tag" | grep -Eq "$SEMVER" || die "tag '$tag' is not of the form vX.Y.Z"
  git rev-parse --verify -q origin/main >/dev/null || die "origin/main not found (is the clone shallow?)"
  git merge-base --is-ancestor "${GITHUB_SHA:-HEAD}" origin/main || die "tag '$tag' is not on main"

  newest=$(releases | head -n 1)
  [ "$newest" = "$tag" ] || die "tag '$tag' is not newer than every release (newest is $newest)"

  previous=$(releases | grep -vxF "$tag" | head -n 1 || true)
  [ -n "$previous" ] || previous=$(first_commit)

  version=${tag#v}
  major=${version%%.*}
  rest=${version#*.}
  minor=${rest%%.*}

  {
    echo "RELEASE_VERSION=$version"
    echo "RELEASE_PREVIOUS=$previous"
    echo "DOCKER_TAGS=$major.$minor,latest"
  } >"$out"
  cat "$out"
}

case "${1:-}" in
  meta)
    shift
    meta "$@"
    ;;
  *) die "usage: release.sh meta <out.env>" ;;
esac
