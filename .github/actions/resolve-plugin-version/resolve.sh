#!/usr/bin/env bash
set -euo pipefail

: "${ARTIFACT:?ARTIFACT is required}"
: "${ARTIFACTORY_URL:?ARTIFACTORY_URL is required}"
: "${ACCESS_TOKEN:?ACCESS_TOKEN is required}"
RELEASE_REPOSITORY="${RELEASE_REPOSITORY:-pntprv-maven-release}"
RC_REPOSITORY="${RC_REPOSITORY:-pntprv-maven-dev}"
selector="$(printf '%s' "${VERSION:-}" | tr -d '[:space:]')"
artifact="${ARTIFACT#/}"
artifact="${artifact%/}"

# Prints the versions listed in the artifact's maven-metadata.xml, one per line.
versions() {
  local metadata
  if ! metadata="$(curl -LgfsS -H "Authorization: Bearer $ACCESS_TOKEN" \
    "${ARTIFACTORY_URL%/}/$1/$artifact/maven-metadata.xml")"; then
    echo "::error::Unable to read the $artifact versions from $1" >&2
    return 1
  fi
  printf '%s\n' "$metadata" | grep -o '<version>[^<]*</version>' | sed -E 's#</?version>##g' || true
}

# Highest version of the given lines, in version order (0.1.19-rc.10 > 0.1.19-rc.9).
highest() { grep -E "$1" | sort -V | tail -n 1 || true; }

is_rc() { [[ "$1" =~ -rc\.[0-9]+$ ]]; }

is_snapshot() { [[ "$1" == *-SNAPSHOT ]]; }

release_versions="$(versions "$RELEASE_REPOSITORY")"
latest_released="$(printf '%s\n' "$release_versions" | highest '^[0-9]+(\.[0-9]+)*$')"

case "$selector" in
  "" | latest-release)
    if [[ -z "$latest_released" ]]; then
      echo "::error::No released $artifact version found in $RELEASE_REPOSITORY"
      exit 1
    fi
    version="$latest_released"
    ;;
  latest-rc)
    version="$(versions "$RC_REPOSITORY" | highest '^[0-9]+(\.[0-9]+)*-rc\.[0-9]+$')"
    base="${version%-rc.*}"
    # An RC of an already released version is stale. Never fall back to the released version.
    if [[ -z "$version" || ( -n "$latest_released" &&
          "$(printf '%s\n%s\n' "$base" "$latest_released" | sort -V | tail -n 1)" == "$latest_released" ) ]]; then
      echo "::error::No $artifact release candidate newer than ${latest_released:-the latest release} found in $RC_REPOSITORY"
      exit 1
    fi
    ;;
  *)
    if [[ ! "$selector" =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]]; then
      echo "::error::Invalid plugin version: $selector"
      exit 1
    fi
    version="$selector"
    ;;
esac

if is_rc "$version"; then
  kind=rc
  repository="$RC_REPOSITORY"
elif [[ "$version" == "$latest_released" ]]; then
  kind=released
  repository="$RELEASE_REPOSITORY"
elif is_snapshot "$version"; then
  kind=previous
  repository="$RC_REPOSITORY"
else
  kind=previous
  repository="$RELEASE_REPOSITORY"
fi

echo "Plugin version: $version ($kind) from $repository; latest released: ${latest_released:-none}"
{
  printf 'version=%s\n' "$version"
  printf 'repository=%s\n' "$repository"
  printf 'kind=%s\n' "$kind"
  printf 'latest_released=%s\n' "$latest_released"
} >> "$GITHUB_OUTPUT"
