#!/usr/bin/env bash
#
# Expands version streams (major.minor, for example 11.1) into Docker image tags. See action.yml for the inputs.
# Writes tags=<compact JSON array> to GITHUB_OUTPUT.
set -euo pipefail

: "${VERSIONS:?VERSIONS is required}"
: "${IMAGE:?IMAGE is required}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
SCOPE="${SCOPE:-latest}"
DOCKER_REPOSITORY="${DOCKER_REPOSITORY:-pnt-docker}"
COMPANION_IMAGE="${COMPANION_IMAGE:-}"
COMPANION_TAG_SUFFIX="${COMPANION_TAG_SUFFIX:-}"
STRICT="${STRICT:-false}"

case "$SCOPE" in
  newest|latest|all) ;;
  *)
    echo "::error::Unknown scope '$SCOPE'. Use newest, latest or all."
    exit 1
    ;;
esac

stream_re='^[0-9]+\.[0-9]+$'
tag_re="${TAG_PATTERN:-^[0-9]+(\\.[0-9]+)+\$}"

# Fails in strict mode, warns otherwise.
problem() {
  if [ "$STRICT" = "true" ]; then
    echo "::error::$1"
    exit 1
  fi
  echo "::warning::$1"
}

entries=()
streams=()
IFS=',' read -ra raw <<< "$VERSIONS"
for item in "${raw[@]+"${raw[@]}"}"; do
  item="$(echo "$item" | xargs)"
  [ -z "$item" ] && continue
  if [[ ! "$item" =~ ^[0-9A-Za-z][0-9A-Za-z._-]*$ ]]; then
    echo "::error::Version '$item' is not a valid stream or image tag. Expected something like 11.1 or 11.0.0.4"
    exit 1
  fi
  entries+=("$item")
  if [[ "$item" =~ $stream_re ]]; then
    streams+=("$item")
  fi
done

newest_stream=""
if [ ${#streams[@]} -gt 0 ]; then
  newest_stream="$(printf '%s\n' "${streams[@]}" | sort -V | tail -n 1)"
fi

# Lists the tags of an image in the Docker repository of Artifactory. Prints nothing when the registry cannot be read.
list_tags() {
  local image="$1" base_url
  [ -z "${ARTIFACTORY_URL:-}" ] && return 0
  base_url="${ARTIFACTORY_URL%/}"
  base_url="${base_url%/artifactory}/artifactory"
  local auth=()
  if [ -n "${ARTIFACTORY_USER:-}" ] && [ -n "${ARTIFACTORY_PASSWORD:-}" ]; then
    auth=(-u "${ARTIFACTORY_USER}:${ARTIFACTORY_PASSWORD}")
  fi
  curl -fsSL --retry 3 ${auth[@]+"${auth[@]}"} \
    "${base_url}/api/docker/${DOCKER_REPOSITORY}/v2/${image}/tags/list?n=10000" 2>/dev/null \
    | jq -r '.tags[]?' 2>/dev/null || true
}

image_tags=""
companion_tags=""
check_companion=false
if [ ${#streams[@]} -gt 0 ]; then
  image_tags="$(list_tags "$IMAGE" | grep -E "$tag_re" || true)"
  if [ -z "$image_tags" ]; then
    problem "Could not read the tags of $IMAGE from the registry. Using the stream tags."
  elif [ -n "$COMPANION_IMAGE" ]; then
    while read -r tag; do
      [ -z "$tag" ] && continue
      [ -n "$COMPANION_TAG_SUFFIX" ] && [[ "$tag" != *"$COMPANION_TAG_SUFFIX" ]] && continue
      tag="${tag%"$COMPANION_TAG_SUFFIX"}"
      [[ "$tag" =~ $tag_re ]] && companion_tags+="$tag"$'\n'
    done <<< "$(list_tags "$COMPANION_IMAGE")"
    companion_tags="${companion_tags%$'\n'}"
    if [ -z "$companion_tags" ]; then
      problem "Could not read the tags of $COMPANION_IMAGE. The $IMAGE tags are not checked against them."
    else
      check_companion=true
    fi
  fi
fi

tags=()
for entry in "${entries[@]+"${entries[@]}"}"; do
  if [[ ! "$entry" =~ $stream_re ]]; then
    tags+=("$entry")
    continue
  fi
  if [ "$SCOPE" = "newest" ] && [ "$entry" != "$newest_stream" ]; then
    continue
  fi
  prefix="${entry//./\\.}\\."
  candidates="$(grep -E "^${prefix}" <<< "$image_tags" || true)"
  if [ -n "$candidates" ] && [ "$check_companion" = true ]; then
    candidates="$(grep -Fxf <(printf '%s\n' "$companion_tags") <<< "$candidates" || true)"
  fi
  candidates="$(sort -V <<< "$candidates" | sed '/^$/d')"
  if [ -z "$candidates" ]; then
    [ -n "$image_tags" ] && problem "No tag found for stream $entry. Using the tag $entry."
    tags+=("$entry")
  elif [ "$SCOPE" = "all" ]; then
    while read -r tag; do tags+=("$tag"); done <<< "$candidates"
  else
    tags+=("$(tail -n 1 <<< "$candidates")")
  fi
done

if [ ${#tags[@]} -eq 0 ]; then
  echo "::error::No image tag resolved from '$VERSIONS'"
  exit 1
fi

json="$(printf '%s\n' "${tags[@]}" | awk '!seen[$0]++' | jq -R . | jq -sc .)"
echo "Resolved image tags: $json"
echo "tags=$json" >> "$GITHUB_OUTPUT"
