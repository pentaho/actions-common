#!/usr/bin/env bash
set -euo pipefail

: "${IMAGE:?IMAGE is required}"
: "${BUILD_NAME:?BUILD_NAME is required}"
: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
WAIT_MINUTES="${WAIT_MINUTES:-60}"
INTERVAL_SECONDS="${INTERVAL_SECONDS:-300}"
FAIL_WHEN_MISSING="${FAIL_WHEN_MISSING:-true}"
if [[ ! "$WAIT_MINUTES" =~ ^[0-9]+$ || ! "$INTERVAL_SECONDS" =~ ^[1-9][0-9]*$ ]]; then
  echo "::error::Invalid wait settings: $WAIT_MINUTES minutes, every $INTERVAL_SECONDS seconds"
  exit 1
fi
if [[ "$FAIL_WHEN_MISSING" != true && "$FAIL_WHEN_MISSING" != false ]]; then
  echo "::error::Invalid fail_when_missing: $FAIL_WHEN_MISSING"
  exit 1
fi
if [[ "$IMAGE" == *@* || "${IMAGE##*/}" == *:* ]]; then
  echo "::error::The image must not include a tag or digest: $IMAGE"
  exit 1
fi
if [[ ! "$BUILD_NAME" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "::error::Invalid build name: $BUILD_NAME"
  exit 1
fi

build="$(printf '%s' "${BUILD:-}" | tr -d '[:space:]')"
if [[ -z "$build" ]]; then
  : "${ARTIFACTORY_URL:?ARTIFACTORY_URL is required without BUILD}"
  query="builds.find({\"name\": \"$BUILD_NAME\"}).sort({\"\$desc\": [\"created\"]}).limit(1)"
  if ! response="$(curl -LfsS -u "${ARTIFACTORY_USER:-}:${ARTIFACTORY_PASSWORD:-}" -X POST \
    -H "Content-Type: text/plain" "${ARTIFACTORY_URL%/}/api/search/aql" -d "$query")"; then
    echo "::error::Unable to query the latest $BUILD_NAME build"
    exit 1
  fi
  build="$(printf '%s' "$response" | jq -r '.results[0]."build.number" // empty')"
  echo "Latest $BUILD_NAME build: ${build:-none}"
fi
if [[ ! "$build" =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]]; then
  echo "::error::No valid $BUILD_NAME build: '${build}'"
  exit 1
fi
image="$IMAGE:$build"

registry="${IMAGE%%/*}"
DOCKER_CONFIG="$(mktemp -d)"
export DOCKER_CONFIG
trap 'rm -rf "$DOCKER_CONFIG"' EXIT
if [[ -n "${REGISTRY_USERNAME:-}" && -n "${REGISTRY_PASSWORD:-}" ]]; then
  printf '%s' "$REGISTRY_PASSWORD" | docker login "$registry" --username "$REGISTRY_USERNAME" --password-stdin >/dev/null
fi

ready=true
deadline=$((SECONDS + WAIT_MINUTES * 60))
until docker manifest inspect "$image" >/dev/null 2>&1; do
  remaining=$((deadline - SECONDS))
  if (( remaining <= 0 )); then
    ready=false
    break
  fi
  delay=$(( remaining < INTERVAL_SECONDS ? remaining : INTERVAL_SECONDS ))
  echo "Waiting ${delay}s for $image"
  sleep "$delay"
done

if [[ "$ready" == true ]]; then
  echo "Server image ready: $image"
elif [[ "$FAIL_WHEN_MISSING" == true ]]; then
  echo "::error::The $BUILD_NAME build $build is not ready: $image was not published within $WAIT_MINUTES minutes"
  exit 1
else
  echo "::notice::Server image not published yet: $image"
fi
{
  printf 'ready=%s\n' "$ready"
  printf 'image=%s\n' "$image"
  printf 'build=%s\n' "$build"
} >> "$GITHUB_OUTPUT"
