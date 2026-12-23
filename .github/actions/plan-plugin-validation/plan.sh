#!/usr/bin/env bash
set -euo pipefail

: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
trim() { printf '%s' "$1" | tr -d '[:space:]'; }

master_platform="$(trim "${MASTER_PLATFORM:-pdia-master}")"
default_test_configuration="$(trim "${DEFAULT_TEST_CONFIGURATION:-all}")"
alternative_test_configuration="$(trim "${ALTERNATIVE_TEST_CONFIGURATION:-}")"
plugin_version="$(trim "${PLUGIN_VERSION:-}")"
configuration_name="$(trim "${CONFIGURATION:-}")"
test_configuration="$(trim "${TEST_CONFIGURATION:-}")"

if [[ "${EVENT_NAME:-}" == schedule ]]; then
  # Scheduled runs: current Master, latest build, predefined reporting and per-schedule settings.
  platform_version="$master_platform"
  platform_build=""
  send_slack=true
  export_practitest=true
  plugin_version="" configuration_name="" test_configuration=""
  while IFS= read -r line; do
    [[ "$line" == *"|"* ]] || continue
    cron="$(printf '%s' "${line%%|*}" | xargs)"
    [[ "$cron" == "${SCHEDULE:-}" ]] || continue
    for setting in ${line#*|}; do
      case "$setting" in
        plugin_version=*) plugin_version="${setting#*=}" ;;
        configuration=*) configuration_name="${setting#*=}" ;;
        test_configuration=*) test_configuration="${setting#*=}" ;;
        *) echo "::error::Unsupported schedule setting '$setting' for '$cron'"; exit 1 ;;
      esac
    done
  done <<< "${SCHEDULES:-}"
else
  platform_version="$(trim "${PLATFORM_VERSION:-}")"
  platform_version="${platform_version:-$master_platform}"
  platform_build="$(trim "${PLATFORM_BUILD:-}")"
  send_slack="${SEND_SLACK:-true}"
  export_practitest="${EXPORT_PRACTITEST:-true}"
fi

plugin_version="${plugin_version:-latest-release}"
configuration_name="${configuration_name:-standard}"
test_configuration="${test_configuration:-$default_test_configuration}"
for value in "$platform_version" "$platform_build" "$configuration_name" "$test_configuration"; do
  if [[ -n "$value" && ! "$value" =~ ^[0-9A-Za-z][0-9A-Za-z.+_-]*$ ]]; then
    echo "::error::Invalid value: '$value'"
    exit 1
  fi
done

if [[ "$configuration_name" == standard ]]; then
  configuration=standard
  variant=""
else
  configuration=alternative
  variant="$configuration_name"
  if [[ -n "$alternative_test_configuration" && "$test_configuration" != "$alternative_test_configuration" ]]; then
    echo "::notice::Alternative configurations run on $alternative_test_configuration only (requested: $test_configuration)"
    test_configuration="$alternative_test_configuration"
  fi
fi

if [[ -n "$platform_build" ]]; then
  platform_kind=previous
elif [[ "$platform_version" == "$master_platform" ]]; then
  platform_kind=master
else
  platform_kind=sp
fi

echo "Platform: $platform_version ${platform_build:-latest build} ($platform_kind), plugin: $plugin_version," \
  "configuration: $configuration_name ($configuration), coverage: $test_configuration"
{
  printf 'platform_version=%s\n' "$platform_version"
  printf 'platform_build=%s\n' "$platform_build"
  printf 'platform_kind=%s\n' "$platform_kind"
  printf 'configuration=%s\n' "$configuration"
  printf 'variant=%s\n' "$variant"
  printf 'test_configuration=%s\n' "$test_configuration"
  printf 'plugin_version=%s\n' "$plugin_version"
  printf 'send_slack=%s\n' "$send_slack"
  printf 'export_practitest=%s\n' "$export_practitest"
} >> "$GITHUB_OUTPUT"
