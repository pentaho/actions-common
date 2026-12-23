#!/usr/bin/env bash
set -euo pipefail

: "${EVENT_NAME:?EVENT_NAME is required}"
CONFIGURATION="${CONFIGURATION:-standard}"
GENERAL_CHANNEL="${GENERAL_CHANNEL:-pentaho-qa-automation}"

valid() {
  local name="$1" value="$2"; shift 2
  local allowed
  for allowed in "$@"; do
    [[ "$value" == "$allowed" ]] && return 0
  done
  echo "::error::Invalid $name: '$value' (expected one of: $*)"
  exit 1
}
valid platform_kind "${PLATFORM_KIND:-}" master sp previous
valid plugin_kind "${PLUGIN_KIND:-}" released rc previous
valid configuration "$CONFIGURATION" standard alternative
valid send_slack "${SEND_SLACK:-true}" true false
valid export_practitest "${EXPORT_PRACTITEST:-true}" true false

if [[ "$EVENT_NAME" == schedule ]]; then
  trigger=Scheduled
else
  trigger=On-Demand
fi

# Official results: scheduled current-Master runs of the latest released plugin version, and
# standard manual (workflow_dispatch) service pack runs of that version. Scheduled plugin RCs
# also go to the general channel but are never exported. PR and merge runs are never official.
eligible=false
general=false
if [[ "$trigger" == Scheduled ]]; then
  if [[ "$PLATFORM_KIND" == master && "$PLUGIN_KIND" == released ]]; then
    eligible=true
    general=true
  elif [[ "$PLATFORM_KIND" == master && "$PLUGIN_KIND" == rc ]]; then
    general=true
  fi
elif [[ "$EVENT_NAME" == workflow_dispatch && "$PLATFORM_KIND" == sp && "$PLUGIN_KIND" == released \
  && "$CONFIGURATION" == standard ]]; then
  eligible=true
  general=true
fi

slack_channel=""
if [[ "${SEND_SLACK:-true}" == true ]]; then
  if [[ "$general" == true ]]; then
    slack_channel="$GENERAL_CHANNEL"
  else
    : "${PLUGIN_CHANNEL:?PLUGIN_CHANNEL is required}"
    slack_channel="$PLUGIN_CHANNEL"
  fi
fi

practitest=false
if [[ "${EXPORT_PRACTITEST:-true}" == true && "$eligible" == true ]]; then
  practitest=true
fi

if [[ "${EXPORT_PRACTITEST:-true}" != true ]]; then
  practitest_decision="disabled by input"
elif [[ "$practitest" == true ]]; then
  practitest_decision="enabled"
else
  practitest_decision="blocked: only scheduled current-Master runs and standard on-demand service pack runs of the latest released plugin version are exported"
fi
slack_decision="${slack_channel:-disabled by input}"

echo "Requested: Slack=${SEND_SLACK:-true}, Practitest=${EXPORT_PRACTITEST:-true}"
echo "Run: trigger=$trigger, platform=$PLATFORM_KIND, plugin=$PLUGIN_KIND, configuration=$CONFIGURATION"
echo "Effective: Slack=$slack_decision, Practitest=$practitest_decision"
if [[ "${EXPORT_PRACTITEST:-true}" == true && "$practitest" != true ]]; then
  echo "::notice::Practitest export $practitest_decision"
fi

{
  printf 'slack_channel=%s\n' "$slack_channel"
  printf 'practitest=%s\n' "$practitest"
  printf 'trigger=%s\n' "$trigger"
} >> "$GITHUB_OUTPUT"

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat >> "$GITHUB_STEP_SUMMARY" <<SUMMARY
## Reporting decision

| Trigger | Platform | Plugin version | Configuration | Slack | Practitest |
| --- | --- | --- | --- | --- | --- |
| $trigger | $PLATFORM_KIND | $PLUGIN_KIND | $CONFIGURATION | $slack_decision | $practitest_decision |

Requested: Slack=${SEND_SLACK:-true}, Practitest=${EXPORT_PRACTITEST:-true}

SUMMARY
fi
