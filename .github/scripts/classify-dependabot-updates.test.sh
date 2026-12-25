#!/usr/bin/env bash
# Offline fixture tests for classify-dependabot-updates.sh (bash + jq only).
# Each case runs the classifier with a fresh $GITHUB_OUTPUT temp file and
# asserts the emitted auto= value and a zero exit status.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
classifier="${script_dir}/classify-dependabot-updates.sh"

tmp_dir=$(mktemp -d)
trap 'rm -rf "${tmp_dir}"' EXIT

failures=0

run_case() {
  local name="$1"
  local updates_json="$2"
  local expected="$3"
  local output_file="${tmp_dir}/${name}.out"
  local log_file="${tmp_dir}/${name}.log"
  : > "${output_file}"
  local status=0
  GITHUB_OUTPUT="${output_file}" UPDATES_JSON="${updates_json}" \
    bash "${classifier}" >"${log_file}" 2>&1 || status=$?
  if [ "${status}" -ne 0 ]; then
    printf 'FAIL %s: classifier exited %s\n' "${name}" "${status}"
    sed 's/^/    /' "${log_file}"
    failures=$((failures + 1))
    return
  fi
  local actual
  actual=$(grep -E '^auto=' "${output_file}" | tail -n 1 | cut -d= -f2) || actual=""
  if [ "${actual}" != "${expected}" ]; then
    printf 'FAIL %s: expected auto=%s, got auto=%s\n' "${name}" "${expected}" "${actual:-<missing>}"
    sed 's/^/    /' "${log_file}"
    failures=$((failures + 1))
    return
  fi
  printf 'ok   %s (auto=%s)\n' "${name}" "${actual}"
}

run_case "single-patch" \
  '[{"dependencyName":"single-patch","prevVersion":"0.1.0","newVersion":"0.1.1","updateType":"version-update:semver-patch"}]' \
  true

run_case "single-minor" \
  '[{"dependencyName":"single-minor","prevVersion":"0.1.0","newVersion":"0.2.0","updateType":"version-update:semver-minor"}]' \
  true

run_case "major" \
  '[{"dependencyName":"major","prevVersion":"0.1.0","newVersion":"1.0.0","updateType":"version-update:semver-major"}]' \
  false

run_case "major-version-mislabeled-patch" \
  '[{"dependencyName":"major-mislabeled","prevVersion":"0.1.0","newVersion":"1.0.0","updateType":"version-update:semver-patch"}]' \
  false

run_case "grouped-all-patch-minor" \
  '[{"dependencyName":"group-a","prevVersion":"1.0.0","newVersion":"1.0.1","updateType":"version-update:semver-patch"},{"dependencyName":"group-b","prevVersion":"2.1.0","newVersion":"2.2.0","updateType":"version-update:semver-minor"}]' \
  true

run_case "grouped-mixed-major" \
  '[{"dependencyName":"group-a","prevVersion":"1.0.0","newVersion":"1.0.1","updateType":"version-update:semver-patch"},{"dependencyName":"group-b","prevVersion":"2.1.0","newVersion":"3.0.0","updateType":"version-update:semver-major"}]' \
  false

run_case "pre-release" \
  '[{"dependencyName":"pre-release","prevVersion":"1.2.3-rc.1","newVersion":"1.2.3","updateType":"version-update:semver-patch"}]' \
  false

run_case "downgrade" \
  '[{"dependencyName":"downgrade","prevVersion":"1.0.0","newVersion":"0.9.0","updateType":"version-update:semver-minor"}]' \
  false

run_case "unchanged" \
  '[{"dependencyName":"unchanged","prevVersion":"1.2.3","newVersion":"1.2.3","updateType":"version-update:semver-patch"}]' \
  false

run_case "unknown-update-type" \
  '[{"dependencyName":"unknown-type","prevVersion":"1.0.0","newVersion":"1.0.1","updateType":"version-update:semver-prerelease"}]' \
  false

run_case "missing-update-type" \
  '[{"dependencyName":"missing-type","prevVersion":"1.0.0","newVersion":"1.0.1"}]' \
  false

run_case "unparseable-version" \
  '[{"dependencyName":"unparseable","prevVersion":"not-a-version","newVersion":"1.2.4","updateType":"version-update:semver-patch"}]' \
  false

run_case "empty-array" \
  '[]' \
  false

run_case "malformed-json" \
  '[{"dependencyName":' \
  false

run_case "leading-v-build-metadata" \
  '[{"dependencyName":"v-build","prevVersion":"v1.2.3+abc","newVersion":"v1.2.4+def","updateType":"version-update:semver-patch"}]' \
  true

run_case "leading-uppercase-v" \
  '[{"dependencyName":"uppercase-v","prevVersion":"V1.2.3","newVersion":"V1.2.4","updateType":"version-update:semver-patch"}]' \
  true

run_case "multiple-rows-tab-separated" \
  '[{"dependencyName":"row-a","prevVersion":"1.0.0","newVersion":"1.0.1","updateType":"version-update:semver-patch"},{"dependencyName":"row-b","prevVersion":"2.0.0","newVersion":"2.0.1","updateType":"version-update:semver-patch"},{"dependencyName":"row-c","prevVersion":"3.0.0","newVersion":"3.1.0","updateType":"version-update:semver-minor"}]' \
  true

if [ "${failures}" -ne 0 ]; then
  printf '%s fixture(s) failed\n' "${failures}" >&2
  exit 1
fi
printf 'all classifier fixtures passed\n'
