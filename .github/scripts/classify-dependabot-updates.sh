#!/usr/bin/env bash
# Classify dependabot/fetch-metadata's updated-dependencies-json for the
# Dependabot auto-merge workflow. Policy is unchanged: auto-merge only when
# every updated dependency is a non-pre-release minor/patch upgrade; major,
# downgrade, pre-release or unparseable metadata stays for manual review.
#
# Input: UPDATES_JSON (the fetch-metadata output).
# Output: auto=true|false appended to $GITHUB_OUTPUT; exits 0 for every verdict.
set -euo pipefail

# Dependabot versions may carry a leading "v" (Actions tags) and build
# metadata. A "-" suffix is a pre-release; anything that is not a
# numeric major[.minor[.patch]] is unparseable. Both stay manual.
parse_semver() {
  local core
  core=${1#[vV]}
  core=${core%%+*}
  case "${core}" in
    *-*) return 1 ;;
  esac
  if [[ ! "${core}" =~ ^([0-9]+)(\.([0-9]+))?(\.([0-9]+))?$ ]]; then
    return 1
  fi
  printf '%s %s %s\n' \
    "$((10#${BASH_REMATCH[1]}))" \
    "$((10#${BASH_REMATCH[3]:-0}))" \
    "$((10#${BASH_REMATCH[5]:-0}))"
}

semver_kind() {
  local o n o1 o2 o3 n1 n2 n3
  o=$(parse_semver "${1}") || return 1
  n=$(parse_semver "${2}") || return 1
  read -r o1 o2 o3 <<< "${o}"
  read -r n1 n2 n3 <<< "${n}"
  if   [ "${n1}" -ne "${o1}" ]; then [ "${n1}" -gt "${o1}" ] && echo major || echo downgrade
  elif [ "${n2}" -ne "${o2}" ]; then [ "${n2}" -gt "${o2}" ] && echo minor || echo downgrade
  elif [ "${n3}" -ne "${o3}" ]; then [ "${n3}" -gt "${o3}" ] && echo patch || echo downgrade
  else echo unchanged; fi
}

# Emit "<name>\t<from>\t<to>\t<update-type>" per dependency. The JSON
# comes from dependabot/fetch-metadata (v3 handles grouped PRs), so no
# PR-body parsing is needed.
if ! rows=$(jq -r '.[] | [.dependencyName, (.prevVersion // ""), (.newVersion // ""), (.updateType // "")] | @tsv' <<< "${UPDATES_JSON:-[]}"); then
  verdict="unparseable metadata"
elif [ -z "${rows}" ]; then
  verdict="no updated dependencies"
else
  verdict=auto
  while IFS=$'\t' read -r name from to update_type; do
    case "${update_type}" in
      version-update:semver-patch|version-update:semver-minor) ;;
      *) verdict="update type ${update_type:-unknown} (${name})"; break ;;
    esac
    if ! kind=$(semver_kind "${from}" "${to}"); then
      verdict="unparseable or pre-release version ${from}->${to} (${name})"
      break
    fi
    case "${kind}" in
      patch|minor) ;;
      *) verdict="${kind} version ${from}->${to} (${name})"; break ;;
    esac
  done <<< "${rows}"
fi

auto=false
if [ "${verdict}" = auto ]; then
  auto=true
fi
echo "auto=${auto}" >> "${GITHUB_OUTPUT}"
echo "auto-merge verdict: ${verdict} (auto=${auto})"
