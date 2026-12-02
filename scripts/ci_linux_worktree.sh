#!/usr/bin/env bash
# Only for disposable GitHub-hosted Linux runners. Do not edit the runner's ACLs.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux ]]
root=/fluxheim-ci
sudo mkdir -m 0700 -- "$root"
sudo chown "$(id -u):$(id -g)" -- "$root"
git worktree add --quiet --detach "$root/source" HEAD
