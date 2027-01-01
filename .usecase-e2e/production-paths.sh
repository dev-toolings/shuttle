#!/usr/bin/env bash
# Synchronous local scenarios. No VPS, real cloud, preview or timer activation.
set -euo pipefail
cd "$(dirname "$0")/../app/go-cli"
if [[ $(go env GOOS) != linux ]]; then
    echo 'These scenarios require the Linux helper tests.' >&2
    exit 1
fi

run_shuttle_phase() {
    local title=$1 pattern=$2
    shift 2
    printf '\n%s\n' "$title"
    go test -count=1 -p 1 -parallel 1 -run "^Test($pattern)" "$@"
}

run_shuttle_phase '1. Swarm preflight and Compose transfer plan' \
    'SwarmVolumeNamespacePreflight|RootStackPreflightRefusesForeign|RootStackObjects|ComposeDryRun|ComposeBuildLocation' ./internal/cli
run_shuttle_phase '2. Public availability during promotion' \
    'SwarmAvailabilityEvidence|AvailabilityProbe|AvailabilityURLIsGated' ./internal/cli
run_shuttle_phase '3. Pre-deploy state, selected rollback, release audit and retention' \
    'SwarmReleaseRetentionBounds|Release|SwarmReadyProbe|FailedApplyRestoresExactServingManifest|ExplicitRollback|RedeployingAnIdentical|EveryRootPlanRequest|CommandSurface|MonitoringCommandIsAvailable|RootImageStoreSweepRollback' \
    ./internal/config ./internal/rootplan ./internal/cli
run_shuttle_phase '4. Off-host capture, read-back, isolated drill and evidence' \
    'Backup|Cloud|NativeRestoreArchiveExtraction|PythonSource' ./internal/backup ./internal/monitoring ./internal/cli
run_shuttle_phase '5. Bay lifecycle and pull request events' 'Bay' ./internal/bay ./internal/cli
bash ../../scripts/tests/bay-pr-test.sh
