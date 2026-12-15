#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 2 ]]; then
    echo "usage: bash scripts/offline-ci.sh SUITE ABSOLUTE_INPUT_DIRECTORY [WORKFLOW_ARGS]" >&2
    exit 2
fi

source_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
suite="$1"
inputs="$2"
shift 2
if [[ "$inputs" != /* ]]; then
    echo "the CI input directory must be absolute" >&2
    exit 2
fi

# Official Go 1.27.5 image index; the runner uses its Linux ARM64 manifest.
image='docker.io/library/golang@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb'
common=(--rm --platform linux/arm64 --cap-drop=ALL --security-opt=no-new-privileges
    --mount "type=bind,src=$source_dir,dst=/source,readonly" --workdir /source
    -e GOMODCACHE=/modules -e GOCACHE=/tmp/go-cache -e HOME=/tmp
    -e CGO_ENABLED=0 -e GOWORK=off -e GOENV=off -e GOTOOLCHAIN=local -e GOTELEMETRY=off)

mounts=()
case "$suite:$#" in
    provision:0|guard-a-f:0|guard-g-m:0|guard-n-s:0|guard-rest:0|packages:0|full-advisory:0)
        ;;
    advisory-fixture:1)
        [[ "$1" =~ ^[0-9a-f]{40}$ && "$1" != 0000000000000000000000000000000000000000 ]] || exit 2
        ;;
    consumer-audit:3)
        [[ "$1" == /* && "$2" =~ ^[0-9a-f]{40}$ && "$3" =~ ^[0-9a-f]{40}$ &&
           "$2" != 0000000000000000000000000000000000000000 &&
           "$3" != 0000000000000000000000000000000000000000 ]] || exit 2
        mounts+=(--mount "type=bind,src=$1,dst=/subject,readonly")
        shift
        ;;
    *)
        echo "unknown offline CI suite or wrong number of arguments" >&2
        exit 2
        ;;
esac

case "$suite" in
    provision)
        mkdir -p -- "$inputs/modules" "$inputs/archives"
        chmod 755 "$inputs/modules" "$inputs/archives"
        docker pull --platform linux/arm64 "$image"
        docker run "${common[@]}" --pull=never --user "$(id -u):$(id -g)" \
            --mount "type=bind,src=$inputs/modules,dst=/modules" \
            --mount "type=bind,src=$inputs/archives,dst=/archives" \
            "$image" bash -ec 'go mod download && go mod verify && python3 -B -E -s -m scripts.offline_ci provision'
        ;;
    *)
        docker run "${common[@]}" --pull=never --network=none --init --pids-limit=384 \
            ${mounts[@]+"${mounts[@]}"} \
            --mount "type=bind,src=$inputs/modules,dst=/modules,readonly" \
            --mount "type=bind,src=$inputs/archives,dst=/archives,readonly" \
            -e GOPROXY=off -e GOSUMDB=off -e GOMAXPROCS=2 -e GOFLAGS=-mod=readonly \
            "$image" bash -ec '
                git config --global --add safe.directory /source
                go mod verify
                exec python3 -B -E -s -m scripts.offline_ci "$@"
            ' offline-ci "$suite" "$@"
        ;;
esac
