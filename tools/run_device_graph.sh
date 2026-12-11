#!/usr/bin/env bash
set -o pipefail

usage() {
    printf 'Usage: %s <interface> [channel] [--dwell-ms <milliseconds>]\n' "${0##*/}"
}

if [[ ${1:-} == --help || ${1:-} == -h ]]; then
    usage
    exit 0
fi
if (( $# == 0 )); then
    usage >&2
    exit 2
fi

repo_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd) || exit 1
medea="$repo_dir/build/medea"
if [[ ! -x "$medea" ]]; then
    printf 'Medea is missing. Build it with cmake -S . -B build && cmake --build build.\n' >&2
    exit 1
fi
if ! command -v python3 >/dev/null; then
    printf 'Python 3 is required to run the graph viewer.\n' >&2
    exit 1
fi

capture=("$medea")
if (( EUID != 0 )); then
    capture=(sudo "${capture[@]}")
fi
"${capture[@]}" "$@" --graph-stream | python3 "$repo_dir/tools/device_graph.py" --exit-on-eof
