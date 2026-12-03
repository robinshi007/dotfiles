#!/bin/bash
set -euo pipefail

case "$#:${1-}" in
    0:) set -- --update --dry-run ;;
    1:-r) set -- --update ;;
    1:-h|1:--help) printf 'Usage: %s [-r]\nPreview a CLI update; -r applies.\n' "${0##*/}"; exit 0 ;;
    *) printf 'Usage: %s [-r]\n' "${0##*/}" >&2; exit 2 ;;
esac
exec "$(dirname -- "${BASH_SOURCE[0]}")/lhm/scripts/install-cli.sh" "$@"
