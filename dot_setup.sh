#!/usr/bin/env bash
# Check repo-to-HOME dotfile changes; pass -r to apply.
(return 0 2>/dev/null) && { echo "dot_setup.sh: source detected. Run it as './dot_setup.sh' instead." >&2; return 1; }
set -euo pipefail

script=${BASH_SOURCE[0]}
[[ $script == */* ]] || script=./$script
# shellcheck source=dot_sync.sh
. "${script%/*}/dot_sync.sh"
dot_main setup "$@"
