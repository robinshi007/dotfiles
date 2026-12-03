#!/usr/bin/env bash
# Isolated Bash checks; does not use the caller's HOME.
set -euo pipefail
trap 'printf "FAIL: line %s\n" "$LINENO" >&2' ERR

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
home=$(mktemp -d)
trap 'rm -r -- "$home"' EXIT
ln -s -- "$here/dotfiles/bashrc" "$home/.bashrc"
: >"$home/.dircolors"

run() {
    local scenario=$1
    shift
    env -i HOME="$home" PATH=/usr/bin:/bin "$@" "$BASH" --noprofile --norc -eic '
        : >"$HOME/expected-startup"
        if [[ $1 == defaults ]]; then
            # Bash can set TERM=dumb even when TERM is absent from the environment.
            unset TERM LC_ALL
            # Probe Bash itself; locale charmap may succeed with a fallback charset.
            (export LC_ALL=en_US.UTF-8) >"$HOME/expected-startup" 2>&1
        fi
        source "$HOME/.bashrc" >"$HOME/startup" 2>&1
        diff -u "$HOME/expected-startup" "$HOME/startup" >&2
        case $1 in
            defaults)
                [[ $(printenv TERM) == xterm-256color ]]
                [[ $(printenv LC_ALL) == en_US.UTF-8 ]]
                unset TERM LC_ALL
                ;;
            missing_locale) unset LC_ALL; PATH= ;;
        esac
        term_info
        case $1 in
            defaults) [[ ! ${TERM+x} && ! ${LC_ALL+x} ]] ;;
            inherited)
                [[ $TERM == tmux-256color && $LC_CTYPE == C && $LC_ALL == "$2" ]]
                "$BASH" --noprofile --norc -c '\''! declare -F term_info'\''
                ;;
            empty) [[ ${TERM-unset} == "" && ${LC_ALL-unset} == "" ]] ;;
        esac
    ' bash "$scenario" "$utf8" 2>"$home/stderr" || {
        cat "$home/stderr" >&2
        return 1
    }
}

ascii=$(env -i LC_ALL=C locale charmap)
utf8=$(env -i locale -a | awk 'tolower($0) ~ /utf-?8$/ && !found++ { print }')
[[ -n $utf8 ]]

unset_values=$'COLORTERM=(unset)\nLANG=(unset)\nLC_CTYPE=(unset)\nLC_ALL=(unset)'
actual=$(run defaults ${LOCPATH+"LOCPATH=$LOCPATH"})
[[ $actual == $'TERM=(unset)\n'"$unset_values"$'\n'"charset=$ascii" ]]

actual=$(run inherited TERM=tmux-256color COLORTERM= LANG=C LC_CTYPE=C LC_ALL="$utf8")
[[ $actual == $'TERM=tmux-256color\nCOLORTERM=\'\'\nLANG=C\nLC_CTYPE=C\n'"LC_ALL=$utf8"$'\ncharset=UTF-8' ]]

actual=$(run empty TERM= LC_ALL=)
[[ $actual == $'TERM=\'\'\nCOLORTERM=(unset)\nLANG=(unset)\nLC_CTYPE=(unset)\nLC_ALL=\'\'\n'"charset=$ascii" ]]

actual=$(run missing_locale TERM=dumb LC_ALL=C)
[[ $actual == $'TERM=dumb\n'"$unset_values"$'\ncharset=(unavailable)' ]]
printf 'term_info tests passed\n'
