# shellcheck shell=bash
# Shared planning and apply logic for dot_setup.sh and dot_collect.sh.
# Baselines: Debian 13 and Ubuntu 26.04. macOS is unsupported.
# Requires Linux, Bash 5.2+, GNU findutils and ACL-enabled GNU coreutils.

dot_ok()   { printf '[%s] %sOK: %s%s\n' "$label" "$green" "$*" "$reset"; }
dot_warn() { printf '[%s] %sWARN: %s%s\n' "$label" "$yellow" "$*" "$reset" >&2; }
dot_die()  { printf '[%s] %sERROR: %s%s\n' "$label" "$red" "$*" "$reset" >&2; exit 1; }
dot_info() { printf '[%s] %s\n' "$label" "$*"; }

dot_dir() (
    CDPATH= cd -P -- "$1" || return
    local path=$PWD
    # Bash can retain a leading // even though Linux treats it as /.
    while [[ $path == //* ]]; do path=${path#/}; done
    # A suffix keeps command substitution from stripping newlines in the path.
    printf '%s.' "$path"
)

dot_outside_repo() {
    [[ $1 != "$repo" && $1 != "${repo%/}/"* ]] ||
        dot_die "HOME target is inside repository: $(printf '%q' "$1")"
}

dot_check_path() {
    local path=$1 rest=$2
    while [[ $rest == */* ]]; do
        path+=/${rest%%/*}
        rest=${rest#*/}
        [[ ! -L $path ]] || dot_die "Symlink: $(printf '%q' "$path")"
        if [[ -e $path && ( ! -d $path || ! -x $path ) ]]; then
            dot_die "Expected searchable directory: $(printf '%q' "$path")"
        fi
    done
    path+=/$rest
    [[ ! -L $path ]] || dot_die "Symlink: $(printf '%q' "$path")"
    [[ ! -e $path || -f $path ]] || dot_die "Expected regular file: $(printf '%q' "$path")"
}

dot_signature() {
    # Exclude atime: comparison, staging, and backup reads may change it.
    stat -c '%u:%g:%a|%d:%i:%s:%y:%z' -- "$1"
}

dot_verify_target() {
    local actual
    actual=$(dot_signature "$2") && [[ $actual == "${signatures[$1]}" ]] ||
        dot_die "Destination changed after planning: $(printf '%q' "$2")"
}

dot_check_backup() {
    local permissions
    dot_outside_repo "$backup"
    [[ ! -L $backup ]] || dot_die "Symlink: $(printf '%q' "$backup")"
    if [[ -e $backup ]]; then
        [[ -d $backup && -O $backup && -x $backup ]] ||
            dot_die "Expected owned, searchable backup directory: $(printf '%q' "$backup")"
        permissions=$(stat -c '%a' -- "$backup")
        (( (8#$permissions & 022) == 0 )) ||
            dot_die "Backup directory is writable by others: $(printf '%q' "$backup")"
    fi
}

dot_backup() (
    umask 077
    local batch rel saved
    dot_check_backup
    [[ -d $backup ]] || mkdir -m 700 -- "$backup"
    batch=$(mktemp -d -- "$backup/batch.XXXXXXXX")
    trap 'rm -rf -- "$batch"' EXIT
    for rel in "${pending[@]}"; do
        [[ ${actions[$rel]} == replace ]] || continue
        dot_check_path "$home" "$rel"
        dot_verify_target "$rel" "$home/$rel"
        saved=$batch/$rel
        mkdir -p -- "${saved%/*}"
        cp -p -- "$home/$rel" "$saved"
    done
    trap - EXIT
    dot_info "Backup: $(printf '%q' "$batch")"
)

dot_apply() (
    umask 022
    local rel from to stage metadata dir
    local -a staged=() destinations=() created_dirs=()
    trap '
        for stage in "${staged[@]}"; do rm -f -- "$stage/file"; rmdir -- "$stage" 2>/dev/null || true; done
        for ((idx=${#created_dirs[@]}-1; idx>=0; idx--)); do rmdir -- "${created_dirs[$idx]}" 2>/dev/null || true; done
    ' EXIT

    # Stage all copies before replacing any file. A failed copy leaves originals intact.
    for rel in "${pending[@]}"; do
        dot_check_path "$tree" "${mapped[$rel]}"
        dot_check_path "$home" "$rel"
        from=$tree/${mapped[$rel]} to=$home/$rel
        if [[ $mode == collect ]]; then
            from=$home/$rel to=$tree/${mapped[$rel]}
        fi
        if [[ ${actions[$rel]} == create ]]; then
            dir=${to%/*}
            if [[ ! -d $dir ]]; then
                local cur=$dir missing=()
                while [[ ! -d $cur && $cur != / && $cur != . ]]; do
                    missing+=("$cur")
                    cur=${cur%/*}
                done
                mkdir -p -- "$dir"
                for ((idx=${#missing[@]}-1; idx>=0; idx--)); do
                    created_dirs+=("${missing[$idx]}")
                done
            fi
        else
            dot_verify_target "$rel" "$to"
        fi
        stage=$(mktemp -d -- "${to%/*}/${stage_prefix}XXXXXXXX")
        staged+=("$stage")
        destinations+=("$to")
        cp -- "$from" "$stage/file"
        if [[ ${actions[$rel]} == create ]]; then
            chmod go-w -- "$stage/file"
        else
            chmod u+w -- "$stage/file"
            # GNU cp's mode preservation includes the access ACL.
            cp --attributes-only --preserve=mode,ownership -- "$to" "$stage/file"
            metadata=$(stat -c '%u:%g:%a' -- "$stage/file")
            [[ $metadata == "${signatures[$rel]%%|*}" ]] ||
                dot_die "Cannot preserve destination owner, group or mode: $(printf '%q' "$to")"
        fi
    done
    if ((backup_needed)); then
        dot_backup
    fi

    local i
    for i in "${!staged[@]}"; do
        rel=${pending[$i]}
        to=${destinations[$i]}
        dot_check_path "$tree" "${mapped[$rel]}"
        dot_check_path "$home" "$rel"
        if [[ ${actions[$rel]} == create ]]; then
            ln -T -- "${staged[$i]}/file" "$to"
        else
            # This check and rename are separate; concurrent writers can still race.
            dot_verify_target "$rel" "$to"
            mv -fT -- "${staged[$i]}/file" "$to"
        fi
        dot_ok "Applied: $(printf '%q' "$to")"
    done
    created_dirs=()
)

dot_main() {
    local mode=$1
    shift
    local label=dot_$mode green='' yellow='' red='' reset=''
    local platform
    platform=$(uname -s) && [[ $platform == Linux ]] ||
        dot_die 'Linux is required; macOS is unsupported.'
    (( BASH_VERSINFO[0] > 5 || (BASH_VERSINFO[0] == 5 && BASH_VERSINFO[1] >= 2) )) ||
        dot_die "Bash 5.2 or newer is required (running $BASH_VERSION)."
    if [[ -t 1 && -z ${NO_COLOR:-} ]]; then
        green=$'\e[32m' yellow=$'\e[33m' red=$'\e[31m' reset=$'\e[0m'
    fi
    local opt OPTIND=1 apply=0
    while getopts 'r' opt; do
        case $opt in
            r) apply=1 ;;
            *) dot_die "Usage: $0 [-r]" ;;
        esac
    done
    shift "$((OPTIND - 1))"
    (($# == 0)) || dot_die "Usage: $0 [-r]"

    local repo tree home=${HOME:-} backup
    repo=$(dot_dir "${BASH_SOURCE[0]%/*}")
    repo=${repo%.}
    tree=${repo%/}/dotfiles
    [[ -d $tree && ! -L $tree ]] || dot_die "Expected real repo directory: $(printf '%q' "$tree")"
    while [[ $home != / && $home == */ ]]; do home=${home%/}; done
    [[ $home == /* && -d $home && ! -L $home && -x $home ]] ||
        dot_die "Expected absolute, searchable HOME directory: $(printf '%q' "$home")"
    home=$(dot_dir "$home")
    home=${home%.}
    home=${home%/}
    backup=$home/.dotfiles-backup

    local -a entries=() targets=() pending=()
    local -A mapped=() actions=() signatures=()
    local entry source rel parent target destination status backup_needed=0 stage_prefix=.dot-sync.
    # An empty record signals successful traversal (find errors must not yield a partial plan).
    mapfile -d '' -t entries < <(
        find -P "$tree" -mindepth 1 \( -type d -name "$stage_prefix*" -prune \) -o -printf '%y%P\0' &&
            printf '\0'
    )
    ((${#entries[@]})) && [[ -z ${entries[-1]} ]] || dot_die 'Could not enumerate repo dotfiles'
    for entry in "${entries[@]}"; do
        [[ -n $entry ]] || break
        source=${entry:1}
        case ${entry:0:1} in
            d) continue ;;
            f) ;;
            l) dot_die "Symlink: $(printf '%q' "$tree/$source")" ;;
            *) dot_die "Expected regular file or directory: $(printf '%q' "$tree/$source")" ;;
        esac
        rel=$source
        [[ $rel == .* ]] || rel=.$rel
        [[ ${rel%%/*} != .dotfiles-backup ]] || dot_die "Reserved backup path: $(printf '%q' "$rel")"
        [[ ! ${mapped[$rel]+x} ]] || dot_die "Mapping collision: $(printf '%q' "$rel")"
        mapped[$rel]=$source
        targets+=("$rel")
    done

    for rel in "${targets[@]}"; do
        parent=$rel
        while [[ $parent == */* ]]; do
            parent=${parent%/*}
            [[ ! ${mapped[$parent]+x} ]] || dot_die "File/ancestor mapping collision: $(printf '%q' "$parent")"
        done
        source=$tree/${mapped[$rel]}
        target=$home/$rel
        dot_outside_repo "$target"
        dot_check_path "$tree" "${mapped[$rel]}"
        dot_check_path "$home" "$rel"
        if [[ ! -f $target ]]; then
            if [[ $mode == collect ]]; then
                dot_warn "Missing: $(printf '%q' "$target")"
                continue
            fi
            actions[$rel]=create
        else
            destination=$target
            if [[ $mode == collect ]]; then destination=$source; fi
            signatures[$rel]=$(dot_signature "$destination")
            if cmp -s -- "$source" "$target"; then
                dot_ok "Unchanged: $(printf '%q' "$target")"
                continue
            else
                status=$?
                ((status == 1)) || dot_die "Cannot compare: $(printf '%q' "$source") and $(printf '%q' "$target")"
            fi
            actions[$rel]=replace
            if [[ $mode == setup ]]; then backup_needed=1; fi
        fi
        pending+=("$rel")
    done

    if ((backup_needed)); then
        dot_check_backup
    fi
    local src_path dst_path src_mode dst_mode widened
    for rel in "${pending[@]}"; do
        src_path=$tree/${mapped[$rel]}
        dst_path=$home/$rel
        if [[ $mode == collect ]]; then
            src_path=$home/$rel
            dst_path=$tree/${mapped[$rel]}
        fi
        dot_info "Plan: ${actions[$rel]} $(printf '%q' "$dst_path")"
        if [[ ${actions[$rel]} == replace ]]; then
            src_mode=$(( 8#$(stat -c '%a' -- "$src_path") & 0777 ))
            dst_mode=$(( 8#$(stat -c '%a' -- "$dst_path") & 0777 ))
            widened=$(( dst_mode & ~src_mode ))
            if (( (widened & 0077) != 0 )); then
                if (( (src_mode & 0077) == 0 && (dst_mode & 0044) != 0 )); then
                    dot_warn "Permissions widen (owner-only source exposed to group/other; mode bits only, ACLs not evaluated): $(printf '%04o -> %04o %q' "$src_mode" "$dst_mode" "$dst_path")"
                else
                    dot_warn "Permissions widen (mode bits only; ACLs not evaluated): $(printf '%04o -> %04o %q' "$src_mode" "$dst_mode" "$dst_path")"
                fi
            fi
        fi
    done
    if ((!apply)); then
        dot_info 'Check-only mode. Re-run with -r to apply.'
    elif ((${#pending[@]})); then
        dot_info 'Apply mode (-r)'
        dot_apply
    fi
}
