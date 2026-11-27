# Sourced only after the runner proves that /run is the VM's tmpfs.
trusted_guest_socket() {
    local path="$1" parent="${1%/*}" owner run_mount parent_mount socket_mount
    # Unix socket mode controls access to connect, not directory entry replacement.
    trusted_dir "$parent" && [[ ! -L "$path" && -S "$path" ]] &&
        owner=$(stat -c '%u' -- "$path") && [[ "$owner" == 0 ]] || return 1
    run_mount=$(mount_info ID /run) &&
        parent_mount=$(mount_info ID "$parent") &&
        socket_mount=$(mount_info ID "$path") &&
        [[ "$run_mount" =~ ^[1-9][0-9]*$ &&
           "$parent_mount" == "$run_mount" && "$socket_mount" == "$run_mount" ]]
}
