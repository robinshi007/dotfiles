#!/usr/bin/env bash
# Isolated tests for precheck.sh using a temporary HOME and stubbed PATH.
set -euo pipefail
trap 'printf "FAIL: line %s\n" "$LINENO" >&2' ERR

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
base=$(mktemp -d)
trap 'rm -rf -- "$base"' EXIT
home=$base/home
bin=$base/bin
mkdir -p -- "$home" "$bin"

cat >"$bin/sudo" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$bin/dpkg-query" <<'EOF'
#!/usr/bin/env bash
printf 'install ok installed\n'
EOF
cat >"$bin/pipx" <<'EOF'
#!/usr/bin/env bash
printf '1.7.0\n'
EOF
cat >"$bin/uv" <<'EOF'
#!/usr/bin/env bash
case "${1-} ${2-}" in
    "--version ") printf 'uv 0.6.0\n' ;;
    "python list")
        printf 'cpython-%s-linux-x86_64-gnu %s/.local/share/uv/python/cpython-%s/bin/python3\n' \
            "$FAKE_PY_VER" "$HOME" "$FAKE_PY_VER"
        ;;
    "python find")
        printf '%s/.local/share/uv/python/cpython-%s/bin/python3\n' "$HOME" "$FAKE_PY_VER"
        ;;
    "python install") exit 0 ;;
esac
EOF
chmod +x -- "$bin"/{sudo,dpkg-query,pipx,uv}

seed_py() {
    local ver=$1 dir
    dir=$home/.local/share/uv/python/cpython-$ver/bin
    mkdir -p -- "$dir"
    cat >"$dir/python3" <<EOF
#!/usr/bin/env bash
printf 'Python %s\n' "$ver"
EOF
    chmod +x -- "$dir/python3"
}

run_precheck() {
    (
        HOME=$home SHELL=/bin/bash NO_COLOR=1 PATH=$bin:$PATH FAKE_PY_VER=$1 \
            "$here/precheck.sh" "${@:2}"
    ) >"$base/out" 2>&1
}

# Reject -y without -r
if run_precheck 3.13.1 -y; then
    printf 'FAIL: expected -y without -r to fail\n' >&2
    exit 1
fi
grep -Fq -- '-y requires -r' "$base/out"

# Check-only mode writes nothing to HOME
seed_py 3.13.1
run_precheck 3.13.1
grep -Fq -- 'Check-only mode' "$base/out"
[[ ! -e "$home/.bash_local" ]]

# Apply mode creates ~/.bash_local with managed python path
run_precheck 3.13.1 -r -y
grep -Fq -- "cpython-3.13.1/bin" "$home/.bash_local"

# Re-running after a newer managed Python updates the path instead of leaving stale entry
seed_py 3.13.2
run_precheck 3.13.2 -r -y
grep -Fq -- "cpython-3.13.2/bin" "$home/.bash_local"
! grep -Fq -- "cpython-3.13.1/bin" "$home/.bash_local"

printf 'PASS: isolated precheck.sh tests\n'
