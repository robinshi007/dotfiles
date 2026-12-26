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
if [[ -n "${FAKE_UV_LOG:-}" ]]; then
    printf '%s\n' "$*" >>"$FAKE_UV_LOG"
fi
case "${1-} ${2-}" in
    "--version ") printf 'uv 0.14.0\n' ;;
    "python list")
        if [[ "${FAKE_UV_LIST_FAIL:-0}" == 1 ]]; then
            exit 1
        fi
        case " $* " in
            *" --only-installed "*)
                printf '%s\n' "${FAKE_UV_INSTALLED_JSON:-[]}"
                ;;
            *)
                printf '%s\n' "${FAKE_UV_AVAILABLE_JSON:-[]}"
                ;;
        esac
        ;;
    "python find")
        if [[ -n "${FAKE_UV_FIND_OVERRIDE:-}" ]]; then
            printf '%s\n' "$FAKE_UV_FIND_OVERRIDE"
            exit 0
        fi
        use_system=0
        ver=${FAKE_PY_VER:-}
        for arg in "${@:3}"; do
            case "$arg" in
                --system) use_system=1 ;;
                --*) ;;
                *) ver=$arg ;;
            esac
        done
        if ((use_system == 0)) && [[ -f "$PWD/.venv/bin/python3" ]]; then
            printf '%s/.venv/bin/python3\n' "$PWD"
            exit 0
        fi
        if [[ -n "$ver" ]]; then
            printf '%s/.local/share/uv/python/cpython-%s/bin/python3\n' "$HOME" "$ver"
        else
            exit 1
        fi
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

json_installed() {
    local ver=$1
    printf '[{"key":"cpython-%s-linux-x86_64-gnu","version":"%s","path":"%s/.local/share/uv/python/cpython-%s/bin/python3","url":null,"variant":"default","implementation":"cpython"}]' \
        "$ver" "$ver" "$home" "$ver"
}

json_available() {
    local stable=$1 installed=${2:-$1}
    printf '[
      {"key":"cpython-3.15.0a2-linux-x86_64-gnu","version":"3.15.0a2","path":null,"url":"https://example.invalid/a2","variant":"default","implementation":"cpython"},
      {"key":"cpython-%s+freethreaded-linux-x86_64-gnu","version":"%s","path":null,"url":"https://example.invalid/ft","variant":"freethreaded","implementation":"cpython"},
      {"key":"cpython-%s-linux-x86_64-gnu","version":"%s","path":null,"url":"https://example.invalid/s","variant":"default","implementation":"cpython"},
      {"key":"cpython-%s-linux-x86_64-gnu","version":"%s","path":"%s/.local/share/uv/python/cpython-%s/bin/python3","url":null,"variant":"default","implementation":"cpython"}
    ]' "$stable" "$stable" "$stable" "$stable" "$installed" "$installed" "$home" "$installed"
}

run_precheck() {
    local ver=$1
    shift
    (
        HOME=$home SHELL=/bin/bash NO_COLOR=1 PATH=$bin:$PATH \
            FAKE_PY_VER=$ver \
            FAKE_UV_INSTALLED_JSON="${FAKE_UV_INSTALLED_JSON:-$(json_installed "$ver")}" \
            FAKE_UV_AVAILABLE_JSON="${FAKE_UV_AVAILABLE_JSON:-$(json_available "$ver" "$ver")}" \
            "$here/precheck.sh" "$@"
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

# Appending to ~/.bash_local without trailing newline inserts newline first
printf 'export CUSTOM=1' >"$home/.bash_local"
run_precheck 3.13.2 -r -y
grep -qx -- 'export CUSTOM=1' "$home/.bash_local"
grep -qx -- '# precheck uv python: default to uv-managed python' "$home/.bash_local"

# Refuses to overwrite a user-modified line after the marker (file unchanged byte-for-byte)
printf '# precheck uv python: default to uv-managed python\nexport MY_SETTING=1\n' >"$home/.bash_local"
cp -- "$home/.bash_local" "$base/expected_bash_local"
if run_precheck 3.13.2 -r -y; then
    printf 'FAIL: expected custom line after marker to fail\n' >&2
    exit 1
fi
cmp -- "$base/expected_bash_local" "$home/.bash_local"

# R11: Refuses mixed PATH with user directories before or after managed dir (without mutating file at all)
printf '# precheck uv python: default to uv-managed python\nexport PATH="/opt/local/bin:%s/.local/share/uv/python/cpython-3.13.1/bin:$PATH"\n' \
    "$home" >"$home/.bash_local"
cp -- "$home/.bash_local" "$base/expected_bash_local"
if run_precheck 3.13.2 -r -y; then
    printf 'FAIL: expected mixed PATH (prefix dir) after marker to fail\n' >&2
    exit 1
fi
cmp -- "$base/expected_bash_local" "$home/.bash_local"

printf '# precheck uv python: default to uv-managed python\nexport PATH="%s/.local/share/uv/python/cpython-3.13.1/bin:/opt/local/bin:$PATH"\n' \
    "$home" >"$home/.bash_local"
cp -- "$home/.bash_local" "$base/expected_bash_local"
if run_precheck 3.13.2 -r -y; then
    printf 'FAIL: expected mixed PATH (suffix dir) after marker to fail\n' >&2
    exit 1
fi
cmp -- "$base/expected_bash_local" "$home/.bash_local"

# Refuses orphan marker at EOF (file unchanged byte-for-byte)
printf 'export KEEP=1\n# precheck uv python: default to uv-managed python\n' >"$home/.bash_local"
cp -- "$home/.bash_local" "$base/expected_bash_local"
if run_precheck 3.13.2 -r -y; then
    printf 'FAIL: expected orphan marker to fail\n' >&2
    exit 1
fi
cmp -- "$base/expected_bash_local" "$home/.bash_local"

# Refuses duplicate markers (file unchanged byte-for-byte)
printf '# precheck uv python: 1\nexport PATH="%s/.local/share/uv/python/cpython-3.13.1/bin:$PATH"\n# precheck uv python: 2\nexport PATH="%s/.local/share/uv/python/cpython-3.13.1/bin:$PATH"\n' \
    "$home" "$home" >"$home/.bash_local"
cp -- "$home/.bash_local" "$base/expected_bash_local"
if run_precheck 3.13.2 -r -y; then
    printf 'FAIL: expected duplicate markers to fail\n' >&2
    exit 1
fi
cmp -- "$base/expected_bash_local" "$home/.bash_local"

# JSON python detection tests (require jq or python3)
if command -v jq >/dev/null 2>&1 || command -v python3 >/dev/null 2>&1; then
    seed_py 3.13.5
    rm -f -- "$home/.bash_local"
    # System-only python (empty managed list) triggers `uv python install 3.13.5` and updates PATH to 3.13.5
    : >"$base/uv.log"
    FAKE_UV_LOG="$base/uv.log" FAKE_UV_INSTALLED_JSON='[]' \
        FAKE_UV_AVAILABLE_JSON="$(json_available 3.13.5 3.13.5)" \
        run_precheck "" -r -y
    grep -Fxq -- 'python install 3.13.5' "$base/uv.log"
    grep -Fxq -- 'python find --system --managed-python 3.13.5' "$base/uv.log"
    grep -Fq -- "cpython-3.13.5/bin" "$home/.bash_local"

    # R13: Outdated managed python + prerelease available: confirmed upgrade installs and selects exact 3.13.5
    rm -f -- "$home/.bash_local"
    : >"$base/uv.log"
    FAKE_UV_LOG="$base/uv.log" FAKE_UV_INSTALLED_JSON="$(json_installed 3.13.2)" \
        FAKE_UV_AVAILABLE_JSON="$(json_available 3.13.5 3.13.2)" \
        run_precheck 3.13.2 -r -y
    grep -Fxq -- 'python install 3.13.5' "$base/uv.log"
    grep -Fxq -- 'python find --system --managed-python 3.13.5' "$base/uv.log"
    grep -Fq -- "cpython-3.13.5/bin" "$home/.bash_local"
    ! grep -Fq -- '3.15.0a2' "$base/out"

    # R13: Declined upgrade skips install and keeps currently installed 3.13.2 in PATH
    rm -f -- "$home/.bash_local"
    : >"$base/uv.log"
    printf 'n\nn\n' | (
        HOME=$home SHELL=/bin/bash NO_COLOR=1 PATH=$bin:$PATH \
            FAKE_PY_VER=3.13.2 \
            FAKE_UV_LOG="$base/uv.log" \
            FAKE_UV_INSTALLED_JSON="$(json_installed 3.13.2)" \
            FAKE_UV_AVAILABLE_JSON="$(json_available 3.13.5 3.13.2)" \
            "$here/precheck.sh" -r
    ) >"$base/out" 2>&1
    ! grep -Fq -- 'python install' "$base/uv.log"
    grep -Fxq -- 'python find --system --managed-python 3.13.2' "$base/uv.log"
    grep -Fq -- "cpython-3.13.2/bin" "$home/.bash_local"

    # #9: Project .venv in CWD must NOT be picked up or written; two consecutive runs must both succeed.
    proj_dir=$base/project
    mkdir -p -- "$proj_dir/.venv/bin"
    printf '#!/usr/bin/env bash\nprintf "Python 3.13.2\n"\n' >"$proj_dir/.venv/bin/python3"
    chmod +x -- "$proj_dir/.venv/bin/python3"
    rm -f -- "$home/.bash_local"
    (
        cd -- "$proj_dir"
        HOME=$home SHELL=/bin/bash NO_COLOR=1 PATH=$bin:$PATH \
            FAKE_PY_VER=3.13.2 \
            FAKE_UV_INSTALLED_JSON="$(json_installed 3.13.2)" \
            FAKE_UV_AVAILABLE_JSON="$(json_available 3.13.2 3.13.2)" \
            "$here/precheck.sh" -r -y
        HOME=$home SHELL=/bin/bash NO_COLOR=1 PATH=$bin:$PATH \
            FAKE_PY_VER=3.13.2 \
            FAKE_UV_INSTALLED_JSON="$(json_installed 3.13.2)" \
            FAKE_UV_AVAILABLE_JSON="$(json_available 3.13.2 3.13.2)" \
            "$here/precheck.sh" -r -y
    ) >"$base/out" 2>&1
    grep -Fq -- "cpython-3.13.2/bin" "$home/.bash_local"
    ! grep -Fq -- ".venv" "$home/.bash_local"

    # #9: Empty installed + empty available must skip without calling unversioned `uv python install`.
    rm -f -- "$home/.bash_local"
    : >"$base/uv.log"
    FAKE_UV_LOG="$base/uv.log" FAKE_UV_INSTALLED_JSON='[]' FAKE_UV_AVAILABLE_JSON='[]' \
        run_precheck "" -r -y
    ! grep -Fq -- 'python install' "$base/uv.log"
    ! grep -Fq -- 'python find' "$base/uv.log"
    grep -Fq -- 'skipping python installation' "$base/out"

    # #9: Unmanaged path returned by uv python find must not be written to ~/.bash_local.
    rm -f -- "$home/.bash_local"
    FAKE_UV_FIND_OVERRIDE="$proj_dir/.venv/bin/python3" \
        FAKE_UV_INSTALLED_JSON="$(json_installed 3.13.2)" \
        FAKE_UV_AVAILABLE_JSON="$(json_available 3.13.2 3.13.2)" \
        run_precheck 3.13.2 -r -y
    ! grep -Fq -- ".venv" "$home/.bash_local"
    grep -Fq -- 'not a managed uv python' "$base/out"

    # Query failure must not report "latest available"
    FAKE_UV_LIST_FAIL=1 run_precheck 3.13.2 -r -y
    ! grep -Fq -- 'latest available' "$base/out"
fi

printf 'PASS: isolated precheck.sh tests\n'
