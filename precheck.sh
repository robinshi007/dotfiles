#!/usr/bin/env bash
# Environment pre-check and Python tooling bootstrap.
#   ./precheck.sh          check only, no changes
#   ./precheck.sh -r       check, then create/install (update/delete ask Yes/No)
#   ./precheck.sh -r -y    check, then create/install/update, no prompts
# Idempotent: safe to re-run.
# Refuse to be sourced: 'exit' below would kill the caller's shell.
(return 0 2>/dev/null) && { echo "precheck.sh: source detected. Run it as './precheck.sh' instead." >&2; return 1; }

set -euo pipefail

ASSUME_YES=0 APPLY=0
while getopts "ry" opt; do
    case $opt in
        r) APPLY=1 ;;
        y) ASSUME_YES=1 ;;
        *) echo "Usage: $0 [-r] [-y]" >&2; exit 1 ;;
    esac
done
shift $((OPTIND - 1))
(($# == 0)) || { echo "Usage: $0 [-r] [-y]" >&2; exit 1; }
((ASSUME_YES && ! APPLY)) && { echo "WARN: -y requires -r" >&2; exit 1; }

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    GREEN=$'\e[32m' YELLOW=$'\e[33m' RED=$'\e[31m' RESET=$'\e[0m'
else
    GREEN='' YELLOW='' RED='' RESET=''
fi
ok()    { echo "[precheck] ${GREEN}OK: $*${RESET}"; }
warn()  { echo "[precheck] ${YELLOW}WARN: $*${RESET}" >&2; }
error() { echo "[precheck] ${RED}ERROR: $*${RESET}" >&2; }
info()  { echo "[precheck] $*"; }

# Prompt for update/delete ops. Auto-yes with -r -y, asks otherwise, skips on No.
confirm() {
    local msg=$1
    if ((ASSUME_YES)); then return 0; fi
    read -r -p "[precheck] $msg [y/N] " ans
    [[ "$ans" =~ ^[Yy]([Ee][Ss])?$ ]]
}

# ---------- checks (always run, fail closed) ----------
[[ "${SHELL:-}" != */bash ]] && { error "Default shell is '${SHELL:-unset}', expected bash. Run: chsh -s /bin/bash"; exit 1; }
if [[ "$(bash -c 'echo $BASH_VERSION' 2>/dev/null || true)" =~ ^([0-9]+)\.([0-9]+) ]]; then
    major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]}
    (( major < 5 || (major == 5 && minor < 2) )) && { error "bash ${major}.${minor} found, need >= 5.2."; exit 1; }
else
    error "Cannot determine bash version."; exit 1
fi
ok "bash ${major}.${minor} as default shell"

. /etc/os-release
distro=${ID:-} ver=${VERSION_ID:-}
case "$distro" in
    debian) supported=("12" "13") ;;
    ubuntu) supported=("24.04" "26.04") ;;
    *) error "Unsupported distro: '$distro' (need Debian or Ubuntu)."; exit 1 ;;
esac
[[ " ${supported[*]} " == *" $ver "* ]] || { error "Unsupported $distro version $ver (need one of: ${supported[*]})."; exit 1; }
ok "$PRETTY_NAME"

# ---------- check-only mode ----------
# ---------- tool presence + versions (informational, both modes) ----------
for tool in python3 pipx uv; do
    if command -v "$tool" >/dev/null 2>&1; then
        ok "$tool installed: $("$tool" --version 2>&1 | head -1)"
    else
        warn "$tool not installed. Re-run with -r to install"
    fi
done

# List stable default CPython versions from `uv python list --output-format json`.
# Usage: uv_list_pythons <installed|available>
uv_list_pythons() {
    local scope=$1 raw
    if [[ "$scope" == installed ]]; then
        raw=$(uv python list --managed-python --only-installed --output-format json 2>/dev/null) || return 1
    else
        raw=$(uv python list --managed-python --output-format json 2>/dev/null) || return 1
    fi
    if command -v jq >/dev/null 2>&1; then
        printf '%s' "$raw" | jq -r --arg scope "$scope" '
            if type != "array" then error("expected array") else . end
            | .[]
            | select(
                .implementation == "cpython"
                and ((.variant // "default") == "default")
                and ($scope != "installed" or (.path != null and .path != ""))
                and (.version | type == "string" and test("^[0-9]+\\.[0-9]+\\.[0-9]+$"))
            )
            | .version
        ' 2>/dev/null | sort -Vu
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, re, sys
scope = sys.argv[1]
data = json.load(sys.stdin)
if not isinstance(data, list):
    sys.exit(1)
for item in data:
    if not isinstance(item, dict):
        continue
    if item.get("implementation") != "cpython":
        continue
    if (item.get("variant") or "default") != "default":
        continue
    if scope == "installed" and not item.get("path"):
        continue
    ver = item.get("version")
    if isinstance(ver, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", ver):
        print(ver)
' "$scope" <<<"$raw" 2>/dev/null | sort -Vu
    else
        return 2
    fi
}

append_bash_local() {
    local content=$1
    if [[ -s ~/.bash_local && -n "$(tail -c 1 ~/.bash_local)" ]]; then
        printf '\n' >> ~/.bash_local
    fi
    printf '%s\n' "$content" >> ~/.bash_local
}

validate_uv_python_block() {
    local marker='# precheck uv python:'
    if [[ ! -f ~/.bash_local ]] || ! grep -qs "^${marker}" ~/.bash_local; then
        return 0
    fi
    local rc=0
    awk '
        /^# precheck uv python:/ {
            markers++
            if (markers > 1) { err = "duplicate"; exit 2 }
            expect_path = 1
            next
        }
        expect_path {
            if ($0 !~ /^export PATH="[^":]*(\/uv\/python\/|cpython-)[^":]*:\$PATH"$/) {
                err = "unrecognized"
                exit 3
            }
            expect_path = 0
            next
        }
        END {
            if (err != "") exit (err == "duplicate" ? 2 : 3)
            if (expect_path) exit 4
        }
    ' ~/.bash_local || rc=$?
    case "$rc" in
        0) return 0 ;;
        2)
            error "Multiple '${marker}' markers found in ~/.bash_local; fix manually (file left unchanged)."
            return 1
            ;;
        3)
            error "Line after '${marker}' in ~/.bash_local is not a single managed uv python PATH export; fix manually (file left unchanged)."
            return 1
            ;;
        4)
            error "Orphan '${marker}' marker at end of ~/.bash_local; fix manually (file left unchanged)."
            return 1
            ;;
        *)
            error "Failed to validate ~/.bash_local (rc=$rc); file left unchanged."
            return 1
            ;;
    esac
}

update_uv_python_path() {
    local export_line=$1
    local marker='# precheck uv python:'
    if [[ ! -f ~/.bash_local ]] || ! grep -qs "^${marker}" ~/.bash_local; then
        info "Setting uv python as default in ~/.bash_local"
        append_bash_local "$(printf '# precheck uv python: default to uv-managed python\n%s' "$export_line")"
        return 0
    fi
    validate_uv_python_block || return 1
    local tmp_local rc=0
    tmp_local=$(mktemp "${HOME}/.bash_local.XXXXXX")
    awk -v line="$export_line" '
        /^# precheck uv python:/ {
            markers++
            if (markers > 1) { err = "duplicate"; exit 2 }
            print
            expect_path = 1
            next
        }
        expect_path {
            if ($0 !~ /^export PATH="[^":]*(\/uv\/python\/|cpython-)[^":]*:\$PATH"$/) {
                err = "unrecognized"
                exit 3
            }
            if ($0 != line) changed = 1
            print line
            expect_path = 0
            next
        }
        { print }
        END {
            if (err != "") exit (err == "duplicate" ? 2 : 3)
            if (expect_path) exit 4
            if (!changed) exit 10
        }
    ' ~/.bash_local > "$tmp_local" || rc=$?
    case "$rc" in
        0)
            info "Updating uv python path in ~/.bash_local"
            mv -f -- "$tmp_local" ~/.bash_local
            ;;
        10)
            rm -f -- "$tmp_local"
            ;;
        2)
            rm -f -- "$tmp_local"
            error "Multiple '${marker}' markers found in ~/.bash_local; fix manually (file left unchanged)."
            return 1
            ;;
        3)
            rm -f -- "$tmp_local"
            error "Line after '${marker}' in ~/.bash_local is not a single managed uv python PATH export; fix manually (file left unchanged)."
            return 1
            ;;
        4)
            rm -f -- "$tmp_local"
            error "Orphan '${marker}' marker at end of ~/.bash_local; fix manually (file left unchanged)."
            return 1
            ;;
        *)
            rm -f -- "$tmp_local"
            error "Failed to update ~/.bash_local (rc=$rc); file left unchanged."
            return 1
            ;;
    esac
}

if command -v uv >/dev/null 2>&1; then
    rc=0
    installed_py=$(uv_list_pythons installed | tr '\n' ' ') || rc=$?
    installed_py=${installed_py% }
    if ((rc == 2)); then
        warn "uv installed; install jq or python3 (re-run with -r) to inspect uv-managed pythons"
    elif ((rc != 0)); then
        warn "failed to query uv-managed pythons"
    elif [[ -n "$installed_py" ]]; then
        ok "uv-managed pythons: $installed_py"
        default_py=$(uv python find --system --managed-python 2>/dev/null || true)
        ok "uv default python: $( [[ -n "$default_py" ]] && "$default_py" --version 2>&1 | awk '{print $NF}' || echo "none")"
    else
        warn "uv installed but no uv-managed python. Re-run with -r to install"
    fi
fi

if ((APPLY)); then
    info "Apply mode (-r): will create/install (update/delete: $( ((ASSUME_YES)) && echo auto-yes || echo ask ))"
    validate_uv_python_block || exit 1
else
    info "Check-only mode. Re-run with -r to apply, add -y to skip prompts."
    exit 0
fi

# ---------- system update (destructive-ish: ask without -y) ----------
apt_updated=0
if confirm "Run 'apt update && apt upgrade -y'? (system update)"; then
    sudo apt update
    apt_updated=1
    sudo apt upgrade -y
else
    info "Skipped: apt update/upgrade"
fi

# ---------- install common packages (skip already installed) ----------
pkgs=()
for p in curl git vim ripgrep jq tmux python3 python3-pip pipx; do
    if ! dpkg-query -W -f='${Status}\n' "$p" 2>/dev/null | grep -qx 'install ok installed'; then
        pkgs+=("$p")
    fi
done
if ((${#pkgs[@]})); then
    if ((! apt_updated)); then
        sudo apt update
        apt_updated=1
    fi
    info "Installing missing packages: ${pkgs[*]}"
    sudo apt install -y "${pkgs[@]}"
else
    info "OK: all common packages already installed"
fi

# Idempotent ensurepath: keep managed ~/.bashrc clean by recording local PATH in ~/.bash_local
export PATH="$HOME/.local/bin:$PATH"
if ! grep -qs 'precheck local bin' ~/.bash_local 2>/dev/null && ! grep -qs 'pipx/venvs/bin\|\.local/bin' ~/.bashrc 2>/dev/null; then
    append_bash_local $'# precheck local bin\nexport PATH="$HOME/.local/bin:$PATH"'
fi

# ---------- uv via pipx ----------
if ! command -v uv >/dev/null 2>&1; then
    info "Installing uv via pipx..."
    pipx install uv
else
    info "OK: uv $(uv --version | awk '{print $2}') already installed"
fi

# ---------- latest python via uv, set as default ----------
latest_rc=0
latest=$(uv_list_pythons installed | tail -1) || latest_rc=$?
fresh_rc=0
fresh=$(uv_list_pythons available | tail -1) || fresh_rc=$?
target_py=""
if ((latest_rc != 0)); then
    warn "Could not query uv-managed installed pythons; skipping python update check"
elif [[ -z "$latest" ]]; then
    if ((fresh_rc == 0)) && [[ -n "$fresh" ]]; then
        info "Installing cpython ${fresh} via uv..."
        uv python install "$fresh"
        target_py=$fresh
    else
        warn "Could not determine an available stable cpython version from uv; skipping python installation"
    fi
elif ((fresh_rc != 0)) || [[ -z "$fresh" ]]; then
    warn "Could not query available uv python versions (installed: $latest)"
    target_py=$latest
elif [[ "$fresh" != "$latest" && "$(printf '%s\n%s\n' "$latest" "$fresh" | sort -V | tail -1)" == "$fresh" ]]; then
    # an even newer stable release exists: that's an update -> ask
    if confirm "Newer python than ${latest} available (${fresh}). Install it?"; then
        uv python install "$fresh"
        target_py=$fresh
    else
        info "Skipped: newer python"
        target_py=$latest
    fi
else
    info "OK: python $latest (latest available) already installed"
    target_py=$latest
fi

if [[ -n "$target_py" ]]; then
    default_py=$(uv python find --system --managed-python "$target_py" 2>/dev/null || true)
    if [[ -n "$default_py" && -f "$default_py" ]]; then
        py_dir=$(dirname "$default_py")
        export_line="export PATH=\"${py_dir}:\$PATH\""
        managed_export_re='^export PATH="[^":]*(/uv/python/|cpython-)[^":]*:\$PATH"$'
        if [[ "$export_line" =~ $managed_export_re ]]; then
            update_uv_python_path "$export_line"
        else
            warn "Resolved python path is not a managed uv python (${default_py}); leaving ~/.bash_local unchanged"
        fi
    fi
fi

info "Done. Open a new shell (or: source ~/.bashrc) to pick up PATH changes."
