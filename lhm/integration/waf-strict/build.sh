#!/bin/sh
set -eu

src=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
out=${1:?usage: sh build.sh /absolute/new/build-directory}
case "$out" in
    /*) ;;
    *) printf '%s\n' 'build path must be absolute' >&2; exit 1 ;;
esac
export GOENV=off GOTOOLCHAIN=local GOWORK=off GOFLAGS= GOEXPERIMENT=
export GOPROXY=off GONOPROXY=none GOSUMDB=off CGO_ENABLED=0
export GOOS=linux GOARCH=amd64 GOAMD64=v1
if [ "$#" != 1 ] || [ "$(go env GOVERSION)" != go1.27.4 ]; then
    printf '%s\n' 'expected one argument and Go 1.27.4' >&2
    exit 1
fi
mod=github.com/hslatman/caddy-crowdsec-bouncer
archive=$(go env GOMODCACHE)/cache/download/$mod/@v/v0.15.0.zip
printf '%s  %s\n' ff4168395de1b7ed0c38cab382f181820a9be07e1accadf1c60251e61c73d1d5 "$archive" |
    sha256sum --check --status
mkdir -m 700 -- "$out"
mkdir -- "$out/tmp"
unzip -q "$archive" -d "$out/tmp"
mv -- "$out/tmp/$mod@v0.15.0" "$out/src"
cd "$out/src"
patch --batch --forward --fuzz=0 -p1 < "$src/bouncer-v0.15.0.patch"
go mod verify
mkdir -- internal/lhmappsecstrict lhm-trial
cp -- "$src/strict.go" internal/lhmappsecstrict/strict.go
cp -- "$src/trial/main.go.in" lhm-trial/main.go
cp -- "$src/trial/main_test.go.in" lhm-trial/main_test.go
cp -- "$src/trial/Caddyfile" lhm-trial/Caddyfile

export GOTMPDIR=$out/tmp
go build -mod=readonly -trimpath -buildvcs=false -o "$out/caddy" ./lhm-trial
