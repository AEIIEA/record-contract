#!/bin/sh
# Builds the checker with the Go standard library only; nothing is fetched (GOPROXY=off), and every
# cache stays inside this folder.
set -e
D="$(cd "$(dirname "$0")" && pwd)"
cd "$D/checker"
HOME="$D/.home" XDG_CONFIG_HOME="$D/.home/.config" GOCACHE="$D/.gocache" GOPATH="$D/.gopath" GOMODCACHE="$D/.gomodcache" \
  GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 \
  go build -o "$D/checker/aeiiea-check" . 2>&1
