#!/bin/sh
# Runs a go command on the checker (vet, test) with every cache inside this folder and nothing fetched.
set -e
D="$(cd "$(dirname "$0")" && pwd)"
cd "$D/checker"
HOME="$D/.home" XDG_CONFIG_HOME="$D/.home/.config" GOCACHE="$D/.gocache" GOPATH="$D/.gopath" GOMODCACHE="$D/.gomodcache" \
  GOFLAGS=-mod=mod GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOWORK=off CGO_ENABLED=0 \
  go "$@" 2>&1
