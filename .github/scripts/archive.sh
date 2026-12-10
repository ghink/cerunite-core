#!/usr/bin/env bash
set -euo pipefail

target=$1
tag=$2
mkdir -p "$3"
destination=$(cd "$3" && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

export GOOS=${target%%-*} GOARCH=${target#*-} CGO_ENABLED=0
case "$GOARCH" in
  armv[567]) export GOARM=${GOARCH#armv} GOARCH=arm ;;
esac
binary=cerunite
if [[ $GOOS == windows ]]; then binary=cerunite.exe; fi
go build -mod=readonly -trimpath -tags no_otel -ldflags="-s -w -X main.buildVersion=$tag" -o "$stage/$binary" .
cp LICENSE config.example.yaml "$stage/"

cd "$stage"
archive="$destination/cerunite-core-${tag/+/_}-$target"
if [[ $GOOS == windows ]]; then
  zip -q -X "$archive.zip" "$binary" LICENSE config.example.yaml
else
  COPYFILE_DISABLE=1 tar -czf "$archive.tar.gz" "$binary" LICENSE config.example.yaml
fi
