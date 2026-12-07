#!/bin/sh
set -eu
HUSHROLL_TEST_EXCHANGE=$(mktemp -d)
export HUSHROLL_TEST_EXCHANGE
trap 'rm -rf "$HUSHROLL_TEST_EXCHANGE"' EXIT
export CGO_ENABLED=0
go test -count=1 -run '^TestExchange$' ./internal/mith
GOOS=js GOARCH=wasm go test -short -count=1 -exec="$(go env GOROOT)/lib/wasm/go_js_wasm_exec" ./...
test -s "$HUSHROLL_TEST_EXCHANGE/wasm.proof"
go test -count=1 -run '^TestExchange$' ./internal/mith
