#!/bin/bash
# 핵심 테스트와 동영상 테스트를 동시에 실행합니다.
cd "$(dirname "$0")"; W=$(mktemp -d "${TMPDIR:-/tmp}/svtest.XXXXXX")
run() {
  mkdir -p "$W/$1"
  swiftc -swift-version 5 -target arm64-apple-macosx14.0 -suppress-warnings Sources/VaultCore.swift Sources/Media.swift "Tests/$1/main.swift" -o "$W/$1.bin" \
    && "$W/$1.bin" "$W/$1"
}
run core > "$W/core.log" 2>&1 & A=$!
run media > "$W/media.log" 2>&1 & B=$!
wait $A; RA=$?; wait $B; RB=$?
cat "$W/core.log" "$W/media.log"
chmod -RN "$W"; rm -rf "$W"
exit $((RA || RB))
