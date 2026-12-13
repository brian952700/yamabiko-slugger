#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Build static (CGO-free) tsubasa binaries for Linux servers.
# Usage: deploy/build-linux.sh [arch ...]   (default: amd64 arm64)
#
# Output: dist/<arch>/tsubasa-{client,server,middle,tun}
# Static = no libc dependency, so they run on any glibc/musl box of that arch.
set -euo pipefail
cd "$(dirname "$0")/.."

archs=("$@")
[ ${#archs[@]} -eq 0 ] && archs=(amd64 arm64)

cmds=(tsubasa-client tsubasa-server tsubasa-middle tsubasa-tun)
ldflags="-s -w"   # strip symbols/debug for a smaller binary

for arch in "${archs[@]}"; do
	out="dist/${arch}"
	mkdir -p "$out"
	for cmd in "${cmds[@]}"; do
		echo "building $out/$cmd"
		CGO_ENABLED=0 GOOS=linux GOARCH="$arch" \
			go build -trimpath -ldflags "$ldflags" -o "$out/$cmd" "./cmd/$cmd"
	done
done

echo
echo "done:"
find dist -type f -name 'tsubasa-*' -printf '  %p\t%s bytes\n' 2>/dev/null || ls -lR dist
