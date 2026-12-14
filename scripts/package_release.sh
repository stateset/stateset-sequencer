#!/usr/bin/env bash
# Package the two downloads from the same successful CI run without executing them.
set -euo pipefail

: "${RUNNER_TEMP:?Missing artifact directory}" "${VERSION:?Missing release version}"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.+-]+)?$ ]] || exit 1
binaries=(stateset-sequencer ves-validator)
for binary in "${binaries[@]}"; do
  path="$RUNNER_TEMP/release-$binary/$binary"
  if [[ ! -f "$path" || ! -s "$path" || -L "$path" ]]; then
    echo "Missing or invalid CI binary $binary" >&2
    exit 1
  fi
done

mkdir dist
cd dist
for binary in "${binaries[@]}"; do
  source_dir="$RUNNER_TEMP/release-$binary"
  archive="$binary-$VERSION-x86_64-unknown-linux-gnu.tar.gz"
  chmod 755 "$source_dir/$binary"
  tar -C "$source_dir" -czf "$archive" "$binary"
  tar -xOzf "$archive" "$binary" | cmp - "$source_dir/$binary"
  sha256sum "$archive" >> SHA256SUMS
done
sha256sum --check SHA256SUMS
