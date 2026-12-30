#!/bin/zsh
# Inspect the actual archives without launching or installing Warden.
set -euo pipefail
cd "${0:A:h}/../dist"
shasum -a 256 -c SHA256SUMS.txt
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
for variant in universal arm64 x86_64; do
  ditto -x -k "Warden-$variant.zip" "$scratch/$variant"
  app="$scratch/$variant/Warden.app"
  plutil -lint "$app/Contents/Info.plist"
  codesign --verify --strict --all-architectures "$app"
  binary="$app/Contents/MacOS/Warden"
  if [[ $variant == universal ]]; then
    lipo "$binary" -verify_arch arm64
    lipo "$binary" -verify_arch x86_64
  else
    [[ "$(lipo -archs "$binary")" == "$variant" ]]
  fi
  # The updater compares the full version with the release's tag.
  base=$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")
  full=$(plutil -extract WardenVersion raw "$app/Contents/Info.plist")
  [[ $full == $base || $full == $base-* ]]
  echo "Verified $variant ($(lipo -archs "$binary"))"
done
echo "Publish as v$full"
