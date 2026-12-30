#!/bin/zsh
# Builds the real sources (minus the app entry point) into a throwaway test bundle and runs
# tests/main.swift. Spawns and kills only its own dummy processes. Needs Xcode command line tools.
set -euo pipefail
case "${1:-}" in
  --render) [[ $# == 2 && -n "$2" ]] || { echo "Expected --render DIRECTORY" >&2; exit 2; }
            set -- --render "${2:a}" ;;
  --fixtures|"") [[ $# -le 1 ]] || exit 2 ;;
  *) echo "Usage: ./tests/run.sh [--fixtures | --render DIRECTORY]" >&2; exit 2 ;;
esac
cd "${0:A:h}/.."
T=$(mktemp -d)
test_id="local.warden.tests.$(uuidgen)"
cleanup() {
  # Clean up only the submitted fixture if its executable is still ours.
  if [[ -f "$T/launch-job" ]]; then
    local target="gui/$(id -u)/local.warden.selftest"
    launchctl enable "$target" 2>/dev/null || true
    if launchctl print "$target" 2>/dev/null | grep -Fq "${T:A}/fake/sleeper"; then
      launchctl bootout "$target" 2>/dev/null || true
    fi
  fi
  pkill -f "^${T:A}/" 2>/dev/null || true
  pkill -f "^$T/" 2>/dev/null || true
  rm -rf "$T" "$HOME/Library/Application Support/$test_id" "$(getconf DARWIN_USER_CACHE_DIR)$test_id"
  rm -f "$HOME/Library/Logs/$test_id.log" "$HOME/Library/Logs/$test_id.log.1" "$HOME/Library/Preferences/$test_id.plist"
}
trap cleanup EXIT
mkdir -p $T/WT.app/Contents/MacOS
if [[ $# == 0 ]]; then
  mkdir -p $T/fake $T/Claude.app/Contents/MacOS
  cc -O tests/sleeper.c -o $T/fake/sleeper
  cc -O tests/writer.c -o $T/writer
  # A look-alike app that copies Claude's bundle ID but isn't signed by Anthropic.
  cp $T/fake/sleeper $T/Claude.app/Contents/MacOS/Claude
  /usr/libexec/PlistBuddy -c "Add :CFBundleIdentifier string com.anthropic.claudefordesktop" \
    -c "Add :CFBundleExecutable string Claude" $T/Claude.app/Contents/Info.plist >/dev/null
  codesign -f -s - $T/Claude.app 2>/dev/null
fi
sed "s/local.warden.app/$test_id/; s/>Warden</>WT</g" Info.plist > $T/WT.app/Contents/Info.plist
sources=(Sources/*.swift)
swiftc -D WARDEN_TESTS -swift-version 5 -target "$(uname -m)-apple-macos14.0" tests/*.swift ${sources:#Sources/App.swift} -o $T/WT.app/Contents/MacOS/WT
codesign -f -s - $T/WT.app 2>/dev/null
$T/WT.app/Contents/MacOS/WT $T "$@"
