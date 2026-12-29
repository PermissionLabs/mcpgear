#!/usr/bin/env bash
# Signs a macOS mcpgear binary with the hardened runtime, so no debugger or injected library of
# another process can use the keychain access that macOS grants to this binary.
#
#   scripts/sign-macos.sh <binary> [identity]
#
# The default identity "-" is an ad hoc signature: free, but every build is a new program to the
# keychain, so `mcpgear auth unlock` is needed after each update. With a "Developer ID Application"
# identity the keychain recognizes later builds of the same team.
set -euo pipefail

bin=${1:?usage: sign-macos.sh <binary> [identity]}
identity=${2:--}
args=(--force --sign "$identity" --options runtime --identifier io.permissionlabs.mcpgear)
if [ "$identity" != "-" ]; then
  args+=(--timestamp)
fi
/usr/bin/codesign "${args[@]}" "$bin"
/usr/bin/codesign --verify --strict "$bin"
details=$(/usr/bin/codesign -dv "$bin" 2>&1)
if [[ $details != *flags=*runtime* ]]; then
  echo "hardened runtime flag missing on $bin" >&2
  exit 1
fi
