#!/usr/bin/env sh
# Renders Formula/mcpgear.rb from a release version and SHA256SUMS.txt file.
# Usage: ./scripts/update-homebrew-formula.sh <version-without-v> <path-to-SHA256SUMS.txt> [output-path]
set -eu

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
  printf 'Usage: %s <version-without-v> <path-to-SHA256SUMS.txt> [output-path]\n' "$0" >&2
  exit 2
fi

RAW_VER="$1"
VERSION="${RAW_VER#v}"
SUMS_FILE="$2"
OUT_PATH="${3:-docs/homebrew/mcpgear.rb}"

case "$VERSION" in
  ''|*[!0-9A-Za-z.-]*)
    printf 'error: invalid semver version %s\n' "$RAW_VER" >&2
    exit 2
    ;;
esac

if ! printf '%s\n' "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  printf 'error: version must look like X.Y.Z or X.Y.Z-pre, got %s\n' "$RAW_VER" >&2
  exit 2
fi

if [ ! -f "$SUMS_FILE" ]; then
  printf 'error: SHA256SUMS file not found: %s\n' "$SUMS_FILE" >&2
  exit 2
fi

extract_sha() {
  artifact="$1"
  sha="$(awk -v name="$artifact" '$2 == name || $2 == ("*" name) { print $1; exit }' "$SUMS_FILE")"
  if ! printf '%s\n' "$sha" | grep -Eq '^[a-f0-9]{64}$'; then
    printf 'error: missing or invalid 64-hex sha256 for %s in %s\n' "$artifact" "$SUMS_FILE" >&2
    exit 2
  fi
  printf '%s' "$sha"
}

ARM64_SHA="$(extract_sha "mcpgear-macos-arm64.tar.gz")"
X64_SHA="$(extract_sha "mcpgear-macos-x86_64.tar.gz")"
LINUX_SHA="$(extract_sha "mcpgear-linux-x86_64.tar.gz")"

OUT_DIR="$(dirname "$OUT_PATH")"
mkdir -p "$OUT_DIR"
TMP_OUT="$(mktemp "${TMPDIR:-/tmp}/mcpgear-rb.XXXXXX")"
trap 'rm -f "$TMP_OUT"' EXIT INT TERM

cat > "$TMP_OUT" <<EOF
# Homebrew formula for PermissionLabs/homebrew-tap (\`Formula/mcpgear.rb\`).
# Generate or update from a release \`SHA256SUMS.txt\` via:
#   ./scripts/update-homebrew-formula.sh ${VERSION} SHA256SUMS.txt ${OUT_PATH}
class Mcpgear < Formula
  desc "Ultra-lightweight Rust MCP switchgear unifying Claude Code, Codex CLI, and Antigravity"
  homepage "https://github.com/PermissionLabs/mcpgear"
  version "${VERSION}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-arm64.tar.gz"
      sha256 "${ARM64_SHA}"
    else
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-x86_64.tar.gz"
      sha256 "${X64_SHA}"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-linux-x86_64.tar.gz"
      sha256 "${LINUX_SHA}"
    end
  end

  def install
    bin.install "mcpgear"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpgear --version")
  end
end
EOF

if command -v ruby >/dev/null 2>&1; then
  ruby -c "$TMP_OUT" >/dev/null
fi

mv "$TMP_OUT" "$OUT_PATH"
printf 'Updated %s for v%s (arm64=%s, x86_64=%s, linux=%s)\n' \
  "$OUT_PATH" "$VERSION" "$ARM64_SHA" "$X64_SHA" "$LINUX_SHA"
