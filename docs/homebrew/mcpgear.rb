# Homebrew formula for PermissionLabs/homebrew-tap (`Formula/mcpgear.rb`).
# Generate or update from a release `SHA256SUMS.txt` via:
#   ./scripts/update-homebrew-formula.sh 0.3.1 SHA256SUMS.txt docs/homebrew/mcpgear.rb
class Mcpgear < Formula
  desc "Ultra-lightweight Rust MCP switchgear unifying Claude Code, Codex CLI, and Antigravity"
  homepage "https://github.com/PermissionLabs/mcpgear"
  version "0.3.1"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-arm64.tar.gz"
      sha256 "8e14d2c6ad0d4912e1b0cb4db215bc1c37143087e2898938e46ab0becfebc98d"
    else
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-x86_64.tar.gz"
      sha256 "517c82c508d36669113d48597db58328b4cc3f2affba6f9d5a84bf9a222ae586"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-linux-x86_64.tar.gz"
      sha256 "0d7b0aa3a5ce72e218ee6a60fc276c55f74ee960f6161a94375e5c937b128450"
    end
  end

  def install
    bin.install "mcpgear"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpgear --version")
  end
end
