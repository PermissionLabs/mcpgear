# Homebrew formula for PermissionLabs/homebrew-tap (`Formula/mcpgear.rb`).
# Generate or update from a release `SHA256SUMS.txt` via:
#   ./scripts/update-homebrew-formula.sh 0.3.0 SHA256SUMS.txt docs/homebrew/mcpgear.rb
class Mcpgear < Formula
  desc "Ultra-lightweight Rust MCP switchgear unifying Claude Code, Codex CLI, and Antigravity"
  homepage "https://github.com/PermissionLabs/mcpgear"
  version "0.3.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-arm64.tar.gz"
      sha256 "d57af517487dfa28cde87320813efc33e05d13a4c2438a2cb025888b6e3ec58e"
    else
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-x86_64.tar.gz"
      sha256 "16440ae60a514712701a5a231fc2c5864a32f869787456334233f6060298cd1a"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-linux-x86_64.tar.gz"
      sha256 "145bcd3c5eafdb9b74758a381f5eba916250192dceb3704d8ab04434fc01c8c3"
    end
  end

  def install
    bin.install "mcpgear"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpgear --version")
  end
end
