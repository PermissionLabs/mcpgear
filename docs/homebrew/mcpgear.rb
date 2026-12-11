# Homebrew formula for PermissionLabs/homebrew-tap (`Formula/mcpgear.rb`).
# Generate or update from a release `SHA256SUMS.txt` via:
#   ./scripts/update-homebrew-formula.sh 0.3.2 SHA256SUMS.txt docs/homebrew/mcpgear.rb
class Mcpgear < Formula
  desc "Ultra-lightweight Rust MCP switchgear unifying Claude Code, Codex CLI, and Antigravity"
  homepage "https://github.com/PermissionLabs/mcpgear"
  version "0.3.2"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-arm64.tar.gz"
      sha256 "ea7c1e31e98810ca09e9502ba07f5ad8a0ef47d627ffaa6755c3e23943996df2"
    else
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-x86_64.tar.gz"
      sha256 "5594b988b1bc7dbb81cd658b0c7a85db20b70bb74329d708624591037377f060"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-linux-x86_64.tar.gz"
      sha256 "7a1bf02eb26f8834b4cd9e2d0511ec3f902eee322119c9d24570c30076e00bbf"
    end
  end

  def install
    bin.install "mcpgear"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpgear --version")
  end
end
