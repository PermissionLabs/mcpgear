# Homebrew formula for PermissionLabs/homebrew-tap (`Formula/mcpgear.rb`).
# Generate or update from a release `SHA256SUMS.txt` via:
#   ./scripts/update-homebrew-formula.sh 0.3.3 SHA256SUMS.txt docs/homebrew/mcpgear.rb
class Mcpgear < Formula
  desc "Ultra-lightweight Rust MCP switchgear unifying Claude Code, Codex CLI, and Antigravity"
  homepage "https://github.com/PermissionLabs/mcpgear"
  version "0.3.3"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-arm64.tar.gz"
      sha256 "ac8f0e8c3365ccf13cb320a92344f6119c40d25af19f07c9dc28bfb100158954"
    else
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-x86_64.tar.gz"
      sha256 "d5aa63c3aa700b98203b7bf2d1ec2379be79147949d8ea3b0f91747f9b3b786d"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-linux-x86_64.tar.gz"
      sha256 "df98d119631a12cc89a0eaa4f4b8663897f50d888a55c791374fbd1e9f6a62c2"
    end
  end

  def install
    bin.install "mcpgear"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpgear --version")
  end
end
