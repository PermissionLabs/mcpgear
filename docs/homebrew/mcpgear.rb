# Homebrew formula template for PermissionLabs/homebrew-tap (`Formula/mcpgear.rb`).
# After cutting a GitHub Release `vX.Y.Z`, fill in the SHA-256 values from `SHA256SUMS.txt`.
class Mcpgear < Formula
  desc "Ultra-lightweight Rust MCP switchgear unifying Claude Code, Codex CLI, and Antigravity"
  homepage "https://github.com/PermissionLabs/mcpgear"
  version "0.3.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-arm64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    else
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-macos-x86_64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_X86_64_SHA256"
    end
  end

  on_linux do
    if Hardware::CPU.intel?
      url "https://github.com/PermissionLabs/mcpgear/releases/download/v#{version}/mcpgear-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
  end

  def install
    bin.install "mcpgear"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcpgear --version")
  end
end
