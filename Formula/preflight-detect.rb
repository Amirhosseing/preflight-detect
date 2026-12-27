class PreflightDetect < Formula
  desc "Offline, testable detections for AI agents and MCP"
  homepage "https://github.com/Amirhosseing/preflight-detect"
  version "0.5.0"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.5.0/preflight-detect_0.5.0_darwin_arm64.tar.gz"
      sha256 "559e1b82dc22ae834881e4c1c67fc9e300fb5b74d44f5f8ef5a9f2ea1fa94a8b"
    else
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.5.0/preflight-detect_0.5.0_darwin_amd64.tar.gz"
      sha256 "826f2fc9b3e070b745475917ec285a33cf778c90fadfe0e18d4a7d2b71bd5a40"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.5.0/preflight-detect_0.5.0_linux_arm64.tar.gz"
      sha256 "ea8e45e0dd3b2304ec127a9a8e20d738588cb5c7d5c025d4c9b6ebe1555001bc"
    else
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.5.0/preflight-detect_0.5.0_linux_amd64.tar.gz"
      sha256 "ac4e9240ac412126359ec996abb7c16ba3aa10589207e745a50ec7a7ebbd0d7d"
    end
  end

  def install
    bin.install Dir["*/preflight-detect"].first => "preflight-detect"
  end

  test do
    output = shell_output("#{bin}/preflight-detect version")
    assert_match "0.5.0 (commit ", output
    assert_match(/built \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\)$/, output)
  end
end
