class PreflightDetect < Formula
  desc "Offline, testable detections for AI agents and MCP"
  homepage "https://github.com/Amirhosseing/preflight-detect"
  version "0.4.1"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.4.1/preflight-detect_0.4.1_darwin_arm64.tar.gz"
      sha256 "d45dc4a028077c0a2b7c0cafa98f4c7148b8c790ac4c1f89487af044c0ddca65"
    else
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.4.1/preflight-detect_0.4.1_darwin_amd64.tar.gz"
      sha256 "4ac65186c84d3ff6229d966dd7d0cd303113623c3c7385c675892434409a89fa"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.4.1/preflight-detect_0.4.1_linux_arm64.tar.gz"
      sha256 "4bddcfaffd6de4161f7470757665d3adb710b46194ca185ae8006cd412894462"
    else
      url "https://github.com/Amirhosseing/preflight-detect/releases/download/v0.4.1/preflight-detect_0.4.1_linux_amd64.tar.gz"
      sha256 "22303824541dab19bbaf44f9d51179dcb8052dc315ca940371f9850952c7a9aa"
    end
  end

  def install
    bin.install Dir["*/preflight-detect"].first => "preflight-detect"
  end

  test do
    output = shell_output("#{bin}/preflight-detect version")
    assert_match "0.4.1 (commit ", output
    assert_match(/built \d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\)$/, output)
  end
end
