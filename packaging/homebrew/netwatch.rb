class Netwatch < Formula
  desc "Cross-platform network surveying, monitoring, and diagnostics CLI"
  homepage "https://github.com/Jamels/netwatch"
  license "MIT"
  version "0.1.0"
  head "https://github.com/Jamels/netwatch.git", branch: "main"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Jamels/netwatch/releases/download/v0.1.0/netwatch_0.1.0_darwin_arm64.tar.gz"
      # sha256 "<SHA256_DARWIN_ARM64>" # Populated automatically by GoReleaser on tag release
    else
      url "https://github.com/Jamels/netwatch/releases/download/v0.1.0/netwatch_0.1.0_darwin_amd64.tar.gz"
      # sha256 "<SHA256_DARWIN_AMD64>" # Populated automatically by GoReleaser on tag release
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Jamels/netwatch/releases/download/v0.1.0/netwatch_0.1.0_linux_arm64.tar.gz"
      # sha256 "<SHA256_LINUX_ARM64>" # Populated automatically by GoReleaser on tag release
    else
      url "https://github.com/Jamels/netwatch/releases/download/v0.1.0/netwatch_0.1.0_linux_amd64.tar.gz"
      # sha256 "<SHA256_LINUX_AMD64>" # Populated automatically by GoReleaser on tag release
    end
  end

  depends_on "go" => :build if build.head?

  def install
    if build.head?
      ldflags = %W[
        -s -w
        -X github.com/Jamels/netwatch/internal/version.Version=#{version}
      ]
      env = OS.mac? ? { "CGO_ENABLED" => "1" } : { "CGO_ENABLED" => "0" }
      with_env(env) do
        system "go", "build", *std_go_args(ldflags: ldflags), "./cmd/netwatch"
      end
    else
      bin.install "netwatch"
    end

    generate_completions_from_executable(bin/"netwatch", "completion")
  end

  def caveats
    if OS.mac?
      <<~EOS
        For native CoreWLAN Wi-Fi telemetry (without system_profiler fallback), install from source with CGo:
          brew install --HEAD netwatch
        On macOS 14+, grant Location Services permission to your terminal app in System Settings
        if SSID or BSSID values appear as <redacted> / permission_denied.
      EOS
    end
  end

  test do
    assert_match "NetWatch", shell_output("#{bin}/netwatch version")
    system "#{bin}/netwatch", "doctor", "--json"
  end
end
