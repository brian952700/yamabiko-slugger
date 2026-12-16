# For nixpkgs: pkgs/by-name/ts/tsubasa/package.nix
{
  lib,
  buildGoModule,
  fetchFromGitHub,
}:

buildGoModule (finalAttrs: {
  pname = "tsubasa";
  version = "{{VERSION}}";

  src = fetchFromGitHub {
    owner = "AFK-in-RL";
    repo = "tsubasa";
    tag = "v${finalAttrs.version}";
    # nix-prefetch-url --unpack https://github.com/AFK-in-RL/tsubasa/archive/refs/tags/v{{VERSION}}.tar.gz
    hash = "{{NIX_SRC_HASH}}";
  };

  # The first build with lib.fakeHash here prints the right one.
  vendorHash = "{{NIX_VENDOR_HASH}}";

  subPackages = [
    "cmd/tsubasa-client"
    "cmd/tsubasa-server"
    "cmd/tsubasa-middle"
    "cmd/tsubasa-tun"
  ];

  env.CGO_ENABLED = 0;
  ldflags = [
    "-s"
    "-w"
    "-X github.com/AFK-in-RL/tsubasa/version.Version=${finalAttrs.version}"
  ];

  meta = {
    description = "UDP tunnel and VPN for lossy long-distance paths";
    longDescription = ''
      tsubasa carries UDP, or all IP traffic as a VPN, across paths that lose
      and reorder packets: forward error correction sized to the measured loss,
      retransmission of what correction cannot cover, several paths at once,
      outer obfuscation, and a post-quantum hybrid handshake.
    '';
    homepage = "https://github.com/AFK-in-RL/tsubasa";
    changelog = "https://github.com/AFK-in-RL/tsubasa/releases/tag/v${finalAttrs.version}";
    license = {
      shortName = "polyform-noncommercial-100";
      fullName = "PolyForm Noncommercial License 1.0.0";
      spdxId = "PolyForm-Noncommercial-1.0.0";
      url = "https://polyformproject.org/licenses/noncommercial/1.0.0/";
      free = false;
      redistributable = true;
    };
    mainProgram = "tsubasa-tun";
    platforms = lib.platforms.linux ++ lib.platforms.freebsd ++ lib.platforms.darwin;
    maintainers = [ ]; # {{NIX_MAINTAINER}}
  };
})
