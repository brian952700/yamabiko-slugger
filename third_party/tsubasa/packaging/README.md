# Packaging

The files each package manager takes, one folder per program, filled in for a
release by `render.py`:

```sh
deploy/build-release.sh 1.0.0                      # dist/: archives and SHA256SUMS-1.0.0
python -u packaging/render.py 1.0.0 dist dist/packaging
```

`render.py` writes the version, the release download URLs and their SHA-256,
and lists what is still a `{{...}}` placeholder: values that exist only once
the tag is public, or that are the maintainer's to give. Nothing with a
placeholder left should be submitted.

| where | what | before submitting | how |
|---|---|---|---|
| winget | `winget/` (portable zip install; the panel as `yamabiko-panel`) | the release zip is public | `winget validate --manifest <dir>`, then a pull request to [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs) under `manifests/a/AFK-in-RL/<Name>/<version>/` |
| Chocolatey | `chocolatey/` (downloads the release zip, checks its SHA-256) | the release zip is public; an account and API key at community.chocolatey.org | `choco pack`, `choco push --source https://push.chocolatey.org/`; the first version waits for moderation |
| FreeBSD ports | `freebsd/net/tsubasa/` (built from source; no-selling licence flags; an rc.d script for `tsubasa-tun` as a server) | `MAINTAINER`, an address that reads mail; on FreeBSD with a ports tree: `make makesum`, `make stage check-plist`, `portlint -AC` | a problem report with the port as a patch at bugs.freebsd.org, category Ports & Packages |
| Nixpkgs | `nix/package.nix`, for `pkgs/by-name/ts/tsubasa/` and `.../ya/yamabiko/` | `hash` from `nix-prefetch-url --unpack <tag tarball>` (as SRI), `vendorHash` from a first build with `lib.fakeHash`, a maintainer entry in `maintainers/maintainer-list.nix` | a pull request to [NixOS/nixpkgs](https://github.com/NixOS/nixpkgs); it is marked unfree, so Hydra does not build or cache it |
| Termux | `termux/packages/tsubasa` (client, server, middle) and `termux/root-packages/tsubasa-tun` | `--src-sha256` = SHA-256 of `https://github.com/AFK-in-RL/tsubasa/archive/refs/tags/v<version>.tar.gz` | a pull request to [termux/termux-packages](https://github.com/termux/termux-packages); its licence is not free, which Termux decides case by case |

The licence, PolyForm Noncommercial 1.0.0, is not an open-source licence:
Homebrew's core, Debian's main, Fedora and its COPR, Alpine and Flathub do not
take it, and Ubuntu's PPAs only with Canonical's leave beforehand. The places
above take it on the terms shown; none promises to.
