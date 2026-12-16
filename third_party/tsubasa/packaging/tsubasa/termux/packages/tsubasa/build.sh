TERMUX_PKG_HOMEPAGE=https://github.com/AFK-in-RL/tsubasa
TERMUX_PKG_DESCRIPTION="UDP tunnel for lossy long-distance paths"
TERMUX_PKG_LICENSE="custom"
TERMUX_PKG_LICENSE_FILE="LICENSE"
TERMUX_PKG_MAINTAINER="@AFK-in-RL"
TERMUX_PKG_VERSION="{{VERSION_TERMUX}}"
TERMUX_PKG_SRCURL=https://github.com/AFK-in-RL/tsubasa/archive/refs/tags/v{{VERSION}}.tar.gz
TERMUX_PKG_SHA256={{SRC_SHA256}}
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_BUILD_IN_SRC=true

# tsubasa-client, -server and -middle need no root; the VPN, tsubasa-tun,
# is in root-packages.
termux_step_make() {
	termux_setup_golang
	local c
	for c in tsubasa-client tsubasa-server tsubasa-middle; do
		go build -trimpath -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=$TERMUX_PKG_VERSION" \
			-o "$c" "./cmd/$c"
	done
}

termux_step_make_install() {
	install -Dm700 -t "$TERMUX_PREFIX/bin" tsubasa-client tsubasa-server tsubasa-middle
}
