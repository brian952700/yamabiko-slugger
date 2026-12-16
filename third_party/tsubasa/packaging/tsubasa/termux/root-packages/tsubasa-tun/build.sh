TERMUX_PKG_HOMEPAGE=https://github.com/AFK-in-RL/tsubasa
TERMUX_PKG_DESCRIPTION="VPN over a UDP tunnel for lossy long-distance paths (needs root)"
TERMUX_PKG_LICENSE="custom"
TERMUX_PKG_LICENSE_FILE="LICENSE"
TERMUX_PKG_MAINTAINER="@AFK-in-RL"
TERMUX_PKG_VERSION="{{VERSION_TERMUX}}"
TERMUX_PKG_SRCURL=https://github.com/AFK-in-RL/tsubasa/archive/refs/tags/v{{VERSION}}.tar.gz
TERMUX_PKG_SHA256={{SRC_SHA256}}
TERMUX_PKG_AUTO_UPDATE=true
TERMUX_PKG_BUILD_IN_SRC=true

termux_step_make() {
	termux_setup_golang
	go build -trimpath -ldflags "-s -w -X github.com/AFK-in-RL/tsubasa/version.Version=$TERMUX_PKG_VERSION" \
		-o tsubasa-tun ./cmd/tsubasa-tun
}

termux_step_make_install() {
	install -Dm700 -t "$TERMUX_PREFIX/bin" tsubasa-tun
}
