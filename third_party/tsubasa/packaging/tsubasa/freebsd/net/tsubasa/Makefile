PORTNAME=	tsubasa
# The port fetches the module by Go's version of the release, {{VERSION}}.
DISTVERSIONPREFIX=	v
DISTVERSION=	{{VERSION_GO}}
CATEGORIES=	net

MAINTAINER=	{{MAINTAINER}}
COMMENT=	UDP tunnel and VPN for lossy long-distance paths
WWW=		https://github.com/AFK-in-RL/tsubasa

LICENSE=	PolyForm-NC
LICENSE_NAME=	PolyForm Noncommercial License 1.0.0
LICENSE_FILE=	${WRKSRC}/LICENSE
LICENSE_PERMS=	dist-mirror pkg-mirror auto-accept

USES=		go:modules
USE_RC_SUBR=	tsubasa_tun

GO_MODULE=	github.com/AFK-in-RL/tsubasa
GO_TARGET=	./cmd/tsubasa-client ./cmd/tsubasa-server ./cmd/tsubasa-middle \
		./cmd/tsubasa-tun
GO_LDFLAGS=	-s -w -X ${GO_MODULE}/version.Version={{VERSION}}

PLIST_FILES=	bin/tsubasa-client bin/tsubasa-middle bin/tsubasa-server \
		bin/tsubasa-tun

.include <bsd.port.mk>
