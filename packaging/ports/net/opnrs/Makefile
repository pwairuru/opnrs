COMMENT =	OpenBSD firewall, router and gateway control plane

V =		0.1.0
DISTNAME =	opnrs-${V}
DISTFILES =	${DISTNAME}${EXTRACT_SUFX}

CATEGORIES =	net

HOMEPAGE =	https://example.invalid/opnrs

# ISC
PERMIT_PACKAGE =	Yes

WANTLIB +=	${MODCARGO_WANTLIB} c m pthread

MODULES =		devel/cargo

CONFIGURE_STYLE =	cargo
SEPARATE_BUILD =	Yes

MODCARGO_BUILD =	Yes
MODCARGO_INSTALL =	No
MODCARGO_TEST =		No

RELEASE_DIR =		${MODCARGO_TARGET_DIR}/release

OPNRS_DOCS =		ARCHITECTURE.md API.md CODE_REVIEW.md LAB.md LEGACY_SERVICES.md \
			LOGGING.md MULTI_VM_LAB.md OPERATIONS.md PARITY.md \
			PHYSICAL_TESTS.md PLUGIN_GUIDE.md SECURITY.md UI.md \
			WEB_FILTERING.md

do-install:
	${INSTALL_PROGRAM} ${RELEASE_DIR}/opnrsd ${PREFIX}/sbin/opnrsd
	${INSTALL_DATA_DIR} ${PREFIX}/share/doc/opnrs
	${INSTALL_DATA} ${WRKSRC}/README.md ${PREFIX}/share/doc/opnrs/README.md
.for f in ${OPNRS_DOCS}
	${INSTALL_DATA} ${WRKSRC}/docs/${f} ${PREFIX}/share/doc/opnrs/${f}
.endfor

.include "crates.inc"

.include <bsd.port.mk>
