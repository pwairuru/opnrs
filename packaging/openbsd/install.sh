#!/bin/sh
# Install OPNrs on OpenBSD. Run as root from the repository root.
set -eu

BIN="${1:-./target/release/opnrsd}"
[ -x "$BIN" ] || { echo "usage: $0 /path/to/opnrsd (built release binary)" >&2; exit 1; }
[ "$(id -u)" -eq 0 ] || { echo "run as root (doas sh $0 $BIN)" >&2; exit 1; }

install -d -m 0755 /usr/local/sbin /usr/local/share/doc/opnrs /etc/rc.d
install -d -m 0700 /etc/opnrs /var/db/opnrs /var/log/opnrs
install -m 0755 -s "$BIN" /usr/local/sbin/opnrsd
install -m 0555 packaging/openbsd/rc.d/opnrsd /etc/rc.d/opnrsd
for f in README.md LAB.md ARCHITECTURE.md SECURITY.md API.md UI.md OPERATIONS.md LOGGING.md PLUGIN_GUIDE.md PHYSICAL_TESTS.md PARITY.md WEB_FILTERING.md LEGACY_SERVICES.md CODE_REVIEW.md; do
	[ -f "docs/$f" ] && install -m 0644 "docs/$f" "/usr/local/share/doc/opnrs/$f"
done
[ -f README.md ] && install -m 0644 README.md /usr/local/share/doc/opnrs/README.md

# Restrict permissions of daemon-owned directories/files.
chmod 700 /etc/opnrs /var/db/opnrs /var/log/opnrs

echo "OPNrs installed."
echo "Next: /usr/local/sbin/opnrsd init --hostname <name> --domain <domain>"
echo "      /usr/local/sbin/opnrsd validate && /usr/local/sbin/opnrsd apply --dry-run"
