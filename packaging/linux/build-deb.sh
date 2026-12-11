#!/bin/sh
# Build a .deb from an assemble.mjs payload. The payload's node binary must match the architecture.
# Usage: build-deb.sh amd64|arm64 <payload-dir> <output-dir>
set -eu

ARCH="${1:?architecture amd64 or arm64}"
PAYLOAD="${2:?payload directory}"
OUT="${3:?output directory}"

ROOT=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
VERSION=$(node -p "require('$ROOT/package.json').version")
case "$ARCH" in
  amd64|arm64) ;;
  *) echo "architecture must be amd64 or arm64" >&2; exit 1 ;;
esac

STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/DEBIAN" "$STAGE/usr/lib/vaultbuddy" "$STAGE/usr/bin" "$STAGE/usr/share/doc/vaultbuddy"
cp -a "$PAYLOAD"/. "$STAGE/usr/lib/vaultbuddy/"
rm -f "$STAGE/usr/lib/vaultbuddy/vaultbuddy" "$STAGE/usr/lib/vaultbuddy/vaultbuddy.cmd"
chmod 755 "$STAGE/usr/lib/vaultbuddy/node"

cat > "$STAGE/usr/bin/vaultbuddy" << 'EOF'
#!/bin/sh
exec /usr/lib/vaultbuddy/node --no-warnings /usr/lib/vaultbuddy/dist/cli.js "$@"
EOF
chmod 755 "$STAGE/usr/bin/vaultbuddy"
cp "$ROOT/LICENSE" "$STAGE/usr/share/doc/vaultbuddy/copyright"

SIZE=$(du -sk "$STAGE" | cut -f1)
cat > "$STAGE/DEBIAN/control" << EOF
Package: vaultbuddy
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Maintainer: Jared Scarito <me@jaredscarito.com>
Homepage: https://github.com/JaredScar/vaultbuddy
Installed-Size: ${SIZE}
Description: Encrypted buddy backups for Bitwarden and Vaultwarden
 VaultBuddy stores AES-256-GCM snapshots of a Bitwarden or Vaultwarden
 vault on a friend's node, or in a folder a NAS already replicates.
 This package bundles Node.js. The Bitwarden bw CLI is not included;
 the container image ghcr.io/jaredscar/vaultbuddy includes it.
EOF

mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT/vaultbuddy_${VERSION}_${ARCH}.deb"
echo "wrote $OUT/vaultbuddy_${VERSION}_${ARCH}.deb"
