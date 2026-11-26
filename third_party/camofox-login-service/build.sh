#!/usr/bin/env bash
# Build the camofox-login service tree: pinned upstream camofox-browser + this overlay.
#
#   build.sh DEST [NODE_BIN_DIR]
#
# DEST must not exist. Produces:
#   DEST/app        upstream at the pinned commit, patches applied, overlay copied, production deps
#   DEST/camoufox   the pinned Camoufox build for this machine (zip digest verified)
#   DEST/BUILD_INFO what was built
# NODE_BIN_DIR: directory holding the node/npm to use (default: the first on PATH). Node >= 22.
# Nothing is written outside DEST (npm's cache goes to DEST/.npm-cache and is removed at the end).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEST="${1:?usage: build.sh DEST [NODE_BIN_DIR]}"
if [ -n "${2:-}" ]; then PATH="$2:$PATH"; fi
[ ! -e "$DEST" ] || { echo "build.sh: $DEST already exists" >&2; exit 1; }

# shellcheck disable=SC1091
. <(grep -E '^(repo|tag|commit|camoufox_release)=' "$HERE/UPSTREAM")

case "$(uname -m)" in
  aarch64|arm64) CF_ARCH=arm64; CF_SHA256=60447260af8bebdb0ec3f2aa72f687b879e5598367303de2e3fdbc7a5be8c124 ;;
  x86_64)        CF_ARCH=x86_64; CF_SHA256=5720d45b894ce1770543de024c6f10d514b38be560fa2dc3226b3d8586caf672 ;;
  *) echo "build.sh: unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
node_major="$(node -p 'process.versions.node.split(".")[0]')"
[ "$node_major" -ge 22 ] || { echo "build.sh: node >= 22 required (found $(node --version))" >&2; exit 1; }

mkdir -p "$DEST"
git clone --quiet --depth 1 --branch "$tag" "$repo" "$DEST/app"
actual="$(git -C "$DEST/app" rev-parse HEAD)"
[ "$actual" = "$commit" ] || { echo "build.sh: $tag is $actual, expected $commit" >&2; exit 1; }
for patch in "$HERE"/patches/*.patch; do
  git -C "$DEST/app" apply --check "$patch"
  git -C "$DEST/app" apply "$patch"
done
cp -R "$HERE/overlay/." "$DEST/app/"
rm -rf "$DEST/app/.git" "$DEST/app/plugins/youtube" "$DEST/app/plugins/vnc"

# Production dependencies from the upstream lockfile (integrity-checked by npm). The browser is
# fetched below with a pinned digest, so the package's own unverified download is skipped.
( cd "$DEST/app" && CAMOFOX_SKIP_DOWNLOAD=1 npm_config_cache="$DEST/.npm-cache" \
    npm ci --omit=dev --no-audit --no-fund --loglevel=error )
rm -rf "$DEST/.npm-cache"

zip="camoufox-${camoufox_release}-lin.${CF_ARCH}.zip"
url="https://github.com/daijro/camoufox/releases/download/v${camoufox_release}/${zip}"
curl -fsSL --proto '=https' --retry 3 -o "$DEST/$zip" "$url"
echo "${CF_SHA256}  $DEST/$zip" | sha256sum -c --quiet -
mkdir -p "$DEST/camoufox"
# Extract keeping each entry's Unix mode (zipfile alone drops the executable bits Firefox needs).
python3 - "$DEST/$zip" "$DEST/camoufox" <<'PY'
import os, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as zf:
    for info in zf.infolist():
        path = zf.extract(info, sys.argv[2])
        mode = (info.external_attr >> 16) & 0o777
        if mode and not info.is_dir():
            os.chmod(path, mode)
PY
rm -f "$DEST/$zip"
printf '{"version":"%s","release":"%s"}' "${camoufox_release%-*}" "${camoufox_release##*-}" > "$DEST/camoufox/version.json"

cat > "$DEST/BUILD_INFO" <<EOF
upstream=$repo $tag $commit
patches=$(cd "$HERE/patches" && ls ./*.patch | tr '\n' ' ')
camoufox=$zip sha256=$CF_SHA256
node=$(node --version)
EOF
echo "built $DEST"
