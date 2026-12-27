set -euo pipefail
# Publish the verified CLI binaries to npm as @sitecmd/cli plus one platform
# package per target. Runs only after publish-release has the version live on
# releases.sitecmd.com, re-verifies each payload directory's checksums, and
# skips package versions whose npm registry integrity matches the local pack.
# The binaries come from the signed release artifacts. npm authenticates each
# publish through trusted publishing with the job's GitHub OIDC token, which
# needs npm 11.5.1 or later (the Node in .nvmrc ships a newer one).

test -n "$VERSION"
NPM_DIR="packaging/npm"
mkdir -p "${RUNNER_TEMP:-/tmp}"
STAGE=$(mktemp -d "${RUNNER_TEMP:-/tmp}/sitecmd-npm.XXXXXX")

stamp_version() {
  (cd "$1" && npm pkg set version="$VERSION" >/dev/null)
}

publish_package() (
  cd "$1"
  name=$(node -p 'require("./package.json").name')
  spec="$name@$VERSION"
  # An empty answer is checked here: jq 1.6 (ubuntu-22.04) and jq 1.7 treat empty input differently.
  if published=$(npm view "$spec" dist.integrity --json 2>/dev/null); then
    if [ -z "$published" ] ||
       ! packed=$(npm pack --json --dry-run | jq -er '.[0].integrity | strings | select(length > 0)') ||
       ! jq -e --arg packed "$packed" '. == $packed' <<<"$published" >/dev/null; then
      echo "::error::npm already has $spec with different or missing integrity." >&2
      return 1
    fi
    echo "npm already has $spec with matching integrity."
    return 0
  fi
  if [ -z "$published" ] || ! jq -e '.error.code == "E404"' <<<"$published" >/dev/null; then
    echo "::error::Could not check npm integrity for $spec." >&2
    return 1
  fi
  npm publish --provenance --access public
)

stage_platform() {
  local pkg=$1 target=$2 bin=$3
  local dir="payload/$target"
  local archive="sitecmd-cli_${VERSION}_${target}"
  (cd "$dir" && sha256sum -c SHA256SUMS >/dev/null)
  local extract="$STAGE/$target"
  mkdir -p "$extract"
  if [ "$target" = "windows-x86_64" ]; then
    unzip -q "$dir/${archive}.zip" -d "$extract"
  else
    tar -xzf "$dir/${archive}.tar.gz" -C "$extract"
  fi
  if [ -n "$(find "$extract" ! -type f ! -type d)" ]; then
    echo "::error::The $target archive holds something other than files and folders." >&2
    return 1
  fi
  local pkg_dir="$NPM_DIR/$pkg"
  install -m 0755 "$extract/$bin" "$pkg_dir/bin/$bin"
  cp "$extract/LICENSE" "$extract/NOTICE" "$extract/THIRD_PARTY_NOTICES" \
    "$extract/THIRD_PARTY_DEPENDENCIES.json" \
    "$extract/THIRD_PARTY_LICENSES.txt" "$extract/THIRD_PARTY_LICENSES.tsv" \
    "$pkg_dir/"
  stamp_version "$pkg_dir"
  publish_package "$pkg_dir"
}

stage_platform cli-darwin-universal darwin-universal sitecmd
stage_platform cli-linux-x64 linux-x86_64 sitecmd
stage_platform cli-linux-arm64 linux-aarch64 sitecmd
stage_platform cli-win32-x64 windows-x86_64 sitecmd.exe

# The launcher package pins its platform packages to this exact version so a
# lockfile resolves one coherent release.
MAIN="$NPM_DIR/cli"
cp LICENSE NOTICE "$MAIN/"
stamp_version "$MAIN"
for dep in cli-darwin-universal cli-linux-x64 cli-linux-arm64 cli-win32-x64; do
  (cd "$MAIN" && npm pkg set "optionalDependencies.@sitecmd/${dep}=${VERSION}" >/dev/null)
done
publish_package "$MAIN"
