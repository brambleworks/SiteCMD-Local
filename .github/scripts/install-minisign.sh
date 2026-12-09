set -euo pipefail

case "$(uname -s) $(uname -m)" in
  'Linux x86_64') arch=x86_64 ;;
  'Linux aarch64' | 'Linux arm64') arch=aarch64 ;;
  *) echo 'The pinned minisign binary requires Linux x86_64 or arm64.' >&2; exit 2 ;;
esac

install_dir=$(mktemp -d "$RUNNER_TEMP/minisign.XXXXXX")
cd "$install_dir"
curl --fail --silent --show-error --location \
  --connect-timeout 15 --speed-limit 1024 --speed-time 60 --retry 3 --retry-max-time 900 \
  --proto '=https' --tlsv1.2 --output minisign.tar.gz \
  https://github.com/jedisct1/minisign/releases/download/0.12/minisign-0.12-linux.tar.gz
printf '%s  minisign.tar.gz\n' '9a599b48ba6eb7b1e80f12f36b94ceca7c00b7a5173c95c3efc88d9822957e73' | \
  sha256sum -c -
tar -xzf minisign.tar.gz --strip-components=2 "minisign-linux/$arch/minisign"
printf '%s\n' "$install_dir" >> "$GITHUB_PATH"
