set -euo pipefail
if [ "$#" -lt 2 ]; then
  echo "Usage: bash check-macos-entitlements.sh <binary> <arch>..." >&2
  exit 1
fi
binary=$1
shift

slices=$(lipo -archs "$binary")
arch_token='[[:alnum:]_][[:alnum:]_.]*'
arch_list="^[[:blank:]]*${arch_token}([[:blank:]]+${arch_token})*[[:blank:]]*$"
if [[ ! "$slices" =~ $arch_list ]]; then
  echo "::error::Could not read macOS CLI architectures from lipo." >&2
  exit 1
fi
read -r -a architectures <<<"$slices"
actual=$(printf '%s\n' "${architectures[@]}" | LC_ALL=C sort)
expected=$(printf '%s\n' "$@" | LC_ALL=C sort)
if [ "$actual" != "$expected" ]; then
  echo "::error::Expected macOS CLI architectures $*, found $slices." >&2
  exit 1
fi

for arch in "$@"; do
  if ! codesign --display --architecture "$arch" --entitlements - --xml "$binary" |
    plutil -convert json -o - - |
    jq -e '. == {"com.apple.security.cs.allow-unsigned-executable-memory": true}' >/dev/null; then
    echo "::error::Unexpected macOS CLI entitlements on $arch." >&2
    exit 1
  fi
done
