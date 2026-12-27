set -euo pipefail
dir="payload/$TARGET"
cli_archive=$(jq -r '.cli_archive' "$dir/fragment.json")
mkdir cli-check
tar -C cli-check -xzf "$dir/$cli_archive"
for legal_file in LICENSE NOTICE THIRD_PARTY_NOTICES THIRD_PARTY_DEPENDENCIES.json THIRD_PARTY_LICENSES.txt THIRD_PARTY_LICENSES.tsv; do
  test -s "cli-check/$legal_file"
done
if [ "$TARGET" = "darwin-universal" ]; then
  codesign --verify --strict cli-check/sitecmd --all-architectures
  bash "$(dirname "${BASH_SOURCE[0]}")/check-macos-entitlements.sh" cli-check/sitecmd arm64 x86_64
  # Apple's check for non-app code consults online notarization tickets.
  codesign -vvvv -R="notarized" --check-notarization cli-check/sitecmd
  expected_team=$(jq -er '.signer_identity | strings | select(length > 0)' "$dir/fragment.json")
  # Without --architecture, codesign shows only the signature of the runner's own slice.
  for architecture in arm64 x86_64; do
    cli_team=$(codesign -dv --verbose=4 --architecture "$architecture" cli-check/sitecmd 2>&1 | \
      awk -F= '/^TeamIdentifier=/{print $2}')
    test -n "$cli_team"
    test "$cli_team" = "$expected_team"
  done
elif [[ "$TARGET" == linux-* ]]; then
  elf_headers=$(LC_ALL=C readelf -l -d cli-check/sitecmd)
  if grep -Eq '^[[:space:]]*INTERP[[:space:]]|\(NEEDED\)' <<<"$elf_headers"; then
    echo "::error::The $TARGET release binary must be statically linked." >&2
    exit 1
  fi
fi
test "$(cli-check/sitecmd --version)" = "sitecmd $EXPECTED_VERSION"
