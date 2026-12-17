#!/usr/bin/env bash
# Installs the plansentry binary for the current OS/arch into DIR and prints DIR.
# Usage: install.sh DIR [VERSION]
# VERSION defaults to the version in this repo's Cargo.toml (so a pinned action/template ref
# always gets the matching binary). Falls back to building from source if no release asset exists.
set -euo pipefail

REPO="${PLANSENTRY_REPO:-OWNER/plansentry}"   # TODO: replace OWNER once the GitHub repo exists
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
dir="$1"
version="${2:-}"
if [ -z "$version" ] && [ -f "$here/Cargo.toml" ]; then
  version="v$(grep -m1 '^version' "$here/Cargo.toml" | cut -d'"' -f2)"
fi
version="${version:-latest}"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)            target=x86_64-unknown-linux-musl ;;
  Linux-aarch64)           target=aarch64-unknown-linux-musl ;;
  Darwin-arm64)            target=aarch64-apple-darwin ;;
  MINGW*-*|MSYS*-*|CYGWIN*-*) target=x86_64-pc-windows-msvc.exe ;;
  *) echo "plansentry: unsupported platform $(uname -sm)" >&2; exit 1 ;;
esac
exe=plansentry; [[ $target == *.exe ]] && exe=plansentry.exe

if [ "$version" = latest ]; then
  url="https://github.com/$REPO/releases/latest/download/plansentry-$target"
else
  url="https://github.com/$REPO/releases/download/$version/plansentry-$target"
fi

mkdir -p "$dir"
if curl -fsSL --retry 3 "$url" -o "$dir/$exe"; then
  chmod +x "$dir/$exe"
elif command -v cargo >/dev/null && [ -f "$here/Cargo.toml" ]; then
  echo "plansentry: no release asset at $url, building from source" >&2
  cargo install --quiet --locked --path "$here" --root "$dir/.cargo" >&2
  cp "$dir/.cargo/bin/$exe" "$dir/$exe"
else
  echo "plansentry: could not download $url" >&2; exit 1
fi
"$dir/$exe" --version >&2
echo "$dir"
