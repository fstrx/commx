#!/bin/sh
# Installs commx and commxd on macOS and Linux, from the latest release:
#
#   curl -fsSL https://raw.githubusercontent.com/fstrx/commx/main/install.sh | sh
#
# They go to ~/.local/bin, without root. Nothing else is changed. To pick
# another folder or version, put COMMX_BIN=/some/folder or COMMX_VERSION=v0.10.0
# before `sh`. To remove them again, delete the two files.
set -eu

say() { printf '%s\n' "$*"; }
fail() { say "commx: $*" >&2; exit 1; }
have() { command -v "$1" > /dev/null 2>&1; }

sum() {
  if have sha256sum; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

# All of it is in here, so that half a download does nothing.
main() {
  case "$(uname -s)" in
    Darwin) os=macos ;;
    Linux) os=linux ;;
    *) fail "no build for $(uname -s). See https://github.com/fstrx/commx" ;;
  esac
  case "$(uname -m)" in
    x86_64 | amd64) arch=x86_64 ;;
    arm64 | aarch64) arch=arm64 ;;
    *) fail "no build for $(uname -m). It can be built from source." ;;
  esac
  # A shell under Rosetta says x86_64.
  if [ "$os" = macos ] && [ "$(sysctl -n hw.optional.arm64 2> /dev/null)" = 1 ]; then
    arch=arm64
  fi
  for tool in curl unzip; do have $tool || fail "this needs $tool. Install it and try again."; done
  have sha256sum || have shasum || fail "this needs sha256sum or shasum."

  name=commx-$os-$arch
  bin=${COMMX_BIN:-$HOME/.local/bin}
  from=https://github.com/fstrx/commx/releases
  if [ -n "${COMMX_VERSION:-}" ]; then
    from=$from/download/$COMMX_VERSION
  else
    from=$from/latest/download
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 1' HUP INT TERM
  say "Downloading $name..."
  for file in "$name.zip" SHA256SUMS; do
    curl -fsSL --proto '=https' --proto-redir '=https' -o "$tmp/$file" "$from/$file" ||
      fail "can't download $from/$file"
  done
  want=$(awk -v f="$name.zip" '$2 == f || $2 == "*" f {print $1}' "$tmp/SHA256SUMS")
  [ -n "$want" ] && [ "$(sum "$tmp/$name.zip")" = "$want" ] ||
    fail "the download is damaged: its SHA-256 isn't the one in SHA256SUMS. Nothing was installed."
  unzip -q "$tmp/$name.zip" -d "$tmp"

  # Before anything is replaced.
  chmod 755 "$tmp/$name/commx" "$tmp/$name/commxd"
  for it in commxd commx; do
    "$tmp/$name/$it" --version > /dev/null 2> "$tmp/why" || {
      cat "$tmp/why" >&2
      say "commx: this build doesn't run here. Nothing was installed." >&2
      [ "$os" = linux ] && say "On Linux it needs ALSA (libasound.so.2) and a recent glibc." >&2
      fail "Building from source may work: https://github.com/fstrx/commx"
    }
  done

  mkdir -p "$bin"
  for it in commxd commx; do
    # Next to it first, then in one step: one that runs isn't disturbed.
    cp "$tmp/$name/$it" "$bin/.$it.new"
    mv -f "$bin/.$it.new" "$bin/$it"
  done
  say "Installed $("$bin/commx" --version) in $bin."

  have tor || {
    say
    if [ "$os" = macos ]; then get="brew install tor"; else get="sudo apt install tor"; fi
    say "To hide your IP address you also need Tor: $get (or the like)."
  }
  say
  case ":$PATH:" in
    *":$bin:"*) say "Start it with: commx" ;;
    *)
      say "$bin isn't on your PATH. Start it with: $bin/commx"
      say "or add this line to your shell's profile: export PATH=\"$bin:\$PATH\""
      ;;
  esac
}

main
