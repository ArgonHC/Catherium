#!/usr/bin/env bash
# Catherium updater: backup -> install new release -> migrate -> restart -> health
# check, with automatic rollback if the new version does not come up.
#
#   sudo /opt/catherium/update.sh                    # latest GitHub release
#   sudo /opt/catherium/update.sh --version v0.2.0
#   sudo /opt/catherium/update.sh --binary ./catherium # self-built binary
#   sudo /opt/catherium/update.sh --rollback         # go back to the previous release
#
# Works on every distribution install.sh supports (Debian/Ubuntu, RHEL family, SUSE).
set -euo pipefail

REPO="ArgonHC/Catherium"
PREFIX=/opt/catherium
ETC=/etc/catherium
CONFIG=$ETC/catherium.toml
UNIT=/etc/systemd/system/catherium.service
KEEP_RELEASES=3

VERSION="" BINARY="" ROLLBACK=0 YES=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --version) VERSION="$2"; shift 2 ;;
    --binary) BINARY="$2"; shift 2 ;;
    --rollback) ROLLBACK=1; shift ;;
    -y|--yes) YES=1; shift ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[1;34m==>\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33mwarning:\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31merror:\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "run as root"

# Release signing key (Ed25519). SHA256SUMS.sig must verify against it.
RELEASE_PUBKEY="-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAty7cmnk80zV3NV9jQKXhN8tjymgjbbezOK0cu5lHdzI=
-----END PUBLIC KEY-----"

OS_ID="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}")"
OS_LIKE="$(. /etc/os-release 2>/dev/null && printf '%s' "${ID_LIKE:-}")"
case " $OS_ID $OS_LIKE " in
  *" debian "*|*" ubuntu "*) PKG=apt ;;
  *" rhel "*|*" fedora "*|*" centos "*) PKG=dnf ;;
  *" suse "*|*opensuse*|*" sles "*) PKG=zypper ;;
  *) PKG="" ;;
esac

find_openssl3() {
  local o
  for o in openssl openssl-3 openssl3; do
    command -v "$o" >/dev/null && "$o" version 2>/dev/null | grep -q '^OpenSSL [3-9]' && { printf '%s' "$o"; return 0; }
  done
  return 1
}
OPENSSL=""
ensure_openssl() {
  OPENSSL="$(find_openssl3)" && return 0
  say "installing OpenSSL 3 to verify the release signature"
  case "$PKG" in
    apt) DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl ;;
    dnf) dnf install -y -q openssl ;;
    zypper) zypper --non-interactive --quiet install --no-recommends openssl-3 ;;
  esac
  OPENSSL="$(find_openssl3)" || die "OpenSSL 3 is required to verify release signatures"
}

same_file() { [[ -f "$1" && -f "$2" ]] && [[ "$(sha256sum <"$1")" == "$(sha256sum <"$2")" ]]; }

selinux_label() {
  command -v selinuxenabled >/dev/null && selinuxenabled || return 0
  if command -v semanage >/dev/null; then
    semanage fcontext -a -t bin_t "$PREFIX/releases/[^/]+/catherium" 2>/dev/null \
      || semanage fcontext -m -t bin_t "$PREFIX/releases/[^/]+/catherium" 2>/dev/null || true
    restorecon -R "$PREFIX"
  else
    chcon -t bin_t "$1"
  fi
}

latest_release() {
  local json tag
  json="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" 2>/dev/null)" || true
  tag="$(printf '%s' "$json" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [[ -n "$tag" ]] || die "no published release found at https://github.com/$REPO/releases
       (a tag alone is not enough: the release workflow must have finished successfully).
       Check https://github.com/$REPO/actions, or install from source / with --binary."
  printf '%s' "$tag"
}

fetch_release() {   # $1 = version, $2 = target dir; prints the extracted binary path
  local ver="$1" dir="$2" archive="catherium-$1-linux-$ARCH.tar.gz" base="https://github.com/$REPO/releases/download/$1"
  say "downloading $archive" >&2
  curl -fsSL -o "$dir/$archive" "$base/$archive" || die "download failed: $base/$archive
       Does release $ver exist with assets? See https://github.com/$REPO/releases"
  curl -fsSL -o "$dir/SHA256SUMS" "$base/SHA256SUMS" || die "SHA256SUMS missing in release $ver"
  if curl -fsSL -o "$dir/SHA256SUMS.sig" "$base/SHA256SUMS.sig" 2>/dev/null; then
    printf '%s\n' "$RELEASE_PUBKEY" > "$dir/release.pub"
    ensure_openssl
    "$OPENSSL" pkeyutl -verify -pubin -inkey "$dir/release.pub" -rawin -in "$dir/SHA256SUMS" -sigfile "$dir/SHA256SUMS.sig" >/dev/null 2>&1 \
      || die "the signature of SHA256SUMS is INVALID - do not install this release"
    say "release signature verified" >&2
  else
    die "release $ver has no SHA256SUMS.sig; refusing to install an unsigned release"
  fi
  (cd "$dir" && grep " $archive\$" SHA256SUMS | sha256sum -c --quiet -) || die "checksum mismatch for $archive"
  tar -xzf "$dir/$archive" -C "$dir"
  local f
  for f in "$dir"/*/catherium "$dir"/catherium; do
    [[ -f "$f" && -x "$f" ]] && { printf '%s' "$f"; return 0; }
  done
  die "no catherium binary in $archive"
}

[[ -L "$PREFIX/current" ]] || die "no installation found in $PREFIX (run install.sh first)"
OLD_REL="$(readlink -f "$PREFIX/current")"
OLD_VERSION="$(basename "$OLD_REL")"
case "$(uname -m)" in x86_64) ARCH=amd64 ;; aarch64|arm64) ARCH=arm64 ;; *) die "unsupported architecture" ;; esac

health() {
  local port url
  port="$(sed -n 's/^listen *= *"[^:]*:\([0-9]*\)".*/\1/p' "$CONFIG")"
  url="https://127.0.0.1:${port:-8443}/healthz"
  for _ in {1..30}; do
    if systemctl is-active --quiet catherium && curl -fsk --max-time 2 "$url" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}

DATA="$(sed -n 's/^data_dir *= *"\(.*\)".*/\1/p' "$CONFIG")"; DATA="${DATA:-/var/lib/catherium}"
restore_db() {   # replaces the database with a backup made by 'catherium backup'
  local db="$DATA/catherium.db"
  [[ -f "$1" ]] || return 1
  mkdir -p "$DATA/replaced"
  for f in "$db" "$db-wal" "$db-shm"; do [[ -f "$f" ]] && mv -f "$f" "$DATA/replaced/"; done
  install -m 0600 -o catherium -g catherium "$1" "$db"
}

if [[ $ROLLBACK -eq 1 ]]; then
  PREV="$(readlink -f "$PREFIX/previous" 2>/dev/null || true)"
  [[ -n "$PREV" && -x "$PREV/catherium" && "$PREV" != "$OLD_REL" ]] || die "no previous release recorded in $PREFIX/previous"
  say "rolling back $OLD_VERSION -> $(basename "$PREV")"
  systemctl stop catherium
  ln -sfn "$PREV" "$PREFIX/current"
  # Keep the current data if the old release can read it; restore the
  # pre-update backup only when the schema was migrated forward.
  if ! "$PREV/catherium" --config "$CONFIG" migrate; then
    BACKUP="$(ls -1t /var/backups/catherium/catherium-*-pre-update.db 2>/dev/null | head -n1 || true)"
    [[ -n "$BACKUP" ]] || die "the data needs a newer release and no pre-update backup exists"
    warn "the data was migrated by $OLD_VERSION; restoring $BACKUP — changes made since then are lost"
    if [[ $YES -eq 0 && -t 0 ]]; then
      read -r -p "Restore the backup? [y/N] " a; [[ "$a" =~ ^[Yy]$ ]] || { ln -sfn "$OLD_REL" "$PREFIX/current"; systemctl start catherium; die "rollback aborted"; }
    fi
    restore_db "$BACKUP"
  fi
  ln -sfn "$OLD_REL" "$PREFIX/previous"
  systemctl start catherium
  health && say "rolled back to $(basename "$PREV")" || die "service unhealthy after rollback — see journalctl -u catherium"
  exit 0
fi

# --- 1. get the new release -------------------------------------------------------
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
SRC_DIR=""
if [[ -z "$BINARY" ]]; then
  command -v curl >/dev/null || die "curl is required"
  [[ -n "$VERSION" ]] || VERSION="$(latest_release)"
  BINARY="$(fetch_release "$VERSION" "$TMP")"
  SRC_DIR="$(dirname "$BINARY")"
fi
[[ -x "$BINARY" ]] || die "$BINARY is not executable"
# An extracted release archive also carries the scripts and unit files.
[[ -z "$SRC_DIR" && -f "$(dirname "$BINARY")/catherium.service" ]] && SRC_DIR="$(cd "$(dirname "$BINARY")" && pwd)"
read -r _ NEW_VERSION _ <<<"$("$BINARY" version)"
if [[ "$NEW_VERSION" == "$OLD_VERSION" ]] && same_file "$BINARY" "$OLD_REL/catherium"; then
  say "catherium $OLD_VERSION is already installed"; exit 0
fi
say "updating $OLD_VERSION -> $NEW_VERSION"
if [[ $YES -eq 0 && -t 0 ]]; then
  read -r -p "Continue? The service is stopped for a few seconds. [Y/n] " a
  [[ "${a:-y}" =~ ^[Yy]$ ]] || exit 1
fi

# --- 2. stop + backup (consistent, with the old binary) -----------------------------
WAS_ACTIVE=0; systemctl is-active --quiet catherium && WAS_ACTIVE=1
systemctl stop catherium || true
say "creating pre-update backup"
BACKUP="/var/backups/catherium/catherium-$OLD_VERSION-$(date +%Y%m%d-%H%M%S)-pre-update.db"
"$OLD_REL/catherium" --config "$CONFIG" backup --output "$BACKUP" >/dev/null || die "backup failed; nothing was changed"
chown catherium:catherium "$BACKUP"
say "backup: $BACKUP"

# --- 3. install + migrate ----------------------------------------------------------------
NEW_REL="$PREFIX/releases/$NEW_VERSION"
install -d -m 0755 "$NEW_REL"
install -m 0755 "$BINARY" "$NEW_REL/catherium"
selinux_label "$NEW_REL/catherium"
ln -sfn "$NEW_REL" "$PREFIX/current"
if [[ -n "$SRC_DIR" ]]; then
  for s in update.sh uninstall.sh enable-auto-unseal.sh; do [[ -f "$SRC_DIR/$s" ]] && install -m 0755 "$SRC_DIR/$s" "$PREFIX/$s"; done
  if [[ -f "$SRC_DIR/catherium.service" ]]; then
    if [[ -f "$ETC/credentials/catherium-app-key.cred" ]]; then
      cp "$SRC_DIR/catherium.service" "$TMP/unit"
    else
      sed "s#^LoadCredentialEncrypted=catherium-app-key:.*#LoadCredential=catherium-app-key:$ETC/credentials/catherium-app-key#" "$SRC_DIR/catherium.service" > "$TMP/unit"
    fi
    if ! same_file "$TMP/unit" "$UNIT"; then say "updating the systemd unit"; install -m 0644 "$TMP/unit" "$UNIT"; fi
  fi
fi
systemctl daemon-reload

rollback() {
  warn "$1 — rolling back to $OLD_VERSION"
  systemctl stop catherium || true
  ln -sfn "$OLD_REL" "$PREFIX/current"
  restore_db "$BACKUP" || warn "restore failed; the backup is still at $BACKUP"
  [[ "$NEW_REL" != "$OLD_REL" ]] && rm -rf -- "$NEW_REL"
  systemctl start catherium || true
  die "update failed; $OLD_VERSION restored (backup: $BACKUP)"
}

say "applying migrations"
"$NEW_REL/catherium" --config "$CONFIG" migrate || rollback "migration failed"

# --- 4. start + health check -----------------------------------------------------------------
if [[ $WAS_ACTIVE -eq 1 ]]; then
  systemctl start catherium || rollback "service did not start"
  health || rollback "health check failed"
fi

ln -sfn "$OLD_REL" "$PREFIX/previous"

# --- 5. prune old releases (never the current or previous one) --------------------------------------
ls -1dt "$PREFIX"/releases/*/ | sed 's#/$##' | tail -n +$((KEEP_RELEASES + 1)) | while read -r old; do
  [[ "$old" == "$NEW_REL" || "$old" == "$OLD_REL" ]] || rm -rf -- "$old"
done

say "catherium $NEW_VERSION is running. Unseal in the web UI unless auto-unseal is enabled."
say "previous release kept; roll back with: sudo $PREFIX/update.sh --rollback"
