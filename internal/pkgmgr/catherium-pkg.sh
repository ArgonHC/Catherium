#!/bin/sh
# catherium-pkg: the only command Catherium may run as root (via sudo).
# Installed by Catherium's "enable update management" command as
# /usr/local/sbin/catherium-pkg (root:root, 0755). It accepts a fixed set
# of subcommands and no package names, so the service user cannot install
# or remove arbitrary software.
#
#   catherium-pkg check            refresh package lists, print available updates
#   catherium-pkg upgrade          install all available updates
#   catherium-pkg upgrade-security install security updates only
#   catherium-pkg reboot           reboot in one minute (shutdown -r +1)
#   catherium-pkg version
set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH LC_ALL=C
umask 022
VERSION=1

manager() {
  if command -v apt-get >/dev/null 2>&1; then echo apt
  elif command -v dnf >/dev/null 2>&1; then echo dnf
  elif command -v yum >/dev/null 2>&1; then echo yum
  elif command -v zypper >/dev/null 2>&1; then echo zypper
  elif command -v apk >/dev/null 2>&1; then echo apk
  else echo none; fi
}

reboot_required() {
  case "$1" in
    apt) [ -f /var/run/reboot-required ] && echo 1 || echo 0 ;;
    dnf|yum)
      if command -v needs-restarting >/dev/null 2>&1; then needs-restarting -r >/dev/null 2>&1; rc=$?
      else "$1" needs-restarting -r >/dev/null 2>&1; rc=$?; fi
      [ "$rc" -eq 1 ] && echo 1 || echo 0 ;;
    zypper) zypper -q needs-rebooting >/dev/null 2>&1; [ $? -eq 102 ] && echo 1 || echo 0 ;;
    apk)
      # A newer kernel is installed than the running one.
      run=$(uname -r); new=$(find /lib/modules -mindepth 1 -maxdepth 1 -exec basename {} \; 2>/dev/null | sort -V | tail -n 1)
      [ -n "$new" ] && [ "$new" != "$run" ] && echo 1 || echo 0 ;;
    *) echo 0 ;;
  esac
}

check() {
  m=$(manager)
  echo "@@version $VERSION"
  echo "@@manager $m"
  case "$m" in
    apt)
      apt-get update -qq >/dev/null 2>&1 || apt-get update -qq || exit 2
      apt list --upgradable 2>/dev/null | awk -F'[/ ]' '/\[upgradable from:/ {
        sec = ($2 ~ /-security/) ? 1 : 0; old = $NF; sub(/\]$/, "", old)
        print "@@pkg " $1 " " old " " $3 " " sec }' ;;
    dnf|yum)
      sec=$($m -q updateinfo list --security 2>/dev/null | awk '{print $3}' | sed 's/-[^-]*-[^-]*$//' | sort -u | tr '\n' ' ')
      out=$($m -q check-update --refresh 2>/dev/null); rc=$?
      if [ $rc -ne 0 ] && [ $rc -ne 100 ]; then $m -q check-update; exit 2; fi
      printf '%s\n' "$out" | awk 'NF == 3 && $1 ~ /\./ && $1 !~ /^(Obsoleting|Security:)/ { print $1, $2 }' | while read -r na ver; do
        n=${na%.*}
        old=$(rpm -q --qf '%{VERSION}-%{RELEASE}\n' "$n" 2>/dev/null | tail -n 1)
        s=0; case " $sec " in *" $n "*) s=1 ;; esac
        echo "@@pkg $n ${old:--} $ver $s"
      done ;;
    zypper)
      zypper -q --non-interactive refresh >/dev/null 2>&1 || zypper --non-interactive refresh || exit 2
      zypper -q --non-interactive list-updates 2>/dev/null | awk -F'|' 'NR > 2 && NF >= 6 {
        for (i = 1; i <= NF; i++) gsub(/^ +| +$/, "", $i)
        print "@@pkg " $3 " " $4 " " $5 " 0" }' ;;
    apk)
      apk update -q >/dev/null 2>&1 || apk update || exit 2
      apk version -l '<' 2>/dev/null | awk 'NR > 1 && $2 == "<" {
        n = $1; v = $1; sub(/-[0-9][^-]*-r[0-9]+$/, "", n); old = substr(v, length(n) + 2)
        print "@@pkg " n " " old " " $3 " 0" }' ;;
    *) echo "no supported package manager (apt, dnf, yum, zypper, apk) found" >&2; exit 3 ;;
  esac
  echo "@@reboot $(reboot_required "$m")"
}

upgrade() {
  m=$(manager); security=$1
  case "$m" in
    apt)
      export DEBIAN_FRONTEND=noninteractive
      if [ "$security" = 1 ]; then
        apt-get update -qq || exit 2
        # Packages whose new version comes from a "-security" suite.
        pkgs=$(apt list --upgradable 2>/dev/null | awk -F'[/ ]' '/\[upgradable from:/ && $2 ~ /-security/ { print $1 }' | grep -E '^[a-z0-9][a-z0-9.+-]*$' | tr '\n' ' ')
        if [ -z "$pkgs" ]; then echo "No security updates available."; else
          # shellcheck disable=SC2086 # word splitting is intended
          apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --only-upgrade $pkgs
        fi
      else
        apt-get update -qq && apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade --with-new-pkgs
      fi ;;
    dnf|yum) if [ "$security" = 1 ]; then $m -y upgrade --security; else $m -y upgrade; fi ;;
    zypper) if [ "$security" = 1 ]; then zypper --non-interactive patch --category security; else zypper --non-interactive update; fi
      rc=$?; [ $rc -eq 102 ] || [ $rc -eq 103 ] && rc=0; exit $rc ;;
    apk) [ "$security" = 1 ] && { echo "apk has no security-only updates; install all updates instead" >&2; exit 3; }
      apk upgrade --no-progress ;;
    *) echo "no supported package manager found" >&2; exit 3 ;;
  esac
  rc=$?
  echo "@@reboot $(reboot_required "$m")"
  exit $rc
}

case "${1:-}" in
  check) check ;;
  upgrade) upgrade 0 ;;
  upgrade-security) upgrade 1 ;;
  reboot) shutdown -r +1 "Reboot requested by Catherium" ;;
  version) echo "catherium-pkg $VERSION $(manager)" ;;
  *) echo "usage: catherium-pkg check|upgrade|upgrade-security|reboot|version" >&2; exit 64 ;;
esac
