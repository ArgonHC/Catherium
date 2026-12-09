#!/usr/bin/env bash
# Removes the Catherium service and binaries. Data, configuration, keys and
# backups are kept unless --purge is given.
#
#   sudo /opt/catherium/uninstall.sh            # keep data + backups
#   sudo /opt/catherium/uninstall.sh --purge    # also delete data, config and keys (asks first)
set -euo pipefail

PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }

systemctl disable --now catherium 2>/dev/null || true
rm -f /etc/systemd/system/catherium.service
rm -rf /etc/systemd/system/catherium.service.d
systemctl daemon-reload
if command -v semanage >/dev/null && semanage fcontext -l -C 2>/dev/null | grep -q '^/opt/catherium/releases'; then
  semanage fcontext -d '/opt/catherium/releases/[^/]+/catherium' 2>/dev/null || true
fi
rm -f /usr/local/bin/catherium
rm -rf /opt/catherium
echo "service and binaries removed"
echo "Note: the 'catherium' user and SSH key on your managed systems are not touched;"
echo "use the removal command shown on each system's Setup page in the web UI before uninstalling."

if [[ $PURGE -eq 1 ]]; then
  echo "This deletes /var/lib/catherium (all systems, stored SSH keys and passwords, metrics and the audit log) and /etc/catherium."
  echo "Backups in /var/backups/catherium are kept; delete them yourself if wanted."
  read -r -p "Type 'delete catherium' to continue: " a
  [[ "$a" == "delete catherium" ]] || { echo "aborted; data kept"; exit 1; }
  rm -rf /var/lib/catherium /etc/catherium
  userdel catherium 2>/dev/null || true
  echo "data and configuration deleted"
else
  echo "kept: /etc/catherium, /var/lib/catherium, /var/backups/catherium (reinstall with install.sh to continue)"
fi
echo "Firewall rules for Catherium's web UI port (firewalld/ufw) were not changed; remove them if no longer needed."
