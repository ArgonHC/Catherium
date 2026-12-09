#!/usr/bin/env bash
# Enables (or disables) automatic unsealing at boot with a systemd credential.
#
# By default the credential is bound to the TPM2 chip, so a copied disk or
# backup cannot unseal Catherium on another machine. Without a TPM you can bind
# it to the host key with --allow-host-key: then anyone with root on this
# machine (or a copy of its disk) can unseal — weigh that against convenience.
#
#   sudo /opt/catherium/enable-auto-unseal.sh
#   sudo /opt/catherium/enable-auto-unseal.sh --allow-host-key
#   sudo /opt/catherium/enable-auto-unseal.sh --disable
set -euo pipefail

CRED=/etc/catherium/credentials/catherium-unseal.cred
DROPIN_DIR=/etc/systemd/system/catherium.service.d
DROPIN=$DROPIN_DIR/auto-unseal.conf
IR=(/opt/catherium/current/catherium --config /etc/catherium/catherium.toml)

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
if ! command -v systemd-creds >/dev/null; then
  echo "systemd-creds is not available (systemd 250 or newer needed, e.g. Ubuntu 22.04 has 249)." >&2
  echo "Auto-unseal is not supported on this system; unseal in the web UI after each restart." >&2
  exit 1
fi
MODE=tpm2
case "${1:-}" in
  --allow-host-key) MODE=host ;;
  --disable)
    systemctl stop catherium
    rm -f "$DROPIN" "$CRED"
    systemctl daemon-reload
    echo "Auto-unseal disabled. The unused credential key slot stays in the database;"
    echo "without the deleted credential file it cannot unseal anything."
    systemctl start catherium
    exit 0 ;;
  "") ;;
  *) echo "unknown option $1" >&2; exit 2 ;;
esac

if [[ $MODE == tpm2 ]]; then
  if ! systemd-creds has-tpm2 --quiet; then
    echo "No usable TPM2 found. Re-run with --allow-host-key to bind the credential to this host instead." >&2
    exit 1
  fi
  WITH_KEY=host+tpm2
else
  WITH_KEY=host
  echo "warning: the unseal credential will only be protected by this host's key (root access = unseal)." >&2
fi

systemctl stop catherium
"${IR[@]}" keyslot add-credential --with-key "$WITH_KEY" --output "$CRED"
chmod 0600 "$CRED"
install -d -m 0755 "$DROPIN_DIR"
cat > "$DROPIN" <<EOF
[Service]
LoadCredentialEncrypted=catherium-unseal:$CRED
EOF
systemctl daemon-reload
systemctl start catherium
sleep 2
if journalctl -u catherium -n 50 --no-pager | grep -q "auto-unsealed"; then
  echo "Auto-unseal enabled ($WITH_KEY). Catherium unseals itself at boot."
else
  echo "Credential installed, but no auto-unseal message yet — check: journalctl -u catherium" >&2
fi
