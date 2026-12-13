#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
domain=${SEALMX_DOMAIN:?Set SEALMX_DOMAIN to the public hostname}
[[ $domain =~ ^[a-z0-9][a-z0-9.-]*[.][a-z0-9]+$ && $domain != *..* ]]
keys="$HOME/.config/sealmx/$domain"
mailbox=$(age-keygen -y "$keys/mailbox.agekey")
recovery=
if [[ -f "$keys/recovery.agekey" ]]; then
 recovery=$(age-keygen -y "$keys/recovery.agekey")
fi
additional=${ADDITIONAL_AGE_RECIPIENTS:-}
# Keep the generated systemd environment file on one line per setting.
[[ $additional =~ ^[a-z0-9\ ]*$ ]]
stage=$(ssh sealmx 'mktemp -d')
[[ $stage =~ ^/tmp/tmp\.[a-zA-Z0-9]+$ ]]
trap 'ssh sealmx "rm -rf -- $stage"' EXIT
scp -q sealmx sealmx-verify deploy/* "sealmx:$stage/"
printf 'SEALMX_DOMAIN=%s\nMAILBOX=%s\nRECOVERY=%s\nADDITIONAL_AGE_RECIPIENTS="%s"\nTLS_DIR=/etc/sealmx/tls\nSMTP_ADDR=127.0.0.1:2525\n' "$domain" "$mailbox" "$recovery" "$additional" | ssh sealmx "cat > $stage/config && sudo bash $stage/install.sh"
