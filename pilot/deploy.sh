#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
keys="$HOME/.config/sealmx/mail.example.test"
mailbox=$(age-keygen -y "$keys/mailbox.agekey")
recovery=$(age-keygen -y "$keys/recovery.agekey")
stage=$(ssh sealmx 'mktemp -d')
[[ $stage =~ ^/tmp/tmp\.[a-zA-Z0-9]+$ ]]
trap 'ssh sealmx "rm -rf -- $stage"' EXIT
scp -q sealmx deploy/* "sealmx:$stage/"
printf 'MAILBOX=%s\nRECOVERY=%s\nTLS_DIR=/etc/sealmx/tls\nSMTP_ADDR=127.0.0.1:2525\n' "$mailbox" "$recovery" | ssh sealmx "cat > $stage/config && sudo bash $stage/install.sh"
