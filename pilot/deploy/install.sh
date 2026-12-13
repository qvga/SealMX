#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
id sealmx >/dev/null 2>&1 || useradd --system --home-dir /var/lib/sealmx --shell /usr/sbin/nologin sealmx
install -d -m 0755 /usr/local/lib/sealmx
install -d -m 0750 -g sealmx /etc/sealmx /etc/sealmx/tls
if ! test -f /etc/sealmx/config; then
 install -m 0600 config /etc/sealmx/config
else
 # Keep the server's optional archive recipients on upgrades.
 diff <(grep '^MAILBOX=' config) <(grep '^MAILBOX=' /etc/sealmx/config)
 if grep -q '^SEALMX_DOMAIN=' /etc/sealmx/config; then
   diff <(grep '^SEALMX_DOMAIN=' config) <(grep '^SEALMX_DOMAIN=' /etc/sealmx/config)
 else
   grep '^SEALMX_DOMAIN=' config >> /etc/sealmx/config
 fi
fi
install -m 0755 sealmx-verify /usr/local/lib/sealmx/sealmx-verify.next
runuser -u sealmx -- /usr/local/lib/sealmx/sealmx-verify.next </dev/null
mv /usr/local/lib/sealmx/sealmx-verify.next /usr/local/lib/sealmx/sealmx-verify
install -m 0755 sealmx /usr/local/lib/sealmx/sealmx.next
mv /usr/local/lib/sealmx/sealmx.next /usr/local/lib/sealmx/sealmx
install -m 0755 cert.sh /usr/local/lib/sealmx/
install -m 0644 *.service *.timer /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify sealmx.service sealmx-cert.timer
systemctl enable --now sealmx-cert.timer sealmx.service
systemctl restart sealmx.service
systemctl is-active sealmx.service
