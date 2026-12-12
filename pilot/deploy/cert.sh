#!/bin/bash
set -euo pipefail
umask 077
src=/var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/mail.example.test/mail.example.test
cd /etc/sealmx/tls
openssl x509 -in "$src.crt" -noout -checkend 3600
cmp <(openssl x509 -in "$src.crt" -pubkey -noout) <(openssl pkey -in "$src.key" -pubout)
for part in crt key; do
 dest=$part.pem
 if [[ $part == crt ]]; then dest=cert.pem; fi
 if ! cmp -s "$src.$part" "$dest"; then
   install -o root -g sealmx -m 0640 "$src.$part" "$dest.new"
   mv "$dest.new" "$dest"
 fi
done
