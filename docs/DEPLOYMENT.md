# Deploy the pilot

The included scripts target Linux x86-64, systemd, Caddy and one lowercase DNS name shared by HTTPS and SMTP. The SSH alias sealmx must resolve to your host and support noninteractive sudo. The installer writes system units and replaces sealmx and sealmx-verify in /usr/local/lib/sealmx. Both executables are built for Linux x86-64. The verifier uses static musl to avoid a dependency on the host glibc version. Allow access to the configured DNS resolver. Inspect the scripts and back up existing state before upgrading. No domain is compiled into the binary.

## Provision

1. Follow [Testing](TESTING.md). Use a trusted local machine for keys. Set SEALMX_DOMAIN to your real hostname in your local shell. The reserved example below must be replaced.
2. Create a mailbox age identity once, with an optional independent recovery identity. Skip generation if upgrading. Keep offline backups before accepting real mail.

```sh
export SEALMX_DOMAIN=mail.example.test
umask 077
dir="$HOME/.config/sealmx/$SEALMX_DOMAIN"
mkdir -p "$dir"
age-keygen -o "$dir/mailbox.agekey"
# Optional recovery identity
# age-keygen -o "$dir/recovery.agekey"
```

3. Configure an A record for the host. Configure an MX on the receiving domain with priority 10 pointing to that hostname as a fully qualified name with a trailing dot. Add AAAA only after verifying IPv6 delivery. The receiver accepts one configured domain. Catch-all is the default. Configure [approved addresses](PILOT.md#settings--incoming-mail) before opening port 25 if required.
4. Configure Caddy for that hostname with HTTPS and reverse_proxy 127.0.0.1:8080. The certificate timer expects Caddy's Let's Encrypt files under /var/lib/caddy/.local/share/caddy/certificates/acme-v02.api.letsencrypt.org-directory/HOST/HOST.crt and HOST.key. Adapt pilot/deploy/cert.sh if the issuer or layout differs. Keep the upstream private.
5. Run pilot/deploy.sh from the build machine with SEALMX_DOMAIN exported. Only public recipients, the hostname, service files and both executables are transferred. On upgrade the installer checks the mailbox recipient and retains the server’s optional recipients and SMTP bind setting. Keep the hostname unchanged for existing credentials. A restart ends active sessions.
6. Verify systemctl status sealmx and sealmx-cert.timer. Complete [owner setup](PILOT.md). Test synthetic delivery over loopback on port 2525. Verify the encrypted download using each configured identity offline.
7. For public IPv4 delivery set SMTP_ADDR=0.0.0.0:25 in /etc/sealmx/config, restart sealmx and allow inbound TCP 25 at both host and provider. Verify STARTTLS, external delivery and rejection of other domains. This service does not send outbound mail.

## Archive recipients

MAILBOX is the required public age X25519 recipient used by the browser. RECOVERY accepts one optional legacy recovery recipient. ADDITIONAL_AGE_RECIPIENTS accepts a space-separated list of optional public age X25519 recipients. Each distinct recipient can decrypt new archives independently. The deploy script reads the optional recovery identity when the file exists and accepts ADDITIONAL_AGE_RECIPIENTS from the environment for initial installation.

To change optional recipients on an existing server, edit /etc/sealmx/config and restart the service. Put a list in quotes, for example `ADDITIONAL_AGE_RECIPIENTS="age1… age1…"`. Leave optional settings empty or omit them for mailbox-only delivery. Recipient changes apply to new deliveries. Keep any identities needed to decrypt older archives.

## Operations

The unprivileged service has the bind capability, 230 MiB cgroup memory ceiling, swap disabled for its cgroup, core limit zero and private state under /var/lib/sealmx. The root certificate timer checks for renewals every six hours. The service reloads certificate files on TLS handshakes. Inspect /etc/sealmx/config for SEALMX_DOMAIN, MAILBOX, optional RECOVERY and ADDITIONAL_AGE_RECIPIENTS, TLS_DIR and SMTP_ADDR. Restart after config changes.

Monitor growth. Limits include 10 MiB per message, 32 recipients, 24 connections, four per IPv4 address or IPv6 /64, a five-minute connection lifetime, five concurrent DATA readers, one archive writer, 20,000 stored files, approximately 8 GiB mailbox capacity and 2 GiB free disk reserve. Temporary failures may produce duplicates after uncertain commits. Stop the service to pause both mail and web access.

Back up the complete [state](RECOVERY.md). Version 2 owner records are incompatible with the old single-key binary. Do not roll back to a revoked credential snapshot. The app links to SealMX on GitHub. Builds from a clean Git checkout link to their build revision. For a modified deployment, update the source repository URL in pilot/http.go and pilot/web/index.html and publish the exact revision with its build instructions. Keep the license notices available to users.

## Temporary proxy security rebuild

The December 2026 review found Go and dependency advisories in the packaged Caddy 2.11.9 binary. The optional [rebuild](../ops/caddy/build.sh) uses the upstream 2.11.9 source with Go 1.27.5 and a pinned module graph. The graph uses the latest dependency releases as of 2026-12-31, except quic-go. It stays at 0.64.1 because Caddy 2.11.9 does not compile with 0.65.0 or later. The standard pilot installer does not manage Caddy.

Run `ops/caddy/build.sh` on Linux x86-64 to rebuild and scan the proxy. The pilot host keeps the package in /usr/bin/caddy. Its systemd drop-in /etc/systemd/system/caddy.service.d/sealmx.conf uses the [launcher](../ops/caddy/launch) and rebuilt caddy under /usr/local/lib/sealmx. The root-owned caddy-package.sha256 there records the original /usr/bin/caddy digest. A changed package takes precedence on restart. Check the running executable and rescan after package updates. Remove only this drop-in, run systemctl daemon-reload and restart caddy to return to the packaged proxy. Validate the configuration and test HTTPS before and after switching.
