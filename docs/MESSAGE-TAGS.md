# Received-mail tags

Research proposal. Keep the message list quiet. Show up to three tags in the reader, with the evidence and exact domains in Delivery details. Distinguish the last SMTP connection, authentication of a domain, and protection of a stored archive.

## Available from existing archives

| Example | Evidence and limits |
| --- | --- |
| TLS 1.3 or No TLS | Use the gateway's tls_used and tls_version. This covers the [last SMTP hop](https://www.rfc-editor.org/rfc/rfc3207.html#section-6). Older missing fields mean unknown. |
| IPv6 · 2 recipients | Derive the address family from remote_ip and count envelope recipients. Keep exact IP, HELO and the envelope sender in details. |
| 83 KiB · 2 attachments | Use message_size and the worker's parsed MIME parts. Treat parser failure as unknown. |
| age · SHA-256 matched | Show in details after successful decryption and digest comparison. Anyone with the public recipient can create an archive, so this cannot establish the sender's identity. |
| DKIM signature present | A header exists. Display as unverified, without a pass icon. An attacker can supply this header. |
| PGP/MIME or S/MIME | A [PGP/MIME](https://www.rfc-editor.org/rfc/rfc3156.html) or [S/MIME](https://www.rfc-editor.org/rfc/rfc8551.html) wrapper can be identified locally. Distinguish signed from encrypted content. Verification and decryption require separate keys and processing. |

## Requires new receipt-time checks

| Example | What the receiver must establish |
| --- | --- |
| DKIM pass · example.org | Verify the signed fields and body against the signing domain's DNS key. Keep each signature's result, selector, algorithm and signing domain. A signer may be a third party. [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html) |
| SPF pass · bounce.example.org | Evaluate the connecting IP against the SMTP envelope domain, using HELO for a null reverse path. Forwarding can change this result. [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html) |
| DMARC pass · aligned DKIM | Check whether a passing SPF or DKIM identity aligns with the visible From domain. Record the aligned mechanism and keep the published policy separate from the result. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) |
| ARC chain valid | Verify the chain of intermediary assertions. Trust in a particular intermediary remains a separate decision. [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html) |
| TLS_AES_128_GCM_SHA256 · X25519 | Record the cipher suite and key exchange group at the gateway where available. Never infer them from the TLS version alone. |

Start with the TLS version, message size and attachments. Once a trusted verifier exists, prioritize DMARC and expose individual SPF and DKIM results on demand. A pass cannot guarantee a safe message.

Run bounded checks at receipt using the original bytes and delivery context. Preserve the message unchanged and store results inside the encrypted envelope. Avoid remote lookups when the user opens a message. DNS keys and policies can change, and queries can reveal reading activity. Never promote sender-supplied Authentication-Results to a trusted verdict. See [RFC 8601 on forged headers](https://www.rfc-editor.org/rfc/rfc8601.html#section-7.1). Keep unchecked, absent, temporary error and failed results distinct.
