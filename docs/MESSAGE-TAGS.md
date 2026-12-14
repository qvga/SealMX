# Received-mail tags

The reader shows up to three tags below the sender. Open **Delivery details** for individual results, domains, selectors and connection parameters. A passing domain check cannot guarantee a safe message or establish the identity of an individual.

## Available from existing archives

| Example | Evidence and limits |
| --- | --- |
| TLS 1.3 or No TLS | Use the gateway's tls_used and tls_version. This covers the [last SMTP hop](https://www.rfc-editor.org/rfc/rfc3207.html#section-6). Older missing fields mean unknown. |
| IPv6 · 2 recipients | Derive the address family from remote_ip and count envelope recipients. Keep exact IP, HELO and the envelope sender in details. |
| 83 KiB · 2 attachments | Use message_size and the worker's parsed MIME parts. Treat parser failure as unknown. |
| age · SHA-256 matched | Show in details after successful decryption and digest comparison. Anyone with the public recipient can create an archive, so this cannot establish the sender's identity. |
| DKIM signature present | A header exists. Display as unverified, without a pass icon. An attacker can supply this header. |
| PGP/MIME or S/MIME | A [PGP/MIME](https://www.rfc-editor.org/rfc/rfc3156.html) or [S/MIME](https://www.rfc-editor.org/rfc/rfc8551.html) wrapper can be identified locally. Distinguish signed from encrypted content. Verification and decryption require separate keys and processing. |

## Recorded for new deliveries

| Example | What the receiver must establish |
| --- | --- |
| DKIM pass · example.org | Verify the signed fields and body against the signing domain's DNS key. Keep each signature's result, selector, algorithm and signing domain. A signer may be a third party. [RFC 6376](https://www.rfc-editor.org/rfc/rfc6376.html) |
| SPF pass · bounce.example.org | Evaluate the connecting IP against the SMTP envelope domain, using HELO for a null reverse path. Forwarding can change this result. [RFC 7208](https://www.rfc-editor.org/rfc/rfc7208.html) |
| DMARC pass · example.org | Check whether a passing SPF or DKIM identity aligns with the visible From domain. Record the aligned mechanism and keep the published policy separate from the result. [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html) |
| ARC chain valid | Verify the chain of intermediary assertions. Trust in a particular intermediary remains a separate decision. [RFC 8617](https://www.rfc-editor.org/rfc/rfc8617.html) |
| TLS_AES_128_GCM_SHA256 · X25519 | Record the cipher suite and key exchange group at the gateway where available. Never infer them from the TLS version alone. |

## Interpreting results

The gateway evaluates the original message at receipt and stores the report inside the encrypted envelope. A message without a report stays unchecked. The reader never performs DNS lookups to reconstruct old verdicts. Sender-supplied Authentication-Results cannot establish a trusted verdict. See [RFC 8601 on forged headers](https://www.rfc-editor.org/rfc/rfc8601.html#section-7.1).

**None** means the check found no applicable signature, policy or chain. **Temporary error** includes resolver failures, timeouts and exhausted verification capacity. **Permanent error** indicates an invalid input or record. **Neutral** includes unsupported or malformed DKIM signatures. The verifier checks each signature independently. A passing signature from an unrelated domain does not establish DMARC alignment. A DMARC or DKIM tag names the domain it applies to. Compare that domain with the visible sender. A name longer than 64 characters is shortened from the left. ARC chain validation does not establish intermediary trust.

MIME tags describe the outer Content-Type declaration only. SealMX does not decrypt the inner PGP or S/MIME message, verify its signature or check certificate trust. Archive integrity and SMTP encryption are separate from these declarations.
