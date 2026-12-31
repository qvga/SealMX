// Treat MIME declarations as descriptions only. Never copy a sender's
// Authentication-Results or Received headers into gateway verdicts.
export function mimeEvidence(headers) {
  const values = headers.filter((h) => h.key === "content-type");
  const type = values.length === 1 ? values[0].value.toLowerCase() : "";
  const media = type.split(";", 1)[0].trim();
  const protocol = /;\s*protocol\s*=\s*"?([^";\s]+)/.exec(type)?.[1];
  let wrapper;
  if (media === "multipart/encrypted" && protocol === "application/pgp-encrypted")
    wrapper = "PGP/MIME encrypted";
  if (media === "multipart/signed") {
    if (protocol === "application/pgp-signature") wrapper = "PGP/MIME signed";
    if (/^application\/(x-)?pkcs7-signature$/.test(protocol))
      wrapper = "S/MIME signed";
  }
  if (/^application\/(x-)?pkcs7-mime$/.test(media)) {
    const kind = /;\s*smime-type\s*=\s*"?([^";\s]+)/.exec(type)?.[1];
    wrapper = kind === "signed-data" ? "S/MIME signed"
      : ["enveloped-data", "authenveloped-data"].includes(kind)
        ? "S/MIME encrypted" : "S/MIME";
  }
  return { wrapper, signedHeader: headers.some((h) => h.key === "dkim-signature") };
}

const labels = new Map([
  ["pass", "pass"], ["fail", "fail"], ["softfail", "soft fail"],
  ["neutral", "neutral"], ["none", "none"], ["temperror", "temporary error"],
  ["permerror", "permanent error"],
]);
const verdict = (value) => labels.get(value) || "unchecked";
const join = (...values) => values.filter(Boolean).join(" · ");

export function evidence(m) {
  const a = m.authentication;
  const tls = m.tlsUsed === false ? "No TLS" :
    m.tls?.replace(/^TLS ?v?(\d)/, "TLS $1") || (m.tlsUsed ? "TLS" : "TLS unknown");
  const dmarc = a?.dmarc;
  const size = m.size < 1024 ? m.size + " B" : Math.ceil(m.size / 1024) + " KiB";
  const count = m.attachmentCount;
  const files = count == null ? "Unknown" : count + (count === 1 ? " attachment" : " attachments");
  const tags = [tls];
  // A pass only speaks for the named domain. A third party can sign with its
  // own domain, so never show a pass without the domain it applies to.
  // The registrable name is at the end, so shorten a long domain from the left.
  const named = (label, domain) => {
    const name = domain ? String(domain) : "";
    return join(label, name.length > 64 ? "…" + name.slice(-63) : name);
  };
  const signer = a?.dkim?.find((s) => s.result === "pass");
  if (dmarc && dmarc.result !== "none")
    tags.push(named("DMARC " + verdict(dmarc.result), dmarc.domain));
  else if (signer) tags.push(named("DKIM pass", signer.domain));
  else if (a?.error === "temperror") tags.push("Checks unavailable");
  if (m.wrapper) tags.push(m.wrapper + " · declared");
  tags.push(size);
  if (count) tags.push(files);
  const family = m.ip && (m.ip.includes(":") ? "IPv6" : "IPv4");
  const rows = [
    ["Last SMTP hop", tls], ["Cipher suite", m.cipher], ["Key exchange", m.group],
    ["Peer", join(family, m.ip)], ["HELO", m.helo],
    ["Recipients", String(m.recipientCount)], ["Size", m.size.toLocaleString() + " bytes"],
    ["Attachments", files], ["MIME wrapper", m.wrapper && m.wrapper + " · declared, unverified"],
    ["Archive", "age decrypted · SHA-256 matched"], ["SHA-256", m.digest],
  ];
  if (!a || a.error) {
    rows.push(["Authentication", a ? verdict(a.error) : "Unchecked at receipt"]);
    if (m.signedHeader) rows.push(["DKIM", "Signature present · unverified"]);
  } else {
    const aligned = [dmarc?.dkim === "pass" && "DKIM", dmarc?.spf === "pass" && "SPF"].filter(Boolean);
    rows.push(
      ["DMARC", join(verdict(dmarc?.result), dmarc?.domain,
        aligned.length && "aligned " + aligned.join(" + "))],
      ["DMARC policy", dmarc?.policy && join("p=" + dmarc.policy,
        dmarc.effective !== dmarc.policy && "effective " + dmarc.effective)],
      ["SPF", join(verdict(a.spf?.result), a.spf?.identity, a.spf?.domain)],
    );
    for (const sig of a.dkim || [])
      rows.push(["DKIM", join(verdict(sig.result), sig.domain,
        sig.selector && "s=" + sig.selector, sig.algorithm)]);
    if (!a.dkim?.length) rows.push(["DKIM", m.signedHeader ? "Signature present · unverified" : "none"]);
    rows.push(["ARC", join(verdict(a.arc?.result), a.arc?.sets && a.arc.sets + " sets",
      a.arc?.result === "pass" && "chain validated, intermediary trust unknown")]);
  }
  return { tags: tags.slice(0, 3), rows };
}

// The parser returns no address when readers could disagree about which one a
// From header names. The raw text is then shown as the display name.
export function senderAddress(from) {
  return from?.address || (from?.name ? "Unclear sender address" : "Unknown sender");
}
