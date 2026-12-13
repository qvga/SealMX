use super::*;
use mail_auth::{
    AuthenticationResults,
    arc::ArcSealer,
    crypto::Ed25519Key,
    dkim::DkimSigner,
    headers::HeaderWriter,
    hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts},
};
use std::net::UdpSocket;

// Loopback DNS for these synthetic TXT records only. Never consult external DNS.
fn resolver(key: String) -> MessageAuthenticator {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let addr = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let query = &buf[..n];
            let mut i = 12;
            let mut names = vec![];
            while query[i] != 0 {
                let size = query[i] as usize;
                names.push(std::str::from_utf8(&query[i + 1..i + 1 + size]).unwrap());
                i += size + 1;
            }
            let domain = names.join(".").to_lowercase();
            let txt = match domain.as_str() {
                "s._domainkey.sender.test" => key.as_str(),
                "sender.test" => "v=spf1 ip4:192.0.2.1 -all",
                "_dmarc.sender.test" => "v=DMARC1; p=reject; adkim=s; aspf=s",
                _ => "",
            };
            let mut answer = query[..i + 5].to_vec();
            answer[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0]);
            if !txt.is_empty() && query[i + 2] == 16 {
                answer[7] = 1;
                answer.extend_from_slice(&[
                    0xc0,
                    12,
                    0,
                    16,
                    0,
                    1,
                    0,
                    0,
                    0,
                    60,
                    0,
                    txt.len() as u8 + 1,
                    txt.len() as u8,
                ]);
                answer.extend_from_slice(txt.as_bytes());
            }
            socket.send_to(&answer, peer).unwrap();
        }
    });
    let mut server = NameServerConfig::udp(addr.ip());
    server.connections[0].port = addr.port();
    MessageAuthenticator::new(
        ResolverConfig::from_parts(None, vec![], vec![server]),
        ResolverOpts::default(),
    )
    .unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn verified_delivery() {
    let der = Ed25519Key::generate_pkcs8().unwrap();
    let key = || Ed25519Key::from_pkcs8_der(&der).unwrap();
    let auth = resolver(format!(
        "v=DKIM1; k=ed25519; p={}",
        encodify::base64::STANDARD.encode(key().public_key())
    ));
    let raw = "From: person@sender.test\r\nSubject: fixture\r\nAuthentication-Results: forged; dkim=pass; spf=pass\r\n\r\nhello\r\n";
    let signed = DkimSigner::from_key(key())
        .domain("sender.test")
        .selector("s")
        .headers(["From", "Subject"])
        .sign(raw.as_bytes())
        .unwrap();
    let mail = format!("{}{raw}", signed.to_header());
    let msg = AuthenticatedMessage::parse(mail.as_bytes()).unwrap();
    let chain = auth.verify_arc(&msg).await;
    let results = AuthenticationResults::new("sender.test")
        .with_arc_result(&chain, "192.0.2.1".parse().unwrap());
    let seal = ArcSealer::from_key(key())
        .domain("sender.test")
        .selector("s")
        .headers(["From", "Subject", "DKIM-Signature"])
        .seal(&msg, &results, &chain)
        .unwrap();
    let sealed = format!("{}{mail}", seal.to_header());
    let mut info = [
        "192.0.2.1",
        "sender.test",
        "mx.example.test",
        "person@sender.test",
    ]
    .map(String::from);
    let mut stream = MessageStream::new();
    for part in sealed.as_bytes().chunks(17) {
        stream.write(part);
    }
    let parsed = stream.finish().unwrap();
    let report = verify(&auth, &parsed.message(), &info).await.unwrap();
    for field in ["spf", "dmarc", "arc"] {
        assert_eq!(report[field]["result"], "pass", "{report}");
    }
    assert_eq!(report["dkim"][0]["result"], "pass");
    assert_eq!(report["dmarc"]["dkim"], "pass");
    assert_eq!(report["dmarc"]["policy"], "reject");
    info[0] = "192.0.2.2".into();
    info[3].clear();
    let altered = sealed.replace("hello", "changed");
    let msg = AuthenticatedMessage::parse(altered.as_bytes()).unwrap();
    let report = verify(&auth, &msg, &info).await.unwrap();
    assert_eq!(report["spf"]["identity"], "HELO");
    assert_eq!(report["spf"]["result"], "fail");
    assert_eq!(report["dmarc"]["result"], "fail");
    assert_ne!(report["dkim"][0]["result"], "pass");
    assert_ne!(report["arc"]["result"], "pass");
}
