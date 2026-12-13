// One message per process. Only structured verdicts leave stdout. The parent
// enforces a hard wall-clock limit, including parsing and resolver startup.
use mail_auth::{
    AuthenticatedMessage, DkimResult, DmarcResult, MessageAuthenticator,
    dmarc::verify::DmarcParameters, spf::verify::SpfParameters, stream::MessageStream,
};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read};
use std::time::Duration;

fn signature_result(result: &DkimResult) -> &'static str {
    match result {
        DkimResult::Pass => "pass",
        DkimResult::Fail(_) => "fail",
        DkimResult::Neutral(_) => "neutral",
        DkimResult::None => "none",
        DkimResult::PermError(_) => "permerror",
        DkimResult::TempError(_) => "temperror",
    }
}

fn alignment(result: &DmarcResult) -> &'static str {
    match result {
        DmarcResult::Pass => "pass",
        DmarcResult::Fail(_) => "fail",
        DmarcResult::None => "none",
        DmarcResult::PermError(_) => "permerror",
        DmarcResult::TempError(_) => "temperror",
    }
}

async fn verify(
    auth: &MessageAuthenticator,
    message: &AuthenticatedMessage<'_>,
    context: &[String; 4],
) -> Option<Value> {
    let [ip, helo, host, sender] = context;
    let ip = ip.parse().ok()?;
    let (params, identity) = if sender.is_empty() {
        (SpfParameters::helo(ip, helo, host), "HELO")
    } else {
        (
            SpfParameters::mail_from(ip, helo, host, sender),
            "MAIL FROM",
        )
    };
    let (spf, dkim, arc) = tokio::join!(
        auth.verify_spf(params),
        auth.verify_dkim(message),
        auth.verify_arc(message)
    );
    let signatures: Vec<_> = dkim
        .iter()
        .map(|output| {
            let mut row = json!({"result": signature_result(output.result())});
            if let Some(sig) = output.signature() {
                row["domain"] = json!(sig.d);
                row["selector"] = json!(sig.s);
                row["algorithm"] = json!(sig.a.name());
            }
            row
        })
        .collect();
    let mut result = json!({
        "spf": {"domain":spf.domain(),"identity":identity,"result":spf.result().to_string()},
        "dkim": signatures,
        "arc": {"result":signature_result(arc.result()),"sets":arc.chain().len()},
        "dmarc": {"result":"permerror"}
    });
    // Do not attribute a pass to an ambiguous author or multiple From fields.
    if message.from_addresses().len() == 1
        && message
            .headers()
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(b"from"))
            .count()
            == 1
    {
        let dmarc = auth
            .verify_dmarc(DmarcParameters::new(message, &dkim, spf.domain(), &spf))
            .await;
        result["dmarc"] = json!({
            "result":alignment(&dmarc.result()),"domain":dmarc.domain(),
            "policy":dmarc.record().map(|r| r.p.to_string()),
            "effective":dmarc.record().map(|_| dmarc.policy().to_string()),
            "dkim":alignment(dmarc.dkim_result()),"spf":alignment(dmarc.spf_result())
        });
    }
    Some(result)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut input = io::stdin().lock();
    let mut line = String::new();
    if input.read_line(&mut line).is_err() {
        return;
    }
    let Ok(context) = serde_json::from_str::<[String; 4]>(&line) else {
        return;
    };
    let mut stream = MessageStream::new();
    let mut buf = [0; 32768];
    loop {
        match input.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => stream.write(&buf[..n]),
            Err(_) => return,
        }
    }
    let Ok(parsed) = stream.finish() else {
        println!("{}", json!({"error":"permerror"}));
        return;
    };
    let msg = parsed.message();
    let Ok(auth) = MessageAuthenticator::new_system_conf() else {
        return;
    };
    if let Ok(Some(report)) =
        tokio::time::timeout(Duration::from_secs(4), verify(&auth, &msg, &context)).await
    {
        println!("{report}");
    }
}

#[cfg(test)]
mod tests;
