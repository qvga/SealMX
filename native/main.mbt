///|
#borrow(data)
extern "c" fn commit(data : Bytes, size : Int32, fault : Int32) -> Int32 = "probe_commit"

///|
async fn transaction() -> Unit {
  let a = @x25519.Recipient::of(@env.get_env_var("FIRST").unwrap())
  let b = @x25519.Recipient::of(@env.get_env_var("SECOND").unwrap())
  let fault = match @env.get_env_var("FAULT") {
    Some("1") => 1
    Some("2") => 2
    Some("3") => 3
    Some("4") => 4
    Some("6") => 6
    Some("7") => 7
    Some("8") => 8
    Some("9") => 9
    Some("10") => 10
    _ => 0
  }
  let s = @smtp.Server::new("localhost", starttls=true)
  let recipients = []
  let mut sender = ""
  let listener = @socket.TcpServer(@socket.Addr::parse("127.0.0.1:0"))
  defer listener.close()
  println(listener.addr)
  let (tcp, _) = listener.accept()
  defer tcp.close()
  let buf = FixedArray::make(4096, b'\x00')
  while s.next_write() is Some(out) {
    tcp.write(out)
  }
  while true {
    let n = tcp.read(buf)
    if n == 0 {
      fail("unexpected EOF")
    }
    s.feed(Bytes::from_array(buf[:n]))
    let mut upgrade = false
    while s.next() is Some(req) {
      match req {
        Hello(_, ..) => s.accept()
        StartTls => {
          s.accept()
          upgrade = true
          break
        }
        _ => fail("expected STARTTLS")
      }
    }
    while s.next_write() is Some(out) {
      tcp.write(out)
    }
    if upgrade {
      break
    }
  }
  let tls = @tls.Tls::server(
    tcp,
    private_key_file="key.pem",
    private_key_type=PEM,
    certificate_file="cert.pem",
    certificate_type=PEM,
  )
  defer tls.close()
  while true {
    let n = tls.read(buf)
    if n == 0 {
      fail("missing DATA")
    }
    s.feed(Bytes::from_array(buf[:n]))
    while s.next() is Some(req) {
      match req {
        Mail(from, _) => sender = from
        Rcpt(to, _) => recipients.push(to)
        Data(raw) => {
          assert_eq(sender, "s@example.org")
          assert_eq(recipients, ["a@example.org", "b@example.org"])
          assert_eq(raw, b"Subject: test\r\n\r\n.binary\xff\r\n")
          assert_true(s.next_write() is None)
          let metadata : Json = {
            "schema_version": 1,
            "mail_from": Json(sender),
            "rcpt_to": Json(recipients),
            "message_size": Json(raw.length()),
            "tls_used": true,
          }
          let envelope = metadata.stringify()
          let tar = @tar.tar([
            @tar.Entry::new("message.eml", raw),
            @tar.Entry::new("envelope.json", @utf8.encode(envelope)),
          ])
          let packed = @zstd.zstd(tar, level=3)
          let encrypted = @moonseal.seal([a, b], packed, random=@system.source)
          if commit(encrypted, encrypted.length(), fault) == 1 {
            s.accept()
          } else {
            s.reply(451, "temporary storage failure")
          }
          tls.write(s.next_write().unwrap())
          return
        }
        _ => ()
      }
      s.accept()
    }
    while s.next_write() is Some(out) {
      tls.write(out)
    }
  }
}

///|
async fn main {
  if @env.get_env_var("HTTP_PROBE") == Some("1") {
    let server = @http.Server(@socket.Addr::parse("127.0.0.1:0"))
    defer server.close()
    println(server.addr)
    ignore(
      @async.with_timeout_opt(2500, () => {
        server.run_forever((_, _, conn) => conn.send_response(200, "OK"))
      }),
    )
  } else {
    transaction()
  }
}
