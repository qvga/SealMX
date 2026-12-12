///|
extern "wasm" fn octet(index : Int32) -> Int32 = "host" "octet"

///|
extern "wasm" fn output(part : Int32, index : Int32, value : Int32) = "host" "output"

///|
fn parse(size : Int32) -> Int32 raise @moonzip.Refused {
  guard size > 0 && size <= 11534336 else { return -1 }
  let raw = Bytes::makei(size, i => octet(i).to_byte())
  let files = @tar.untar(raw, limit=10485760)
  guard files is [mail, meta] &&
    mail.kind == File &&
    meta.kind == File &&
    mail.name == "message.eml" &&
    meta.name == "envelope.json" &&
    meta.data.length() <= 65536 else {
    return -1
  }
  for i in 0..<mail.data.length() {
    output(0, i, mail.data[i].to_int())
  }
  for i in 0..<meta.data.length() {
    output(1, i, meta.data[i].to_int())
  }
  mail.data.length()
}

///|
#export_name("read")
pub fn read(size : Int32) -> Int32 {
  parse(size) catch {
    _ => -1
  }
}
