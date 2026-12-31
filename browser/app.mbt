///|
extern "wasm" fn render(status : Int32) = "host" "render"

///|
extern "wasm" fn octet(index : Int32) -> Int32 = "host" "octet"

///|
fn verify(size : Int32) -> Bool raise @moonzip.Refused {
  guard size > 0 && size <= 65536 else { return false }
  let bytes = Bytes::makei(size, i => octet(i).to_byte())
  let archive = @zstd.unzstd(bytes, limit=32768)
  let files = @tar.untar(archive, limit=32768)
  guard files is [mail, envelope] else { return false }
  mail.kind == File &&
  mail.name == "message.eml" &&
  mail.data == b"\x00\xff\r\n" &&
  envelope.kind == File &&
  envelope.name == "envelope.json" &&
  envelope.data == b"{}"
}

///|
#export_name("check")
pub fn check(size : Int32) -> Int32 {
  let valid = verify(size) catch {
    Checksum(..) => {
      render(-2)
      return -2
    }
    Exceeded(..) => {
      render(-3)
      return -3
    }
    _ => {
      render(-1)
      return -1
    }
  }
  let status = if valid { 1 } else { 0 }
  render(status)
  status
}
