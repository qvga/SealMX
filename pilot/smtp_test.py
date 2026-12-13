import smtplib,ssl,subprocess,tarfile,io,json,hashlib
from pathlib import Path
msg=b"From: Sender <sender@example.test>\r\nAuthentication-Results: forged.test; dkim=pass; spf=pass; dmarc=pass\r\nSubject: Pilot delivery\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=example\r\n\r\n"
msg+=b'--example\r\nContent-Type: text/plain\r\n\r\n..synthetic-proof-7654\r\n<img src="https://invalid.example/">\r\n'
msg+=b'--example\r\nContent-Type: text/html\r\nContent-Disposition: attachment; filename="../../unsafe.html"\r\n\r\n<script>test</script>\r\n--example--\r\n'
with smtplib.SMTP("127.0.0.1",2525,timeout=10) as c:
    assert c.ehlo()[0]==250 and c.has_extn("starttls")
    assert c.mail("")[0]==250
    assert c.rcpt("other@example.org")[0]==550
    assert c.rcpt("first@mail.example.test")[0]==250
    assert c.data(msg)[0]==250
    c._host="mail.example.test"
    c.starttls(context=ssl.create_default_context(cafile="tls/cert.pem"))
    c.ehlo()
    assert c.mail("a@example.test",["SIZE=11000000"])[0]==552
    c.rset()
    Path("mail").rename("hold")
    try:
        assert c.mail("a@example.test")[0]==250
        assert c.rcpt("test@mail.example.test")[0]==250
        assert c.data(msg)[0]==451
    finally:
        Path("hold").rename("mail")
    assert c.sendmail("a@example.test",["test@MAIL.EXAMPLE.TEST","second@mail.example.test"],msg)=={}
paths=sorted(Path("mail").iterdir())
assert len(paths)==2
for i,p in enumerate(paths):
    assert b"synthetic-proof" not in p.read_bytes()
    for key in ["mailbox","recovery"]:
        packed=subprocess.check_output(["age","-d","-i",key,str(p)])
        raw=subprocess.check_output(["zstd","-dc"],input=packed)
        with tarfile.open(fileobj=io.BytesIO(raw)) as t:
            assert t.extractfile("message.eml").read()==msg
            m=json.load(t.extractfile("envelope.json"))
            assert m["message_sha256"]==hashlib.sha256(msg).hexdigest()
            assert m["tls_used"]==bool(i)
            assert bool(m["tls_cipher"])==bool(i)
            assert bool(m["tls_group"])==bool(i)
            auth=m["authentication"]
            assert auth["dkim"]==[] and auth["arc"]["result"]=="none"
            assert auth["spf"]["identity"]==("MAIL FROM" if i else "HELO")
            assert auth["dmarc"]["result"]!="pass"
            assert m["mail_from"]==("a@example.test" if i else None)
            assert len(m["rcpt_to"])==i+1
print("SMTP, independent decryption and storage failure passed")
