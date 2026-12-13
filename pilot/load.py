import smtplib,sys,concurrent.futures,threading
from pathlib import Path
pid=sys.argv[1]
def connect(ip="127.0.0.1"):
    c=smtplib.SMTP("127.0.0.1",2525,timeout=30,source_address=(ip,0))
    c.ehlo()
    return c
def deliver(i):
    with connect() as c:
        assert c.mail("load@example.test")[0]==250
        assert c.rcpt("pilot@mail.example.test")[0]==250
        return c.data(b"Subject: concurrent\r\n\r\n"+b"x"*100+b"\r\n")[0]
# A stalled DATA stream must not monopolize publication.
slow=connect()
try:
    assert slow.mail("slow@example.test")[0]==250
    assert slow.rcpt("any@mail.example.test")[0]==250
    assert slow.docmd("DATA")[0]==354
    slow.send(b"Subject: incomplete\r\n\r\n")
    before=set(Path("mail").iterdir())
    assert deliver(0)==250
finally:
    slow.close()
assert len(set(Path("mail").iterdir())-before)==1
with connect() as c:
    msg=b"From: probe@example.test\r\nSubject: boundary\r\n\r\n"
    n=(10<<20)-1-len(msg)
    msg+=b"x"*998+b"\r\n" if n==1000 else (b"x"*998+b"\r\n")*(n//1000)+b"y"*(n%1000-2)+b"\r\n"
    assert len(msg)==(10<<20)-1
    assert c.sendmail("load@example.test",["any@mail.example.test"],msg)=={}
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    codes=list(pool.map(deliver,range(4)))
    assert 250 in codes and set(codes)<={250,451}
print("Large message and concurrent replies",codes)
print(next(line for line in Path("/proc/"+pid+"/status").read_text().splitlines() if line.startswith("VmHWM")))
# Hold five near-limit bodies open together, using two loopback IPs.
ready=threading.Barrier(5,timeout=30)
def large(i):
    with connect("127.0.0.2" if i>=3 else "127.0.0.1") as c:
        assert c.mail("load@example.test")[0]==250
        assert c.rcpt("pilot@mail.example.test")[0]==250
        assert c.docmd("DATA")[0]==354
        c.send(msg)
        ready.wait()
        c.send(b".\r\n")
        return c.getreply()[0]
with concurrent.futures.ThreadPoolExecutor(5) as pool:
    codes=list(pool.map(large,range(5)))
    assert 250 in codes and set(codes)<={250,451}
peak=int(next(line for line in Path("/proc/"+pid+"/status").read_text().splitlines() if line.startswith("VmHWM")).split()[1])
print("Five near-limit uploads",codes,"peak KiB",peak)
assert peak < 230*1024
