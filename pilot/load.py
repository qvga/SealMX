import smtplib,sys,concurrent.futures,ssl
from pathlib import Path
pid=sys.argv[1]
def connect():
    c=smtplib.SMTP("127.0.0.1",2525,timeout=30)
    c.ehlo()
    return c
def deliver(i):
    with connect() as c:
        assert c.mail("load@example.org")[0]==250
        assert c.rcpt("pilot@mail.example.test")[0]==250
        return c.data(b"Subject: concurrent\r\n\r\n"+b"x"*100+b"\r\n")[0]
with connect() as c:
    msg=b"Subject: boundary\r\n\r\n"
    n=(10<<20)-1-len(msg)
    msg+=b"x"*998+b"\r\n" if n==1000 else (b"x"*998+b"\r\n")*(n//1000)+b"y"*(n%1000-2)+b"\r\n"
    assert len(msg)==(10<<20)-1
    assert c.sendmail("load@example.org",["any@mail.example.test"],msg)=={}
with concurrent.futures.ThreadPoolExecutor(4) as pool:
    codes=list(pool.map(deliver,range(4)))
    assert 250 in codes and set(codes)<={250,451}
print("Large message and concurrent replies",codes)
print(next(line for line in Path("/proc/"+pid+"/status").read_text().splitlines() if line.startswith("VmHWM")))
