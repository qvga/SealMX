import io, json, tarfile
import os, ssl, smtplib, tempfile, subprocess as sp
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import urlopen

exe = Path('_build/native/debug/build/native/native.exe').resolve()
raw = b'Subject: test\r\n\r\n.binary\xff\r\n'

def launch(**env):
    p = sp.Popen(['stdbuf', '-oL', exe], stdout=sp.PIPE, text=True,
                 env={**os.environ, **env})
    address = p.stdout.readline().strip()
    assert address.startswith('127.0.0.1:'), address
    return p, address

with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    sp.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
            '-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1',
            '-keyout','key.pem','-out','cert.pem'],check=True,stderr=sp.DEVNULL)
    keys = []
    for name in ['a','b','wrong']:
        sp.check_call(['age-keygen','-o',name],stderr=sp.DEVNULL)
        keys.append(sp.check_output(['age-keygen','-y',name],text=True).strip())
    for fault in [1,2,3,4,6,7,8,9,10,0,5]:
        p, addr = launch(FIRST=keys[0], SECOND=keys[1], FAULT=str(fault))
        try:
            client = smtplib.SMTP('127.0.0.1',int(addr.split(':')[1]),timeout=4)
            client.starttls(context=ssl.create_default_context(cafile='cert.pem'))
            assert client.ehlo()[0] == 250
            assert client.mail('s@example.org')[0] == 250
            for name in 'ab':
                assert client.rcpt(name+'@example.org')[0] == 250
            try:
                status, _ = client.data(raw)
            except smtplib.SMTPServerDisconnected:
                assert fault >= 6 and p.wait(timeout=3) == 80+fault
                assert Path('pending').exists() == (fault < 9)
                assert Path('probe.age').exists() == (fault >= 9)
                if fault >= 9:
                    assert sp.check_output(['age','-d','-i','a','probe.age'])
                Path('pending').unlink(missing_ok=True)
                Path('probe.age').unlink(missing_ok=True)
                print('crash case',fault,'disconnected')
                continue
            assert fault < 6
            assert status == (451 if fault else 250), (fault,status)
            client.close()
            assert p.wait(timeout=3) == 0
        finally:
            if p.poll() is None: p.kill(); p.wait()
        path = Path('probe.age')
        assert not Path('pending').exists()
        assert path.exists() == (fault in (0,4,5))
        if fault == 4: path.unlink()
        if fault == 0: saved = path.read_bytes()
        if fault == 5: assert path.read_bytes() == saved
        print('storage case',fault,status)
    for name in 'ab':
        packed = sp.check_output(['age','-d','-i',name,'probe.age'])
        decoded = sp.check_output(['zstd','-dc'],input=packed)
        with tarfile.open(fileobj=io.BytesIO(decoded)) as archive:
            assert archive.getnames() == ['message.eml','envelope.json']
            assert archive.extractfile('message.eml').read() == raw
            meta = json.load(archive.extractfile('envelope.json'))
            assert meta == dict(schema_version=1,mail_from='s@example.org',
                                rcpt_to=['a@example.org','b@example.org'],
                                message_size=len(raw),tls_used=True)
    for name, blob in [('wrong',saved),('a',saved[:-1]),('b',saved[:-1]+bytes([saved[-1]^1]))]:
        assert sp.run(['age','-d','-i',name],input=blob,capture_output=True).returncode
    p, addr = launch(HTTP_PROBE='1')
    def fetch(_):
        with urlopen('http://'+addr+'/',timeout=2) as r: return r.status
    with ThreadPoolExecutor(8) as pool:
        assert list(pool.map(fetch,range(16))) == [200]*16
    assert p.wait(timeout=5) == 0
    print('age and HTTP passed')
