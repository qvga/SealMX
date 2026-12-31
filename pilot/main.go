package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"filippo.io/age"
	smtp "github.com/emersion/go-smtp"
	"github.com/klauspost/compress/zstd"
	"golang.org/x/net/netutil"
	"golang.org/x/sys/unix"
)

var domain = os.Getenv("SEALMX_DOMAIN")

const limit = 10 << 20

var recipients []age.Recipient

// Leave a receive slot beyond the four connections allowed to a single IP.
// Only completed bodies compete for the quota and publication lock.
var receiving = make(chan struct{}, 5)
var busy = make(chan struct{}, 1)
var retry = &smtp.SMTPError{Code: 451, Message: "Temporary mailbox failure"}

func random() string { var b [32]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }

type delivery struct {
	app  *app
	c    *smtp.Conn
	from string
	to   []string
}

func (s *delivery) Reset()                                      { s.from = ""; s.to = nil }
func (s *delivery) Logout() error                               { return nil }
func (s *delivery) Mail(from string, _ *smtp.MailOptions) error { s.Reset(); s.from = from; return nil }
func (s *delivery) Rcpt(to string, _ *smtp.RcptOptions) error {
	local, host, ok := strings.Cut(to, "@")
	if !ok || local == "" || len(local) > 64 || !strings.EqualFold(host, domain) || strings.ContainsAny(local, " \r\n\x00<>") || !s.app.delivery.Load().accepts(local) {
		return &smtp.SMTPError{Code: 550, Message: "Recipient rejected"}
	}
	s.to = append(s.to, to)
	return nil
}
func (s *delivery) Data(r io.Reader) error {
	select {
	case receiving <- struct{}{}:
		defer func() { <-receiving }()
	default:
		return retry
	}
	var body bytes.Buffer
	_, err := body.ReadFrom(io.LimitReader(r, limit+1))
	raw := body.Bytes()
	if errors.Is(err, smtp.ErrDataTooLarge) || len(raw) > limit {
		return smtp.ErrDataTooLarge
	}
	if err != nil || len(s.to) == 0 {
		return retry
	}
	state, secured := s.c.TLSConnectionState()
	var version, cipher, group, from any
	if secured {
		version = tls.VersionName(state.Version)
		cipher = tls.CipherSuiteName(state.CipherSuite)
		if state.CurveID != 0 {
			group = state.CurveID.String()
		}
	}
	if s.from != "" {
		from = s.from
	}
	ip, _, _ := net.SplitHostPort(s.c.Conn().RemoteAddr().String())
	now := time.Now().UTC()
	verification := authenticate(raw, ip, s.c.Hostname(), s.from)
	select {
	case busy <- struct{}{}:
		defer func() { <-busy }()
	default:
		return retry
	}
	if count >= archiveLimit || usage >= (8<<30)-(12<<20) {
		return retry
	}
	var stat unix.Statfs_t
	if unix.Statfs("mail", &stat) != nil || stat.Bavail*uint64(stat.Bsize) < 2<<30 || stat.Ffree < 8192 {
		return retry
	}
	id := now.Format("20060102T150405.000000000Z") + "-" + random()[:32]
	meta, err := json.Marshal(map[string]any{
		"schema_version": 1, "message_id": id, "received_at": now,
		"mail_from": from, "rcpt_to": s.to, "remote_ip": ip, "helo": s.c.Hostname(),
		"smtp_utf8": false, "tls_used": secured, "tls_version": version,
		"tls_cipher": cipher, "tls_group": group, "authentication": verification,
		"gateway_id": domain, "message_size": len(raw), "message_sha256": fmt.Sprintf("%x", sha256.Sum256(raw)),
	})
	if err != nil || len(meta) > 65536 {
		return retry
	}
	defer func() {
		if info, e := os.Stat("mail/" + id + ".tar.zst.age"); e == nil {
			count++
			usage += info.Size()
		}
	}()
	if err = publish("mail", id+".tar.zst.age", false, func(f io.Writer) error { return archive(f, raw, meta) }); err != nil {
		log.Print("Archive commit failed")
		return retry
	}
	s.app.notify(now)
	return nil
}
func archive(f io.Writer, raw, meta []byte) error {
	encrypted, err := age.Encrypt(f, recipients...)
	if err != nil {
		return err
	}
	z, err := zstd.NewWriter(encrypted, zstd.WithEncoderCRC(false), zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(1<<20))
	if err != nil {
		return err
	}
	t := tar.NewWriter(z)
	for _, part := range []struct {
		name string
		data []byte
	}{{"message.eml", raw}, {"envelope.json", meta}} {
		if err = t.WriteHeader(&tar.Header{Name: part.name, Mode: 0600, Size: int64(len(part.data)), Format: tar.FormatUSTAR}); err != nil {
			return err
		}
		if _, err = t.Write(part.data); err != nil {
			return err
		}
	}
	if err = t.Close(); err != nil {
		return err
	}
	if err = z.Close(); err != nil {
		return err
	}
	return encrypted.Close()
}
func publish(dir, name string, replace bool, write func(io.Writer) error) error {
	return commit(dir, name, replace, write, (*os.File).Sync, unix.Renameat2)
}

// Both sync barriers must succeed, including after the file becomes visible.
func commit(dir, name string, replace bool, write func(io.Writer) error, syncFile func(*os.File) error, rename func(int, string, int, string, uint) error) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	f, err := os.CreateTemp(dir, ".part-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = write(f)
	if err == nil {
		err = syncFile(f)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	flags := uint(unix.RENAME_NOREPLACE)
	if replace {
		flags = 0
	}
	if err = rename(unix.AT_FDCWD, f.Name(), unix.AT_FDCWD, dir+"/"+name, flags); err != nil {
		return err
	}
	return syncFile(d)
}

// Keep the mailbox recipient first. First-use setup encrypts its proof to it alone.
func archiveRecipients(mailbox, recovery, additional string) ([]age.Recipient, error) {
	primary, err := age.ParseX25519Recipient(mailbox)
	if err != nil {
		return nil, errors.New("MAILBOX must be a public age X25519 recipient")
	}
	result := []age.Recipient{primary}
	seen := map[string]bool{primary.String(): true}
	values := strings.Fields(additional)
	if recovery != "" {
		values = append([]string{recovery}, values...)
	}
	for _, value := range values {
		recipient, err := age.ParseX25519Recipient(value)
		if err != nil {
			return nil, errors.New("RECOVERY and ADDITIONAL_AGE_RECIPIENTS must contain only public age X25519 recipients")
		}
		if !seen[recipient.String()] {
			seen[recipient.String()] = true
			result = append(result, recipient)
		}
	}
	return result, nil
}

func main() {
	if !validDomain(domain) {
		log.Fatal("SEALMX_DOMAIN must be a lowercase DNS hostname")
	}

	var err error
	recipients, err = archiveRecipients(os.Getenv("MAILBOX"), os.Getenv("RECOVERY"), os.Getenv("ADDITIONAL_AGE_RECIPIENTS"))
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll("mail", 0700); err != nil {
		log.Fatal(err)
	}
	if len(os.Args) == 2 && os.Args[1] == "check" {
		var b bytes.Buffer
		if err := archive(&b, []byte("synthetic"), []byte("{}")); err != nil {
			log.Fatal(err)
		}
		os.Stdout.Write(b.Bytes())
		return
	}
	scanQuota()
	tlsPath := os.Getenv("TLS_DIR")
	if tlsPath == "" {
		tlsPath = "tls"
	}
	cert := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		pair, err := tls.LoadX509KeyPair(tlsPath+"/cert.pem", tlsPath+"/key.pem")
		return &pair, err
	}
	if _, err := cert(nil); err != nil {
		log.Fatal(err)
	}
	application := newApp()
	server := smtp.NewServer(smtp.BackendFunc(func(c *smtp.Conn) (smtp.Session, error) { return &delivery{c: c, app: application}, nil }))
	server.Domain = domain
	server.MaxMessageBytes = limit
	server.MaxRecipients = 32
	server.MaxLineLength = 2048
	server.ReadTimeout = 90 * time.Second
	server.WriteTimeout = 30 * time.Second
	server.ErrorLog = log.New(io.Discard, "", 0)
	server.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cert}
	addr := os.Getenv("SMTP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:2525"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	web := &http.Server{Addr: "127.0.0.1:8080", Handler: application, ReadTimeout: 10 * time.Second, WriteTimeout: 45 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16384}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		if err := server.Serve(netutil.LimitListener(&capped{Listener: ln, peers: map[string]int{}}, 24)); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
	}()
	go func() {
		if err := web.ListenAndServe(); err != nil && ctx.Err() == nil {
			log.Fatal(err)
		}
	}()
	<-ctx.Done()
	deadline, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	server.Shutdown(deadline)
	web.Shutdown(deadline)
}

func validDomain(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}
