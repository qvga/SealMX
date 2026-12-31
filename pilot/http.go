package main

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/age"
	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
)

//go:embed web/*
var assets embed.FS
var valid = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{9}Z-[a-f0-9]{32}\.tar\.zst\.age$`)

const sourceRepository = "https://github.com/qvga/SealMX"

var sourceURL = func() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return sourceRepository
	}
	var revision string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "vcs.revision":
			revision = setting.Value
		case "vcs.modified":
			if setting.Value == "true" {
				return sourceRepository
			}
		}
	}
	if revision != "" {
		return sourceRepository + "/tree/" + revision
	}
	return sourceRepository
}()

func (o owner) WebAuthnID() []byte          { return []byte("sealmx-owner-v1") }
func (o owner) WebAuthnName() string        { return "owner@" + domain }
func (o owner) WebAuthnDisplayName() string { return "SealMX" }
func (o owner) save(replace bool) error {
	return publish(".", "owner.json", replace, func(w io.Writer) error { return json.NewEncoder(w).Encode(o) })
}

type flow struct {
	active    string
	change    *change
	expires   time.Time
	limit     time.Time
	idle      time.Duration
	phase     string
	owner     owner
	challenge *wa.SessionData
}
type app struct {
	sync.Mutex
	alerts   atomic.Pointer[alertConfig]
	jobs     chan alertJob
	delivery atomic.Pointer[deliveryPolicy]
	lock     lockPolicy
	auth     *wa.WebAuthn
	owner    owner
	proof    string
	locked   []byte
	flows    map[string]*flow
	limits   map[string]budget
}

var origin = "https://" + domain

const cookie = "__Host-sealmx"

func newApp() *app {
	auth, err := wa.New(&wa.Config{RPID: domain, RPDisplayName: "SealMX", RPOrigins: []string{origin}})
	if err != nil {
		log.Fatal(err)
	}
	a := &app{auth: auth, limits: map[string]budget{}, flows: map[string]*flow{}}
	policy, err := loadDelivery()
	if err != nil {
		log.Fatal("unable to load delivery policy")
	}
	a.delivery.Store(policy)
	lock, err := loadLock()
	if err != nil {
		log.Fatal("unable to load auto-lock policy")
	}
	a.lock = *lock
	a.startAlerts()
	raw, err := os.ReadFile("owner.json")
	if err == nil {
		if !a.owner.load(raw, os.Getenv("MAILBOX")) {
			log.Fatal("invalid owner")
		}
	} else if os.IsNotExist(err) {
		a.proof = random()
		var b bytes.Buffer
		w, e := age.Encrypt(&b, recipients[0])
		if e != nil {
			log.Fatal(e)
		}
		if _, e = io.WriteString(w, a.proof); e != nil {
			log.Fatal(e)
		}
		if e = w.Close(); e != nil {
			log.Fatal(e)
		}
		a.locked = b.Bytes()
	} else {
		log.Fatal(err)
	}
	return a
}
func deny(w http.ResponseWriter) { http.Error(w, "Request denied", 403) }
func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}
func (a *app) issue(w http.ResponseWriter, f *flow) {
	id := random()
	a.flows[id] = f
	// Activity can renew an open session, so its cookie lasts until the hard limit.
	until := f.expires
	if !f.limit.IsZero() {
		until = f.limit
	}
	http.SetCookie(w, &http.Cookie{Name: cookie, Value: id, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, Expires: until})
}
func (a *app) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// The proxy may not add these. Browsers ignore HSTS on plain HTTP.
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self'; worker-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	if r.Host != domain {
		deny(w)
		return
	}
	p := r.URL.Path
	if r.Method == "GET" {
		if p == "/source.tar.gz" {
			http.Redirect(w, r, sourceURL, http.StatusFound)
			return
		}
		types := map[string]string{"/": "text/html; charset=utf-8", "/bundle.js": "text/javascript", "/style.css": "text/css", "/reader.wasm": "application/wasm", "/worker.js": "text/javascript", "/notices.txt": "text/plain; charset=utf-8"}
		if t, ok := types[p]; ok {
			if p == "/" {
				p = "/index.html"
			}
			b, e := assets.ReadFile("web" + p)
			if e != nil {
				http.NotFound(w, r)
				return
			}
			if p == "/index.html" {
				b = bytes.Replace(b, []byte(`href="`+sourceRepository+`"`), []byte(`href="`+sourceURL+`"`), 1)
			}
			h.Set("Content-Type", t)
			w.Write(b)
			return
		}
	}
	if r.Method != "POST" || r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" {
		deny(w)
		return
	}
	size := int64(32768)
	// A key change can name every archive in Trash.
	if p == "/api/save" || p == "/api/keys/start" {
		// Avoid buffering large unauthenticated requests. Check again after
		// reading so logout or revocation during upload takes effect.
		c, err := r.Cookie(cookie)
		if err != nil {
			deny(w)
			return
		}
		a.Lock()
		session := a.flows[c.Value]
		ok := session != nil && session.phase == "open" && time.Now().Before(session.expires)
		a.Unlock()
		if !ok {
			deny(w)
			return
		}
		select {
		case saving <- struct{}{}:
			defer func() { <-saving }()
		default:
			http.Error(w, "Mailbox busy", 503)
			return
		}
		size = 3 << 20
	}
	payload, err := io.ReadAll(http.MaxBytesReader(w, r.Body, size))
	if err != nil {
		deny(w)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(payload))
	a.Lock()
	now := time.Now()
	for k, f := range a.flows {
		if !now.Before(f.expires) {
			delete(a.flows, k)
		} else if f.change != nil && !now.Before(f.change.expires) {
			// An abandoned change can hold a long list of archive names.
			f.change = nil
		}
	}
	var id string
	if c, e := r.Cookie(cookie); e == nil {
		id = c.Value
	}
	f := a.flows[id]
	if p == "/api/save" {
		if f == nil || f.phase != "open" {
			a.Unlock()
			deny(w)
			return
		}
		defer a.Unlock()
		var update struct{ Version, Blob string }
		if json.Unmarshal(payload, &update) != nil {
			deny(w)
			return
		}
		writePreferences(w, stateUpdate{Version: update.Version, Blob: update.Blob})
		return
	}
	if p == "/api/purge" {
		a.Unlock()
		deny(w)
		return
	}
	if p == "/api/messages" || p == "/api/preferences" || p == "/api/download" {
		allowed := f != nil && f.phase == "open"
		a.Unlock()
		if !allowed {
			deny(w)
			return
		}
		mailbox(w, r)
		return
	}
	defer a.Unlock()
	if (p == "/api/register" || p == "/api/login") && !a.admit(r, now) {
		http.Error(w, "Retry later", 429)
		return
	}
	if p == "/api/keys" || strings.HasPrefix(p, "/api/keys/") {
		a.manage(w, r, f, now)
		return
	}
	switch p {
	case "/api/state":
		respond(w, map[string]any{"recipient": os.Getenv("MAILBOX"), "setup": a.locked})
	case "/api/touch":
		if f == nil || f.phase != "open" {
			deny(w)
			return
		}
		f.renew(now)
		respond(w, map[string]int{"idle": int(f.idle.Seconds()), "remaining": int(f.limit.Sub(now).Seconds())})
	case "/api/logout":
		delete(a.flows, id)
		http.SetCookie(w, &http.Cookie{Name: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: -1})
		respond(w, true)
	case "/api/register":
		var proof string
		if len(a.flows) >= 256 || a.proof == "" || json.NewDecoder(r.Body).Decode(&proof) != nil || subtle.ConstantTimeCompare([]byte(proof), []byte(a.proof)) != 1 {
			deny(w)
			return
		}
		options, s, e := a.auth.BeginRegistration(a.owner, wa.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: "required", AuthenticatorAttachment: "cross-platform", ResidentKey: "discouraged"}))
		if e != nil {
			deny(w)
			return
		}
		a.issue(w, &flow{expires: now.Add(3 * time.Minute), phase: "register", owner: a.owner, challenge: s})
		respond(w, options)
	case "/api/enroll", "/api/login":
		o := a.owner
		phase := "login"
		if p == "/api/enroll" {
			if f == nil || f.phase != "register" || a.proof == "" {
				deny(w)
				return
			}
			delete(a.flows, id)
			key, e := a.auth.FinishRegistration(o, *f.challenge, r)
			if e != nil {
				deny(w)
				return
			}
			o.Version = 2
			o.Keys = []slot{{Key: *key, Label: "Primary key", Created: &now}}
			o.Recipient = os.Getenv("MAILBOX")
			phase = "provisional"
		} else if len(o.Keys) == 0 || len(a.flows) >= 256 {
			deny(w)
			return
		}
		options, s, e := a.auth.BeginLogin(o, wa.WithUserVerification(protocol.VerificationRequired))
		if e != nil {
			deny(w)
			return
		}
		a.issue(w, &flow{expires: now.Add(3 * time.Minute), phase: phase, owner: o, challenge: s})
		respond(w, options)
	case "/api/assert":
		if f == nil || (f.phase != "login" && f.phase != "provisional") {
			deny(w)
			return
		}
		delete(a.flows, id)
		o := f.owner
		if f.phase == "login" {
			o = a.owner
		}
		key, e := a.auth.FinishLogin(o, *f.challenge, r)
		if e != nil || key.Authenticator.CloneWarning {
			deny(w)
			return
		}
		if f.phase == "provisional" {
			o.Keys[0].Key = *key
			o.Keys[0].Used = &now
			if a.proof == "" {
				deny(w)
				return
			}
			a.issue(w, &flow{expires: now.Add(2 * time.Minute), phase: "activate", owner: o})
			respond(w, true)
			return
		}
		updated, wrap, ok := o.record(key, now)
		if !ok {
			deny(w)
			return
		}
		a.owner = updated
		a.issue(w, openSession(slot{Key: *key}.id(), a.lock.Minutes, now))
		respond(w, wrap)
	case "/api/activate":
		var wrap string
		if f == nil || f.phase != "activate" || a.proof == "" || json.NewDecoder(r.Body).Decode(&wrap) != nil {
			deny(w)
			return
		}
		if !validWrap(wrap) {
			deny(w)
			return
		}
		delete(a.flows, id)
		o := f.owner
		o.Keys[0].Wrap = wrap
		if o.save(false) != nil {
			deny(w)
			return
		}
		a.owner = o
		a.proof = ""
		a.locked = nil
		respond(w, true)
	default:
		http.NotFound(w, r)
	}
}

// Both the full file list and encoded state can retain several MiB per
// slow client. Hold capacity through the response write, outside the app lock.
var reading = make(chan struct{}, 2)

func mailbox(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/api/download" {
		select {
		case reading <- struct{}{}:
			defer func() { <-reading }()
		default:
			http.Error(w, "Mailbox busy", 503)
			return
		}
	}
	if r.URL.Path == "/api/preferences" {
		readPreferences(w)
		return
	}
	if r.URL.Path == "/api/messages" {
		entries, err := os.ReadDir("mail")
		if err != nil {
			http.Error(w, "Unavailable", 503)
			return
		}
		names := []string{}
		for i := len(entries) - 1; i >= 0; i-- {
			if valid.MatchString(entries[i].Name()) {
				names = append(names, entries[i].Name())
			}
		}
		respond(w, names)
		return
	}
	var name string
	if json.NewDecoder(r.Body).Decode(&name) != nil || !valid.MatchString(name) || strings.Contains(name, "/") {
		deny(w)
		return
	}
	file, e := os.Open("mail/" + name)
	if e != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	io.Copy(w, file)
}
