package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	wa "github.com/go-webauthn/webauthn/webauthn"
)

const keyLimit = 16

type slot struct {
	Key           wa.Credential
	Wrap          string
	Label         string
	Created, Used *time.Time
}

func (s slot) id() string { return base64.RawURLEncoding.EncodeToString(s.Key.ID) }

type owner struct {
	Version   int
	Recipient string
	Keys      []slot
}

func (o owner) WebAuthnCredentials() []wa.Credential {
	keys := make([]wa.Credential, len(o.Keys))
	for i, k := range o.Keys {
		keys[i] = k.Key
	}
	return keys
}
func (o owner) find(id string) int {
	for i, k := range o.Keys {
		if k.id() == id {
			return i
		}
	}
	return -1
}
func (o owner) copy() owner { o.Keys = append([]slot(nil), o.Keys...); return o }
func validWrap(s string) bool {
	b, e := base64.RawURLEncoding.DecodeString(s)
	return e == nil && len(b) == 102
}
func (o *owner) load(data []byte, recipient string) bool {
	if json.Unmarshal(data, o) != nil || o.Recipient != recipient {
		return false
	}
	if o.Version == 0 && o.Keys == nil {
		var old slot
		if json.Unmarshal(data, &old) != nil {
			return false
		}
		old.Label = "Original key"
		o.Keys = []slot{old}
		o.Version = 2
	}
	if o.Version != 2 || len(o.Keys) == 0 || len(o.Keys) > keyLimit {
		return false
	}
	for i, s := range o.Keys {
		if len(s.Key.ID) == 0 || len(s.Key.PublicKey) == 0 || !validWrap(s.Wrap) || o.find(s.id()) != i {
			return false
		}
	}
	return true
}
func (o owner) record(key *wa.Credential, now time.Time) (owner, string, bool) {
	n := o.copy()
	for i, s := range n.Keys {
		if bytes.Equal(s.Key.ID, key.ID) {
			n.Keys[i].Key = *key
			n.Keys[i].Used = &now
			return n, s.Wrap, n.save(true) == nil
		}
	}
	return o, "", false
}

type change struct {
	Action, Target, Label, Version string
	Targets                        []string
	Lock                           *lockPolicy
	Alerts                         *alertSettings
	Delivery                       *deliveryPolicy
	phase                          string
	expires                        time.Time
	challenge                      *wa.SessionData
	pending                        slot
}

func (c *change) advance(phase string, s *wa.SessionData, now time.Time) {
	c.phase = phase
	c.challenge = s
	c.expires = now.Add(3 * time.Minute)
}
func (c *change) valid(o owner, active string) bool {
	if c.Action == "alerts" {
		return c.Alerts.valid()
	}
	if c.Action == "delivery" {
		return c.Delivery.valid()
	}
	if c.Action == "lock" {
		return c.Lock.valid()
	}
	if c.Action == "purge" || c.Action == "empty" {
		names := c.Targets
		if c.Action == "purge" {
			names = []string{c.Target}
		}
		_, err := hex.DecodeString(c.Version)
		return len(c.Version) == 64 && err == nil && len(names) > 0 && len(names) <= archiveLimit &&
			!slices.ContainsFunc(names, func(name string) bool { return !valid.MatchString(name) })
	}
	if c.Action == "remove" {
		return c.Target != active && o.find(c.Target) >= 0 && len(o.Keys) > 1
	}
	if (c.Action != "rename" || o.find(c.Target) < 0) && (c.Action != "add" || len(o.Keys) >= keyLimit) {
		return false
	}
	c.Label = strings.TrimSpace(c.Label)
	if c.Label == "" || utf8.RuneCountInString(c.Label) > 48 || strings.IndexFunc(c.Label, func(r rune) bool { return !unicode.IsPrint(r) }) != -1 {
		return false
	}
	for _, k := range o.Keys {
		if strings.EqualFold(k.Label, c.Label) && (c.Action != "rename" || k.id() != c.Target) {
			return false
		}
	}
	return true
}

// Caller holds the app lock. Each step consumes its challenge before verification.
// Only the verified credential's own wrap may be added to the latest owner snapshot.
func (a *app) manage(w http.ResponseWriter, r *http.Request, f *flow, now time.Time) {
	if f == nil || f.phase != "open" || a.owner.find(f.active) < 0 {
		deny(w)
		return
	}
	if r.URL.Path == "/api/keys/alerts" {
		a.readAlerts(w)
		return
	}
	if r.URL.Path == "/api/keys/lock" {
		respond(w, a.lock)
		return
	}
	if r.URL.Path == "/api/keys/delivery" {
		respond(w, a.delivery.Load())
		return
	}
	if r.URL.Path == "/api/keys" {
		list := []any{}
		for _, s := range a.owner.Keys {
			list = append(list, map[string]any{"id": s.id(), "label": s.Label, "created": s.Created, "used": s.Used, "current": s.id() == f.active})
		}
		respond(w, list)
		return
	}
	c := f.change
	f.change = nil
	active := a.owner.Keys[a.owner.find(f.active)]
	existing := owner{Keys: []slot{active}}
	if r.URL.Path == "/api/keys/start" {
		c = &change{}
		if json.NewDecoder(r.Body).Decode(c) != nil || !c.valid(a.owner, f.active) {
			http.Error(w, "Invalid key change", 400)
			return
		}
		options, s, err := a.auth.BeginLogin(existing, wa.WithUserVerification(protocol.VerificationRequired))
		if err != nil {
			deny(w)
			return
		}
		c.advance("verify", s, now)
		f.change = c
		respond(w, options)
		return
	}
	if c == nil || !now.Before(c.expires) || !c.valid(a.owner, f.active) || r.URL.Path != "/api/keys/"+c.phase {
		deny(w)
		return
	}
	switch c.phase {
	case "verify":
		key, err := a.auth.FinishLogin(existing, *c.challenge, r)
		if err != nil || key.Authenticator.CloneWarning || !bytes.Equal(key.ID, active.Key.ID) {
			deny(w)
			return
		}
		o, _, ok := a.owner.record(key, now)
		if !ok {
			deny(w)
			return
		}
		a.owner = o
		if c.Action == "alerts" {
			a.saveAlerts(w, c.Alerts)
			return
		}
		if c.Action == "delivery" {
			a.saveDelivery(w, c.Delivery)
			return
		}
		if c.Action == "lock" {
			a.saveLock(w, c.Lock)
			return
		}
		if c.Action == "empty" {
			emptyTrash(w, c.Version, c.Targets)
			return
		}
		if c.Action == "purge" {
			writePreferences(w, stateUpdate{Version: c.Version, Name: c.Target})
			return
		}
		if c.Action != "add" {
			n := o.copy()
			i := n.find(c.Target)
			if c.Action == "rename" {
				n.Keys[i].Label = c.Label
			} else {
				n.Keys = append(n.Keys[:i], n.Keys[i+1:]...)
			}
			if n.save(true) != nil {
				deny(w)
				return
			}
			a.owner = n
			if c.Action == "remove" {
				for id, session := range a.flows {
					if session.active == c.Target || session.phase == "login" {
						delete(a.flows, id)
					}
				}
			}
			respond(w, true)
			return
		}
		exclude := []protocol.CredentialDescriptor{}
		for _, k := range o.Keys {
			exclude = append(exclude, k.Key.Descriptor())
		}
		options, s, e := a.auth.BeginRegistration(o, wa.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: "required", AuthenticatorAttachment: "cross-platform", ResidentKey: "discouraged"}), wa.WithExclusions(exclude))
		if e != nil {
			deny(w)
			return
		}
		c.advance("enroll", s, now)
		f.change = c
		respond(w, options)
	case "enroll":
		key, err := a.auth.FinishRegistration(a.owner, *c.challenge, r)
		if err != nil {
			deny(w)
			return
		}
		c.pending = slot{Key: *key, Label: c.Label, Created: &now}
		if a.owner.find(c.pending.id()) >= 0 {
			deny(w)
			return
		}
		options, s, e := a.auth.BeginLogin(owner{Keys: []slot{c.pending}}, wa.WithUserVerification(protocol.VerificationRequired))
		if e != nil {
			deny(w)
			return
		}
		c.advance("assert", s, now)
		f.change = c
		respond(w, options)
	case "assert":
		key, err := a.auth.FinishLogin(owner{Keys: []slot{c.pending}}, *c.challenge, r)
		if err != nil || key.Authenticator.CloneWarning || !bytes.Equal(c.pending.Key.ID, key.ID) {
			deny(w)
			return
		}
		c.pending.Key = *key
		c.pending.Used = &now
		c.advance("activate", nil, now)
		f.change = c
		respond(w, true)
	case "activate":
		if json.NewDecoder(r.Body).Decode(&c.pending.Wrap) != nil || !validWrap(c.pending.Wrap) || a.owner.find(c.pending.id()) >= 0 {
			deny(w)
			return
		}
		n := a.owner.copy()
		n.Keys = append(n.Keys, c.pending)
		if n.save(true) != nil {
			deny(w)
			return
		}
		a.owner = n
		respond(w, true)
	default:
		deny(w)
	}
}
