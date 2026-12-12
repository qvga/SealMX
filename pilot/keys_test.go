package main

import (
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	wa "github.com/go-webauthn/webauthn/webauthn"
)

func init() { domain = "mail.example.test"; origin = "https://" + domain }
func TestKeyAuthorization(t *testing.T) {
	t.Chdir(t.TempDir())
	now := time.Now()
	mk := func(label string) slot {
		return slot{Label: label, Key: wa.Credential{ID: []byte(label), PublicKey: []byte("test")}}
	}
	first := mk("First")
	app := app{owner: owner{Version: 2, Keys: []slot{first}}}
	wrap := base64.RawURLEncoding.EncodeToString(make([]byte, 102))
	attempt := func(s *flow, want int) {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/keys/activate", strings.NewReader("\""+wrap+"\""))
		out := httptest.NewRecorder()
		app.manage(out, req, s, now)
		if out.Code != want {
			t.Fatalf("expected %d got %d", want, out.Code)
		}
	}
	pending := func(label string) *flow {
		return &flow{phase: "open", active: first.id(), change: &change{Action: "add", Label: label, phase: "activate", expires: now.Add(time.Minute), pending: mk(label)}}
	}
	attempt(nil, 403)
	expired := pending("expired")
	expired.change.expires = now
	attempt(expired, 403)
	outOfOrder := pending("wrong")
	outOfOrder.change.phase = "verify"
	attempt(outOfOrder, 403)
	a, b := pending("Second"), pending("Third")
	attempt(a, 200)
	attempt(a, 403)
	attempt(b, 200)
	duplicate := pending("Another")
	duplicate.change.pending.Key.ID = first.Key.ID
	attempt(duplicate, 403)
	if len(app.owner.Keys) != 3 {
		t.Fatal("concurrent activation lost or duplicated a key")
	}
	remove := change{Action: "remove", Target: first.id()}
	if remove.valid(app.owner, first.id()) {
		t.Fatal("active key can be removed")
	}
}
