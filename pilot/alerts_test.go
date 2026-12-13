package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/nbd-wtf/go-nostr/nip59"
)

func TestArrivalAlert(t *testing.T) {
	sk := nostr.GeneratePrivateKey()
	pk, _ := nostr.GetPublicKey(sk)
	npub, _ := nip19.EncodePublicKey(pk)
	c := &alertConfig{alertSettings: alertSettings{true, npub, []string{"wss://relay.example.test"}, "initial"}, Secret: nostr.GeneratePrivateKey()}
	if !c.valid() {
		t.Fatal("valid settings rejected")
	}
	for _, bad := range []string{"ws://relay.test", "wss://127.0.0.1", "wss://[::1]", "wss://10.1.1.1", "wss://user@relay.test"} {
		s := c.alertSettings
		s.Relays = []string{bad}
		if s.valid() {
			t.Fatal("unsafe relay accepted")
		}
	}
	a := &app{jobs: make(chan alertJob, 1)}
	at := time.Date(2026, 12, 13, 12, 30, 1, 0, time.UTC)
	a.alerts.Store(&alertConfig{})
	a.notify(at)
	if len(a.jobs) != 0 {
		t.Fatal("disabled notification queued")
	}
	a.alerts.Store(c)
	w := httptest.NewRecorder()
	a.readAlerts(w)
	if strings.Contains(w.Body.String(), c.Secret) {
		t.Fatal("secret returned")
	}
	a.notify(at)
	event, err := (<-a.jobs).wrap()
	if err != nil {
		t.Fatal("wrap failed")
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Error("accept failed")
			return
		}
		defer conn.CloseNow()
		_, data, err := conn.Read(r.Context())
		var frame []json.RawMessage
		var got nostr.Event
		if err != nil || json.Unmarshal(data, &frame) != nil || len(frame) != 2 || string(frame[0]) != `"EVENT"` || json.Unmarshal(frame[1], &got) != nil || got.Kind != 1059 || strings.Contains(string(data), "New mail") {
			t.Error("unexpected frame")
			return
		}
		if ok, _ := got.CheckSignature(); !ok {
			t.Error("invalid signature")
			return
		}
		dm, err := nip59.GiftUnwrap(got, func(other, ciphertext string) (string, error) {
			key, err := nip44.GenerateConversationKey(other, sk)
			if err != nil {
				return "", err
			}
			return nip44.Decrypt(ciphertext, key)
		})
		sender, _ := nostr.GetPublicKey(c.Secret)
		if err != nil || dm.PubKey != sender || dm.Kind != 14 || dm.Content != "New mail arrived at 2026-12-13T12:30:01Z" || len(dm.Tags) != 1 || dm.Tags[0][1] != pk {
			t.Error("incorrect private message")
			return
		}
		ack, _ := json.Marshal([]any{"OK", got.ID, true, ""})
		conn.Write(r.Context(), websocket.MessageText, ack)
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	if !sendAlert(ctx, "wss"+strings.TrimPrefix(server.URL, "https"), event, server.Client()) {
		t.Fatal("missing relay confirmation")
	}
}

func TestDisableDuringHandshake(t *testing.T) {
	a := new(app)
	c := &alertConfig{}
	a.installAlerts(c)
	started := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(c.ctx, 5*time.Second)
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		done <- sendAlert(ctx, "wss"+strings.TrimPrefix(server.URL, "https"), nostr.Event{}, server.Client())
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("handshake did not start")
	}
	a.installAlerts(&alertConfig{})
	defer a.alerts.Load().cancel()
	select {
	case sent := <-done:
		if sent || ctx.Err() != context.Canceled {
			t.Fatal("send was not cancelled")
		}
	case <-time.After(time.Second):
		t.Fatal("send still active")
	}
}

func TestRejectedDeliveryDoesNotNotify(t *testing.T) {
	a := &app{jobs: make(chan alertJob, 1)}
	a.alerts.Store(&alertConfig{alertSettings: alertSettings{Enabled: true}})
	session := &delivery{app: a}
	if session.Data(strings.NewReader("synthetic")) == nil || len(a.jobs) != 0 {
		t.Fatal("delivery without recipients must fail silently")
	}
}
