package main

import (
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestDeliveryPolicy(t *testing.T) {
	t.Chdir(t.TempDir())
	initial, err := loadDelivery()
	if err != nil || initial.Mode != "all" {
		t.Fatal("missing policy must preserve catch-all")
	}
	a := new(app)
	a.delivery.Store(initial)
	session := delivery{app: a}
	if session.Rcpt("new@"+domain, nil) != nil || session.Rcpt("new@example.org", nil) == nil {
		t.Fatal("domain validation")
	}
	for _, bad := range [][]string{nil, {}, {"a", "a"}, {"z", "a"}, {"a@elsewhere"}, {"a..b"}, {"name."}, {"A"}, {"é"}, {strings.Repeat("x", 65)}} {
		c := change{Action: "delivery", Delivery: &deliveryPolicy{"approved", bad, "initial"}}
		if c.valid(owner{}, "") {
			t.Fatal("accepted invalid list")
		}
	}
	p := &deliveryPolicy{"approved", []string{"a", "a+list"}, "initial"}
	if !p.valid() {
		t.Fatal("valid policy refused")
	}
	out := httptest.NewRecorder()
	a.saveDelivery(out, p)
	if out.Code != 200 {
		t.Fatal("save failed")
	}
	reloaded, err := loadDelivery()
	if err != nil || reloaded.Mode != "approved" || reloaded.Revision == "initial" {
		t.Fatal("persistence")
	}
	if session.Rcpt("A+list@"+domain, nil) != nil || session.Rcpt("a+other@"+domain, nil) == nil || session.Rcpt("a@example.org", nil) == nil {
		t.Fatal("live recipient validation")
	}
	out = httptest.NewRecorder()
	a.saveDelivery(out, initial)
	if out.Code != 409 || a.delivery.Load().Mode != "approved" {
		t.Fatal("stale edit overwrote delivery mode")
	}
	if err := os.WriteFile(deliveryFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDelivery(); err == nil {
		t.Fatal("bad policy failed open")
	}
}
