package main

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestPeerKeyGroupsAnIPv6SubscriberPrefix(t *testing.T) {
	for input, want := range map[string]string{
		"192.0.2.7":           "192.0.2.7",
		"::ffff:192.0.2.7":    "192.0.2.7",
		"2001:db8:1:2::1":     "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff::": "2001:db8:1:2::/64",
		"2001:db8:1:3::1":     "2001:db8:1:3::/64",
		"fe80::1%eth0":        "fe80::/64",
		"not an address":      "",
	} {
		if got := peerKey(input); got != want {
			t.Fatalf("peerKey(%q) = %q, want %q", input, got, want)
		}
	}
}

// An attacker who rotates addresses inside one /64 must share one login budget.
func TestLoginBudgetIsSharedInsideAnIPv6Prefix(t *testing.T) {
	now := time.Now()
	a := app{limits: map[string]budget{}, flows: map[string]*flow{}}
	attempt := func(ip string) bool {
		req := httptest.NewRequest("POST", "/api/login", nil)
		req.Header.Set("X-Forwarded-For", ip)
		return a.admit(req, now)
	}
	for i := range 12 {
		if !attempt(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i + 1)}).String()) {
			t.Fatal("request inside the budget was refused")
		}
	}
	if attempt("2001:db8::ffff") {
		t.Fatal("a new address in the same /64 received a new budget")
	}
	if !attempt("2001:db8:0:1::1") {
		t.Fatal("a different /64 was refused")
	}
	if len(a.limits) != 2 {
		t.Fatalf("expected 2 budgets, got %d", len(a.limits))
	}
}

func TestRelayDialRefusesSpecialPurposeAddresses(t *testing.T) {
	for _, s := range []string{
		"0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254", "192.0.0.8",
		"192.0.2.1", "198.18.0.1", "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255",
		"::", "::1", "::127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::a00:1",
		"100::1", "2001::1", "2001:db8::1", "2002:a00:1::1", "3fff::1", "fc00::1", "fe80::1", "ff02::1",
		"192.88.99.1", "::ffff:0:10.0.0.1", "2001:2::1", "2001:10::1", "5f00::1", "fec0::1",
	} {
		if publicIP(netip.MustParseAddr(s)) {
			t.Fatalf("%s was accepted as a public relay address", s)
		}
	}
	for _, s := range []string{"1.1.1.1", "198.17.255.255", "2606:4700:4700::1111", "::ffff:1.1.1.1"} {
		if !publicIP(netip.MustParseAddr(s)) {
			t.Fatalf("%s was refused as a public relay address", s)
		}
	}
}

func TestResponsesCarryTransportAndIsolationHeaders(t *testing.T) {
	a := &app{limits: map[string]budget{}, flows: map[string]*flow{}}
	// The headers must be present on refused requests too.
	for _, host := range []string{domain, "other.example.test"} {
		req := httptest.NewRequest("GET", "/", nil)
		req.Host = host
		out := httptest.NewRecorder()
		a.ServeHTTP(out, req)
		for name, want := range map[string]string{
			"Strict-Transport-Security":    "max-age=31536000",
			"Cross-Origin-Opener-Policy":   "same-origin",
			"Cross-Origin-Resource-Policy": "same-origin",
		} {
			if got := out.Header().Get(name); got != want {
				t.Fatalf("%s for host %s = %q, want %q", name, host, got, want)
			}
		}
	}
}
