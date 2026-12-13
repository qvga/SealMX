package main

import (
	"bytes"
	"testing"
)

func TestVerificationLimits(t *testing.T) {
	check := func(raw []byte, want string) {
		t.Helper()
		report := authenticate(raw, "192.0.2.1", "sender.test", "")
		if string(report) != want {
			t.Fatalf("unexpected status %s", report)
		}
	}
	check(bytes.Repeat([]byte("X"), 129<<10), `{"error":"unchecked"}`)
	for range cap(checking) {
		checking <- struct{}{}
	}
	defer func() {
		for range cap(checking) {
			<-checking
		}
	}()
	check([]byte("From: a@sender.test\r\n\r\nbody"), `{"error":"temperror"}`)
}
