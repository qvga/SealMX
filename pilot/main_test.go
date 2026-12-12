package main

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net/http/httptest"
	"os"
	"testing"
	"time"
)

func TestPublication(t *testing.T) {
	for _, fault := range []string{"write", "file sync", "rename", "directory sync", "success"} {
		t.Run(fault, func(t *testing.T) {
			dir := t.TempDir()
			injected := errors.New("injected")
			write := func(w io.Writer) error {
				if fault == "write" {
					return injected
				}
				_, err := io.WriteString(w, "synthetic")
				return err
			}
			syncFile := func(f *os.File) error {
				if f.Name() == dir && fault == "directory sync" || f.Name() != dir && fault == "file sync" {
					return injected
				}
				return f.Sync()
			}
			rename := unix.Renameat2
			if fault == "rename" {
				rename = func(int, string, int, string, uint) error { return injected }
			}
			err := commit(dir, "archive", false, write, syncFile, rename)
			if fault == "success" && err != nil || fault != "success" && !errors.Is(err, injected) {
				t.Fatalf("unexpected result %v", err)
			}
			entries, e := os.ReadDir(dir)
			if e != nil {
				t.Fatal(e)
			}
			visible := fault == "success" || fault == "directory sync"
			if visible {
				if len(entries) != 1 || entries[0].Name() != "archive" {
					t.Fatal("missing publication")
				}
				if publish(dir, "archive", false, write) == nil {
					t.Fatal("overwrote immutable archive")
				}
			} else if len(entries) != 0 {
				t.Fatal("left staging file")
			}
		})
	}
}
func TestLoginLimit(t *testing.T) {
	now := time.Now()
	a := app{limits: map[string]budget{}, flows: map[string]*flow{"owner": {phase: "open", expires: now.Add(time.Hour)}}}
	for i := 0; i < 128; i++ {
		a.flows[random()] = &flow{phase: "login", expires: now.Add(time.Minute)}
	}
	req := httptest.NewRequest("POST", "/api/login", nil)
	for i := 0; i < 12; i++ {
		if !a.admit(req, now) {
			t.Fatal("unexpected refusal")
		}
	}
	if a.admit(req, now) || a.flows["owner"] == nil || len(a.flows) != 128 {
		t.Fatal("incorrect rate limit or eviction")
	}
}
