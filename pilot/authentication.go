package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// DNS waits must never hold the archive writer or exhaust all receive slots.
var checking = make(chan struct{}, 2)

func authenticate(raw []byte, ip, helo, sender string) json.RawMessage {
	const unavailable = `{"error":"temperror"}`
	// Bound header parsing separately from the streamed body. Never send message
	// content, addresses or credentials in command arguments or environment.
	if bytes.Index(raw[:min(len(raw), 128<<10)], []byte("\r\n\r\n")) < 0 {
		return json.RawMessage(`{"error":"unchecked"}`)
	}
	select {
	case checking <- struct{}{}:
		defer func() { <-checking }()
	default:
		return json.RawMessage(unavailable)
	}
	exe, err := os.Executable()
	if err != nil {
		return json.RawMessage(unavailable)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(filepath.Dir(exe), "sealmx-verify"))
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stderr = io.Discard
	info, _ := json.Marshal([4]string{ip, helo, domain, sender})
	cmd.Stdin = io.MultiReader(bytes.NewReader(append(info, '\n')), bytes.NewReader(raw))
	out, err := cmd.Output()
	if err != nil || len(out) > 16384 || !json.Valid(out) {
		return json.RawMessage(unavailable)
	}
	return out
}
