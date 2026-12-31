package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"time"
)

const (
	lockFile = "lock.json"
	// No amount of activity keeps a session open beyond this limit.
	sessionLimit = 12 * time.Hour
	// Covers the delay between activity and the browser reporting it.
	lockGrace = time.Minute
)

var lockChoices = []int{5, 15, 30, 60, 240, 480}

// Minutes without activity before the mailbox locks. Applies from the next unlock.
type lockPolicy struct {
	Minutes  int    `json:"minutes"`
	Revision string `json:"revision"`
}

func (p *lockPolicy) valid() bool {
	return p != nil && p.Revision != "" && slices.Contains(lockChoices, p.Minutes)
}
func loadLock() (*lockPolicy, error) {
	raw, err := os.ReadFile(lockFile)
	if os.IsNotExist(err) {
		return &lockPolicy{15, "initial"}, nil
	}
	if err != nil {
		return nil, err
	}
	var p lockPolicy
	if json.Unmarshal(raw, &p) != nil || !p.valid() {
		return nil, errors.New("invalid lock policy")
	}
	return &p, nil
}

// Caller holds the app lock and has verified the change.
func (a *app) saveLock(w http.ResponseWriter, p *lockPolicy) {
	if p.Revision != a.lock.Revision {
		http.Error(w, "Auto-lock settings changed", 409)
		return
	}
	next := lockPolicy{p.Minutes, random()}
	if publish(".", lockFile, true, func(out io.Writer) error { return json.NewEncoder(out).Encode(next) }) != nil {
		http.Error(w, "Auto-lock settings unavailable", 503)
		return
	}
	a.lock = next
	respond(w, next)
}

func openSession(active string, minutes int, now time.Time) *flow {
	f := &flow{phase: "open", active: active, idle: time.Duration(minutes) * time.Minute, limit: now.Add(sessionLimit)}
	f.renew(now)
	return f
}

// Renew only on reported owner activity, never on background requests.
func (f *flow) renew(now time.Time) {
	f.expires = now.Add(f.idle + lockGrace)
	if f.expires.After(f.limit) {
		f.expires = f.limit
	}
}
