package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	wa "github.com/go-webauthn/webauthn/webauthn"
)

func TestLockPolicy(t *testing.T) {
	t.Chdir(t.TempDir())
	initial, err := loadLock()
	if err != nil || initial.Minutes != 15 {
		t.Fatal("missing policy must lock after 15 minutes")
	}
	for _, minutes := range []int{-5, 0, 1, 14, 21, 30, 100000} {
		if (&change{Action: "lock", Lock: &lockPolicy{minutes, "initial"}}).valid(owner{}, "") {
			t.Fatalf("accepted %d minutes", minutes)
		}
	}
	if (&change{Action: "lock"}).valid(owner{}, "") {
		t.Fatal("accepted a missing policy")
	}
	a := &app{lock: *initial}
	save := func(p lockPolicy, want int) {
		t.Helper()
		out := httptest.NewRecorder()
		a.saveLock(out, &p)
		if out.Code != want {
			t.Fatalf("wanted %d got %d", want, out.Code)
		}
	}
	save(lockPolicy{20, "initial"}, 200)
	save(lockPolicy{5, "initial"}, 409)
	reloaded, err := loadLock()
	if err != nil || reloaded.Minutes != 20 || *reloaded != a.lock {
		t.Fatal("policy was not saved")
	}
	if err := os.WriteFile(lockFile, []byte(`{"minutes":99999,"revision":"x"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadLock(); err == nil {
		t.Fatal("accepted an invalid file")
	}
}

func TestSessionRenewal(t *testing.T) {
	now := time.Now()
	call := func(f *flow, path string) int {
		a := app{flows: map[string]*flow{"test": f}}
		r := httptest.NewRequest("POST", origin+"/api/"+path, strings.NewReader("null"))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: cookie, Value: "test"})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	if sessionLimit != 20*time.Minute {
		t.Fatal("a session must end 20 minutes after unlock")
	}
	started := now.Add(-4 * time.Minute)
	f := openSession("key", 5, started)
	before := f.expires
	if !before.Equal(started.Add(6 * time.Minute)) {
		t.Fatal("wrong initial expiry")
	}
	call(f, "state")
	if !f.expires.Equal(before) {
		t.Fatal("background request renewed the session")
	}
	if call(f, "touch") != 200 || f.expires.Before(now.Add(6*time.Minute)) {
		t.Fatal("activity did not renew the session")
	}
	old := openSession("key", 20, now.Add(-sessionLimit+time.Minute))
	old.renew(now.Add(-time.Second))
	if call(old, "touch") != 200 || !old.expires.Equal(old.limit) {
		t.Fatal("activity extended the session beyond its limit")
	}
	if call(openSession("key", 5, now.Add(-7*time.Minute)), "touch") != 403 {
		t.Fatal("activity revived an expired session")
	}
	if call(&flow{phase: "login", expires: now.Add(time.Minute)}, "touch") != 403 {
		t.Fatal("activity renewed an unverified login")
	}
}

func TestEmptyTrash(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("mail", 0700); err != nil {
		t.Fatal(err)
	}
	name := func(c string) string {
		return "20260101T100000.000000000Z-" + strings.Repeat(c, 32) + ".tar.zst.age"
	}
	for _, c := range []string{"a", "b", "c"} {
		if err := os.WriteFile("mail/"+name(c), []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	// A directory stands in for an archive that cannot be removed.
	if err := os.Mkdir("mail/"+name("d"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, make([]byte, 80), 0600); err != nil {
		t.Fatal(err)
	}
	count, usage = 3, 27
	_, version := loadPreferences(httptest.NewRecorder())
	empty := func(version string, want int, names ...string) string {
		t.Helper()
		out := httptest.NewRecorder()
		emptyTrash(out, version, names)
		if out.Code != want {
			t.Fatalf("wanted %d got %d", want, out.Code)
		}
		return out.Body.String()
	}
	empty(strings.Repeat("0", 64), 409, name("a"))
	busy <- struct{}{}
	empty(version, 503, name("a"))
	<-busy
	if count != 3 {
		t.Fatal("refused request removed an archive")
	}
	var result struct{ Left []string }
	if json.Unmarshal([]byte(empty(version, 200, name("a"), name("b"), name("d"), name("e"))), &result) != nil ||
		len(result.Left) != 1 || result.Left[0] != name("d") {
		t.Fatal("remaining archives were not reported")
	}
	if _, err := os.Stat("mail/" + name("c")); err != nil || count != 1 || usage != 9 {
		t.Fatal("wrong archives or quota")
	}
}

func TestEmptyTrashAuthorization(t *testing.T) {
	version := strings.Repeat("0", 64)
	archive := "20260101T100000.000000000Z-" + strings.Repeat("a", 32) + ".tar.zst.age"
	for _, names := range [][]string{nil, {}, {archive, "../owner.json"}, make([]string, archiveLimit+1)} {
		if (&change{Action: "empty", Version: version, Targets: names}).valid(owner{}, "") {
			t.Fatal("accepted an invalid list")
		}
	}
	auth, err := wa.New(&wa.Config{RPID: domain, RPDisplayName: "SealMX", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	key := slot{Key: wa.Credential{ID: []byte("key"), PublicKey: []byte("test")}}
	a := app{auth: auth, owner: owner{Version: 2, Keys: []slot{key}},
		flows: map[string]*flow{"test": openSession(key.id(), 15, time.Now())}}
	targets := make([]string, archiveLimit)
	for i := range targets {
		targets[i] = archive
	}
	body, _ := json.Marshal(change{Action: "empty", Version: version, Targets: targets})
	call := func(path, session string) int {
		r := httptest.NewRequest("POST", origin+"/api/"+path, strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: cookie, Value: session})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	if call("keys/start", "other") != 403 {
		t.Fatal("accepted a list without a session")
	}
	if call("keys/start", "test") != 200 || a.flows["test"].change.phase != "verify" {
		t.Fatal("a full Trash did not request verification")
	}
	a.flows["test"].change.expires = time.Now()
	body = []byte("null")
	if call("state", "other") != 200 {
		t.Fatal("ordinary request failed")
	}
	if a.flows["test"].change != nil {
		t.Fatal("an abandoned list stayed in memory")
	}
}
