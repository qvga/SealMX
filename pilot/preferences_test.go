package main

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestStateAndDeletion(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("mail", 0700); err != nil {
		t.Fatal(err)
	}
	name := "20260101T100000.000000000Z-" + strings.Repeat("a", 32) + ".tar.zst.age"
	if err := os.WriteFile("mail/"+name, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	count, usage = 1, 9
	a := app{flows: map[string]*flow{"test": {phase: "open", expires: time.Now().Add(time.Minute)}}}
	call := func(path string, data map[string]string, authenticated bool, want int) string {
		t.Helper()
		buf, _ := json.Marshal(data)
		r := httptest.NewRequest("POST", origin+"/api/"+path, strings.NewReader(string(buf)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		if authenticated {
			r.AddCookie(&http.Cookie{Name: cookie, Value: "test"})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s wanted %d got %d", path, want, w.Code)
		}
		return w.Body.String()
	}
	for _, path := range []string{"save", "preferences", "purge"} {
		call(path, nil, false, 403)
	}
	for range cap(reading) {
		reading <- struct{}{}
	}
	call("preferences", nil, true, 503)
	call("messages", nil, true, 503)
	for range cap(reading) {
		<-reading
	}
	var snapshot map[string]string
	if json.Unmarshal([]byte(call("preferences", nil, true, 200)), &snapshot) != nil {
		t.Fatal("state")
	}
	snapshot["blob"] = base64.StdEncoding.EncodeToString(make([]byte, 80))
	var version string
	if json.Unmarshal([]byte(call("save", snapshot, true, 200)), &version) != nil {
		t.Fatal("version")
	}
	call("save", snapshot, true, 409)
	purge := func(target, revision string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		writePreferences(w, stateUpdate{Name: target, Version: revision})
		if w.Code != want {
			t.Fatalf("verified purge wanted %d got %d", want, w.Code)
		}
	}
	purge(name, snapshot["version"], 409)
	var latest map[string]string
	if json.Unmarshal([]byte(call("preferences", nil, true, 200)), &latest) != nil || latest["version"] != version || latest["blob"] != snapshot["blob"] {
		t.Fatal("stale edit changed state")
	}
	purge("../"+name, version, 403)
	request := map[string]string{"version": version, "name": name, "confirm": "delete-permanently"}
	call("purge", request, true, 403)
	call("save", request, true, 403)
	if _, err := os.Stat("mail/" + name); err != nil {
		t.Fatal("deleted without fresh verification")
	}
	purge(name, version, 200)
	if count != 0 || usage != 0 {
		t.Fatal("quota not reclaimed")
	}
	purge(name, version, 404)
}

func TestLogoutDuringSave(t *testing.T) {
	t.Chdir(t.TempDir())
	a := app{flows: map[string]*flow{"test": {phase: "open", expires: time.Now().Add(time.Minute)}}}
	body, input := io.Pipe()
	defer input.Close()
	request := func(path string, reader io.Reader) int {
		r := httptest.NewRequest("POST", origin+"/api/"+path, reader)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.AddCookie(&http.Cookie{Name: cookie, Value: "test"})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, r)
		return w.Code
	}
	result := make(chan int, 1)
	go func() { defer body.Close(); result <- request("save", body) }()
	_, revision := loadPreferences(httptest.NewRecorder())
	if _, err := io.WriteString(input, `{"version":"`+revision+`","blob":"`); err != nil {
		t.Fatal(err)
	}
	if request("logout", nil) != 200 {
		t.Fatal("logout failed")
	}
	if _, err := io.WriteString(input, base64.StdEncoding.EncodeToString(make([]byte, 80))+`"}`); err != nil {
		t.Fatal(err)
	}
	input.Close()
	if <-result != 403 {
		t.Fatal("revoked session could finish saving")
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatal("unexpected state after logout")
	}
}
