package main

import (
	"encoding/base64"
	"encoding/json"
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
	purge := map[string]string{"version": snapshot["version"], "name": name, "confirm": "delete-permanently"}
	call("purge", purge, true, 409)
	var latest map[string]string
	if json.Unmarshal([]byte(call("preferences", nil, true, 200)), &latest) != nil || latest["version"] != version || latest["blob"] != snapshot["blob"] {
		t.Fatal("stale edit changed state")
	}
	purge["version"] = version
	purge["name"] = "../" + name
	call("purge", purge, true, 403)
	purge["name"] = name
	purge["confirm"] = ""
	call("purge", purge, true, 403)
	if _, err := os.Stat("mail/" + name); err != nil {
		t.Fatal("deleted without consent")
	}
	purge["confirm"] = "delete-permanently"
	call("purge", purge, true, 200)
	if count != 0 || usage != 0 {
		t.Fatal("quota not reclaimed")
	}
	call("purge", purge, true, 404)
}
