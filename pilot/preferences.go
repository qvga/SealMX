package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"sync"
)

// Opaque client-encrypted state. A stale browser must not silently overwrite
// another device's changes or permanently remove a message restored elsewhere.
var stateMu sync.Mutex

const statePath = "mailbox.age"

func preferences(w http.ResponseWriter, r *http.Request) {
	stateMu.Lock()
	defer stateMu.Unlock()
	data, err := os.ReadFile(statePath)
	if err != nil && !os.IsNotExist(err) {
		http.Error(w, "State unavailable", 503)
		return
	}
	sum := sha256.Sum256(data)
	revision := hex.EncodeToString(sum[:])
	if r.URL.Path == "/api/preferences" {
		respond(w, map[string]string{"version": revision, "blob": base64.StdEncoding.EncodeToString(data)})
		return
	}
	var update struct{ Version, Blob, Name, Confirm string }
	if json.NewDecoder(r.Body).Decode(&update) != nil {
		deny(w)
		return
	}
	if update.Version != revision {
		http.Error(w, "Mailbox changed", 409)
		return
	}
	if r.URL.Path == "/api/purge" {
		if len(data) == 0 || !valid.MatchString(update.Name) || update.Confirm != "delete-permanently" {
			deny(w)
			return
		}
		// Share the SMTP quota guard. A concurrent delivery can finish before retry.
		select {
		case busy <- struct{}{}:
			defer func() { <-busy }()
		default:
			http.Error(w, "Mailbox busy", 503)
			return
		}
		dir, err := os.Open("mail")
		if err != nil {
			http.Error(w, "Unavailable", 503)
			return
		}
		defer dir.Close()
		path := "mail/" + update.Name
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			http.NotFound(w, r)
			return
		}
		if os.Remove(path) != nil {
			http.Error(w, "Unable to delete", 503)
			return
		}
		count--
		usage -= info.Size()
		if dir.Sync() != nil {
			http.Error(w, "Deletion uncertain", 503)
			return
		}
		respond(w, true)
		return
	}
	b, e := base64.StdEncoding.DecodeString(update.Blob)
	if e != nil || len(b) < 32 || len(b) > 2<<20 {
		deny(w)
		return
	}
	if publish(".", statePath, true, func(out io.Writer) error { _, e := out.Write(b); return e }) != nil {
		http.Error(w, "Unable to save", 503)
		return
	}
	hash := sha256.Sum256(b)
	respond(w, hex.EncodeToString(hash[:]))
}
