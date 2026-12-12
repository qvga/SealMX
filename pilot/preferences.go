package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/http"
	"os"
)

// Opaque client-encrypted state. A stale browser must not silently overwrite
// another device's changes or permanently remove a message restored elsewhere.
var saving = make(chan struct{}, 1)

type stateUpdate struct{ Version, Blob, Name string }

const statePath = "mailbox.age"

func loadPreferences(w http.ResponseWriter) ([]byte, string) {
	data, err := os.ReadFile(statePath)
	if err != nil && !os.IsNotExist(err) {
		http.Error(w, "State unavailable", 503)
		return nil, ""
	}
	sum := sha256.Sum256(data)
	return data, hex.EncodeToString(sum[:])
}

// Atomic publication makes an unlocked snapshot safe for readers.
func readPreferences(w http.ResponseWriter) {
	data, revision := loadPreferences(w)
	if revision != "" {
		respond(w, map[string]string{"version": revision, "blob": base64.StdEncoding.EncodeToString(data)})
	}
}

// Caller holds the app lock. Only a verified ceremony can supply a name.
func writePreferences(w http.ResponseWriter, update stateUpdate) {
	data, revision := loadPreferences(w)
	if revision == "" {
		return
	}
	if update.Version != revision {
		http.Error(w, "Mailbox changed", 409)
		return
	}
	if update.Name != "" {
		if len(data) == 0 || !valid.MatchString(update.Name) {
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
			http.Error(w, "Not found", 404)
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
