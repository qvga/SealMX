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

// Delivery stops at this many stored archives.
const archiveLimit = 20000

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
		left, missing, ok := removeArchives(w, []string{update.Name})
		switch {
		case !ok:
		case missing > 0:
			http.Error(w, "Not found", 404)
		case len(left) > 0:
			http.Error(w, "Unable to delete", 503)
		default:
			respond(w, true)
		}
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

// Caller holds the app lock and has verified the named archives. The revision
// check keeps a message restored on another device out of a stale list.
func emptyTrash(w http.ResponseWriter, version string, names []string) {
	data, revision := loadPreferences(w)
	if revision == "" {
		return
	}
	if len(data) == 0 || version != revision {
		http.Error(w, "Mailbox changed", 409)
		return
	}
	// An archive that is already gone needs no further action.
	if left, _, ok := removeArchives(w, names); ok {
		respond(w, map[string][]string{"left": left})
	}
}

// Reports archives that remain and the number already gone. When ok is false
// the error response has been written.
func removeArchives(w http.ResponseWriter, names []string) (left []string, missing int, ok bool) {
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
	left = []string{}
	for _, name := range names {
		path := "mail/" + name
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			missing++
			continue
		}
		if err != nil || !info.Mode().IsRegular() || os.Remove(path) != nil {
			left = append(left, name)
			continue
		}
		count--
		usage -= info.Size()
	}
	if dir.Sync() != nil {
		http.Error(w, "Deletion uncertain", 503)
		return
	}
	return left, missing, true
}
