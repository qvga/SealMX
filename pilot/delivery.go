package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

const deliveryFile = "delivery.json"

// Immutable after publication. Store local parts only, for the configured domain.
type deliveryPolicy struct {
	Mode      string   `json:"mode"`
	Addresses []string `json:"addresses"`
	Revision  string   `json:"revision"`
}

var localPart = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_\x60{|}~.-]{1,64}$")

func (p *deliveryPolicy) valid() bool {
	if p == nil || p.Revision == "" || (p.Mode != "all" && p.Mode != "approved") ||
		p.Addresses == nil || len(p.Addresses) > 256 || (p.Mode == "approved" && len(p.Addresses) == 0) {
		return false
	}
	for i, s := range p.Addresses {
		if !localPart.MatchString(s) || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") || strings.Contains(s, "..") || strings.ToLower(s) != s || (i > 0 && p.Addresses[i-1] >= s) {
			return false
		}
	}
	return true
}
func (p *deliveryPolicy) accepts(local string) bool {
	if p.Mode == "all" {
		return true
	}
	if !localPart.MatchString(local) {
		return false
	}
	_, ok := slices.BinarySearch(p.Addresses, strings.ToLower(local))
	return ok
}
func loadDelivery() (*deliveryPolicy, error) {
	raw, err := os.ReadFile(deliveryFile)
	if os.IsNotExist(err) {
		return &deliveryPolicy{"all", []string{}, "initial"}, nil
	}
	if err != nil {
		return nil, err
	}
	var p deliveryPolicy
	if json.Unmarshal(raw, &p) != nil || !p.valid() {
		return nil, errors.New("invalid delivery policy")
	}
	return &p, nil
}

// The app lock serializes verified changes. SMTP only reads published snapshots.
func (a *app) saveDelivery(w http.ResponseWriter, p *deliveryPolicy) {
	if p.Revision != a.delivery.Load().Revision {
		http.Error(w, "Delivery settings changed", 409)
		return
	}
	next := *p
	next.Revision = random()
	if publish(".", deliveryFile, true, func(out io.Writer) error { return json.NewEncoder(out).Encode(next) }) != nil {
		http.Error(w, "Delivery settings unavailable", 503)
		return
	}
	a.delivery.Store(&next)
	respond(w, &next)
}
