package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/nbd-wtf/go-nostr/nip44"
	"github.com/nbd-wtf/go-nostr/nip59"
)

const alertFile = "nostr.json"

type alertSettings struct {
	Enabled   bool     `json:"enabled"`
	Recipient string   `json:"recipient"`
	Relays    []string `json:"relays"`
	Revision  string   `json:"revision"`
}

// Only the on-disk representation contains the dedicated signing secret.
type alertConfig struct {
	alertSettings
	Secret string
	ctx    context.Context
	cancel context.CancelFunc
}

func (s *alertSettings) recipientKey() string {
	if !strings.HasPrefix(s.Recipient, "npub1") || len(s.Recipient) != 63 {
		return ""
	}
	_, v, _ := nip19.Decode(s.Recipient)
	key, _ := v.(string)
	return key
}

func (s *alertSettings) valid() bool {
	if s == nil || s.Revision == "" || len(s.Relays) > 5 {
		return false
	}
	if !s.Enabled && s.Recipient == "" && len(s.Relays) == 0 {
		return true
	}
	if !nostr.IsValidPublicKey(s.recipientKey()) || len(s.Relays) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, raw := range s.Relays {
		u, err := url.Parse(raw)
		if err != nil || len(raw) > 512 || u.Scheme != "wss" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || seen[raw] {
			return false
		}
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !publicIP(ip) {
			return false
		}
		seen[raw] = true
	}
	return true
}

func (a *app) installAlerts(c *alertConfig) {
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if old := a.alerts.Swap(c); old != nil {
		old.cancel()
	}
}

func (a *app) startAlerts() {
	c := &alertConfig{alertSettings: alertSettings{Revision: "initial", Relays: []string{}}}
	raw, err := os.ReadFile(alertFile)
	if !os.IsNotExist(err) {
		c = &alertConfig{}
		if err != nil || json.Unmarshal(raw, c) != nil || !c.valid() || len(c.Secret) != 64 {
			log.Print("Nostr settings unavailable; notifications disabled")
			return
		}
		if _, err := nostr.GetPublicKey(c.Secret); err != nil {
			log.Print("Invalid Nostr sender")
			return
		}
	}
	a.installAlerts(c)
	a.jobs = make(chan alertJob, 64)
	go a.runAlerts()
}

func (a *app) readAlerts(w http.ResponseWriter) {
	c := a.alerts.Load()
	if c == nil {
		http.Error(w, "Notifications unavailable", 503)
		return
	}
	sender := ""
	if c.Secret != "" {
		pk, _ := nostr.GetPublicKey(c.Secret)
		sender, _ = nip19.EncodePublicKey(pk)
	}
	respond(w, struct {
		alertSettings
		Sender string `json:"sender"`
	}{c.alertSettings, sender})
}

func (a *app) saveAlerts(w http.ResponseWriter, s *alertSettings) {
	old := a.alerts.Load()
	if old == nil || old.Revision != s.Revision {
		http.Error(w, "Notifications changed", 409)
		return
	}
	c := &alertConfig{alertSettings: *s, Secret: old.Secret}
	if c.Secret == "" {
		if !s.Enabled {
			a.readAlerts(w)
			return
		}
		c.Secret = nostr.GeneratePrivateKey()
	}
	c.Revision = random()
	if c.Secret == "" || publish(".", alertFile, true, func(out io.Writer) error { return json.NewEncoder(out).Encode(c) }) != nil {
		http.Error(w, "Cannot save notifications", 503)
		return
	}
	a.installAlerts(c)
	a.readAlerts(w)
}

// SMTP passes only the receipt instant, after durable publication.
type alertJob struct {
	config *alertConfig
	at     time.Time
}

func (a *app) notify(at time.Time) {
	if c := a.alerts.Load(); c != nil && c.Enabled {
		select {
		case a.jobs <- alertJob{c, at}:
		default:
			log.Print("Nostr queue full")
		}
	}
}

func (j alertJob) wrap() (nostr.Event, error) {
	sk := j.config.Secret
	to := j.config.recipientKey()
	pk, err := nostr.GetPublicKey(sk)
	if err != nil {
		return nostr.Event{}, err
	}
	key, err := nip44.GenerateConversationKey(to, sk)
	if err != nil {
		return nostr.Event{}, err
	}
	rumor := nostr.Event{Kind: 14, CreatedAt: nostr.Timestamp(j.at.Unix()), PubKey: pk, Tags: nostr.Tags{{"p", to}}, Content: "New mail arrived at " + j.at.UTC().Format(time.RFC3339Nano)}
	rumor.ID = rumor.GetID()
	return nip59.GiftWrap(rumor, to, func(msg string) (string, error) { return nip44.Encrypt(msg, key) }, func(e *nostr.Event) error { return e.Sign(sk) }, nil)
}

func (a *app) runAlerts() {
	for j := range a.jobs {
		if j.config != a.alerts.Load() {
			continue
		}
		event, err := j.wrap()
		if err != nil {
			log.Print("Nostr encryption failed")
			continue
		}
		var wg sync.WaitGroup
		for _, relay := range j.config.Relays {
			wg.Go(func() {
				ctx, cancel := context.WithTimeout(j.config.ctx, 8*time.Second)
				defer cancel()
				if j.config == a.alerts.Load() && !sendAlert(ctx, relay, event, relayClient) && j.config.ctx.Err() == nil {
					log.Print("Nostr relay did not confirm delivery")
				}
			})
		}
		wg.Wait()
	}
}

// Special-purpose ranges that IsGlobalUnicast and IsPrivate still accept:
// shared, benchmark, documentation and reserved space, plus IPv6 forms that
// embed an IPv4 destination (IPv4-compatible, NAT64, Teredo, 6to4).
var reserved = func() []netip.Prefix {
	var list []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
		"192.88.99.0/24", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
		"::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64",
		"2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "5f00::/16", "fec0::/10",
	} {
		list = append(list, netip.MustParsePrefix(s))
	}
	return list
}()

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range reserved {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// Check the actual dial target after DNS resolution. Never follow redirects.
var relayClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	Transport: &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if publicIP(ip) {
				conn, err := new(net.Dialer).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if err == nil {
					return conn, nil
				}
			}
		}
		return nil, errors.New("relay unavailable")
	}},
}

func sendAlert(ctx context.Context, relay string, event nostr.Event, client *http.Client) bool {
	conn, _, err := websocket.Dial(ctx, relay, &websocket.DialOptions{HTTPClient: client})
	if err != nil {
		return false
	}
	defer conn.CloseNow()
	data, err := json.Marshal([]any{"EVENT", event})
	if err != nil || ctx.Err() != nil || conn.Write(ctx, websocket.MessageText, data) != nil {
		return false
	}
	for {
		_, data, err = conn.Read(ctx)
		if err != nil {
			return false
		}
		var msg []any
		if json.Unmarshal(data, &msg) == nil && len(msg) >= 3 && msg[0] == "OK" && msg[1] == event.ID {
			return msg[2] == true
		}
	}
}
