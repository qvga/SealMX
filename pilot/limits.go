package main

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

type capped struct {
	net.Listener
	mu    sync.Mutex
	peers map[string]int
}
type client struct {
	net.Conn
	once sync.Once
	done func()
}

// One IPv6 subscriber usually controls a whole /64, so per-address limits
// would let it open unlimited connections or rate-limit buckets.
func peerKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ""
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	network, _ := addr.Prefix(64)
	return network.String()
}

func (c *client) Close() error { e := c.Conn.Close(); c.once.Do(c.done); return e }
func (l *capped) Accept() (net.Conn, error) {
	for {
		c, e := l.Listener.Accept()
		if e != nil {
			return nil, e
		}
		ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if key := peerKey(ip); key != "" {
			ip = key
		}
		l.mu.Lock()
		if l.peers[ip] >= 4 {
			l.mu.Unlock()
			c.Close()
			continue
		}
		l.peers[ip]++
		l.mu.Unlock()
		timer := time.AfterFunc(5*time.Minute, func() { c.Close() })
		return &client{Conn: c, done: func() {
			timer.Stop()
			l.mu.Lock()
			defer l.mu.Unlock()
			l.peers[ip]--
			if l.peers[ip] == 0 {
				delete(l.peers, ip)
			}
		}}, nil
	}
}

var count int
var usage int64

func scanQuota() {
	entries, err := os.ReadDir("mail")
	if err != nil {
		log.Fatal(err)
	}
	for _, entry := range entries {
		st, err := entry.Info()
		if err != nil {
			log.Fatal(err)
		}
		count++
		usage += st.Size()
	}
}

type budget struct {
	until time.Time
	tries int
}

func (a *app) admit(r *http.Request, now time.Time) bool {
	// Caddy appends the connected client's address to the forwarding chain.
	chain := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	ip := peerKey(strings.TrimSpace(chain[len(chain)-1]))
	if ip == "" {
		ip = "local"
	}
	for k, b := range a.limits {
		if now.After(b.until) {
			delete(a.limits, k)
		}
	}
	b := a.limits[ip]
	if b.tries >= 12 || b.tries == 0 && len(a.limits) >= 2048 {
		return false
	}
	if b.tries == 0 {
		b.until = now.Add(time.Minute)
	}
	b.tries++
	a.limits[ip] = b
	var oldest string
	var expiry time.Time
	pending := 0
	for k, f := range a.flows {
		if f.phase == "login" {
			pending++
			if oldest == "" || f.expires.Before(expiry) {
				oldest = k
				expiry = f.expires
			}
		}
	}
	if pending >= 128 {
		delete(a.flows, oldest)
	}
	return true
}
