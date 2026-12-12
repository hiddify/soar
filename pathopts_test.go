package soar

import (
	"testing"
	"time"
)

// A pool on this machine answers SERVFAIL while it has no resolver yet, so its first hellos fail;
// under TCP "auto" that used to add a TCP path to the pool, which then dropped every in-flight
// query each time its listener closed the connection (hiddify-app#2798). UDPOnly keeps it UDP.
func TestUDPOnlyGetsNoTCPSibling(t *testing.T) {
	pool := "127.0.0.1:9"
	c := gapClient(t, Config{Resolvers: []string{pool, "127.0.0.2:9"},
		UDPOnly: func(r string) bool { return r == pool }})
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, p := range c.paths {
		p.outN = 5 // failed repeatedly without answering
	}
	c.addTCPSiblingsLocked()
	tcp := map[string]int{}
	for _, p := range c.paths {
		if p.tcp != nil {
			tcp[p.addr.String()]++
		}
	}
	if tcp[pool] != 0 {
		t.Fatalf("the UDP-only resolver got a TCP path")
	}
	if tcp["127.0.0.2:9"] != 1 {
		t.Fatalf("the other resolver got %d TCP paths, want 1", tcp["127.0.0.2:9"])
	}
}

// Under TCP "only" too the UDP-only resolver keeps its UDP path and gets no TCP one; the others
// are TCP only.
func TestUDPOnlyUnderTCPOnly(t *testing.T) {
	pool := "127.0.0.1:9"
	c := gapClient(t, Config{Resolvers: []string{pool, "127.0.0.2:9"}, TCP: "only",
		UDPOnly: func(r string) bool { return r == pool }})
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.paths) != 2 {
		t.Fatalf("%d paths, want 2", len(c.paths))
	}
	for _, p := range c.paths {
		if want := p.addr.String() != pool; (p.tcp != nil) != want {
			t.Fatalf("%s: TCP path %v, want %v", p.addr, p.tcp != nil, want)
		}
	}
}

// One address in front of many resolvers gets its own window; the others keep MaxPathWindow.
func TestPathWindow(t *testing.T) {
	pool := "127.0.0.1:9"
	c := gapClient(t, Config{Resolvers: []string{pool, "127.0.0.2:9"}, MaxInflight: 200,
		PathWindow: func(r string) int {
			if r == pool {
				return 500
			}
			return 0
		}})
	c.mu.Lock()
	defer c.mu.Unlock()
	got := map[string]int{}
	for _, p := range c.paths {
		got[p.addr.String()] = p.maxWin
		for range 1000 {
			p.onSuccess(time.Now(), time.Millisecond, p.maxWin)
		}
		if p.cwnd > float64(p.maxWin) {
			t.Fatalf("%s: window %v above its cap %d", p.addr, p.cwnd, p.maxWin)
		}
	}
	if got[pool] != 200 || got["127.0.0.2:9"] != 32 {
		t.Fatalf("caps %v, want the pool at MaxInflight 200 and the other at 32", got)
	}
}

// A REFUSED moves a path to AAAA only while it has never carried a TXT answer: once it has, the
// REFUSED is a rate limit (or one resolver of a pool), and moving every query to AAAA for good
// shrank each answer for the rest of the session (hiddify-app#2798).
func TestRefusedMovesToAAAAOnlyBeforeATXTAnswer(t *testing.T) {
	c := gapClient(t, Config{Resolvers: []string{"127.0.0.1:9", "127.0.0.2:9"}})
	c.mu.Lock()
	defer c.mu.Unlock()
	fresh, carried := c.paths[0], c.paths[1]
	carried.txtOK = true
	for _, p := range []*path{fresh, carried} {
		p.inflight++
		c.failLocked(&pendingQuery{p: p, hello: true}, time.Now(), true)
	}
	if fresh.qtype != typeAAAA {
		t.Fatalf("a path refused before any TXT answer stayed on qtype %d", fresh.qtype)
	}
	if carried.qtype != typeTXT {
		t.Fatalf("a path that carried TXT answers moved to qtype %d on one REFUSED", carried.qtype)
	}
}
