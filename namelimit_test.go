package soar

import (
	"context"
	"crypto/rand"
	"io"
	"testing"
	"time"
)

// A network that drops names a few characters shorter than SafeQName (hiddify-app#2798: Iran
// passes 100, and for most zone lengths SafeQName 101 makes every full data query 101): short
// queries (hellos, polls) get through, so the session comes up, but every full data packet was
// lost for good, and no upload ever arrived. The path must learn the shorter length.
func TestNameLengthLearnedBelowSafeQName(t *testing.T) {
	for _, tc := range []struct {
		name     string
		resolver func(t *testing.T, srv string) string
	}{
		{"servfail-97", func(t *testing.T, srv string) string { return nameLimiter(t, srv, 97) }},
		{"silent-97", func(t *testing.T, srv string) string { return meteredResolver(t, srv, 97, 1000, 0) }},
		{"silent-99", func(t *testing.T, srv string) string { return meteredResolver(t, srv, 99, 1000, 0) }},
		{"silent-90", func(t *testing.T, srv string) string { return meteredResolver(t, srv, 90, 1000, 0) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, pub := startServer(t)
			origin := startOrigin(t)
			c, err := NewClient(Config{Zone: testZone, ServerKey: pub, Resolvers: []string{tc.resolver(t, srv)}})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			conn, err := c.DialContext(context.Background(), "tcp", origin)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(30 * time.Second))
			up := make([]byte, 4<<10)
			rand.Read(up)
			go func() {
				conn.Write([]byte("echo\n"))
				conn.Write(up)
			}()
			got := make([]byte, len(up))
			if _, err := io.ReadFull(conn, got); err != nil {
				t.Fatalf("upload through a name-limited resolver: %v", err)
			}
			c.mu.Lock()
			nameLen := c.paths[0].nameLen
			c.mu.Unlock()
			if nameLen >= 101 {
				t.Fatalf("path still at %d-char names", nameLen)
			}
		})
	}
}

// Polls keep being answered between the lost full packets; they must not hide the pattern. A
// length once carried is never given up, whatever is lost at it later.
func TestNameFailedRules(t *testing.T) {
	p := &path{nameLen: 101, safeLen: 101}
	p.nameAnswered(44, 101)
	for range nameCutAfter {
		p.nameFailed(101, 101)
		p.nameAnswered(44, 101)
	}
	if p.safeLen != 100 || p.nameLen != 100 {
		t.Fatalf("after %d lost 101-char queries between answered polls: safe %d, cap %d, want 100", nameCutAfter, p.safeLen, p.nameLen)
	}

	// A shorter packet lost by chance at the end of the run must not set the length: the cut
	// goes just below the longest name that failed.
	p = &path{nameLen: 101, safeLen: 101}
	p.nameAnswered(44, 101)
	for range nameCutAfter - 1 {
		p.nameFailed(101, 101)
	}
	p.nameFailed(75, 101)
	if p.safeLen != 100 || p.nameLen != 100 {
		t.Fatalf("after a 75-char query lost behind 101-char ones: safe %d, cap %d, want 100", p.safeLen, p.nameLen)
	}

	p = &path{nameLen: 101, safeLen: 101}
	p.nameAnswered(101, 101)
	for range 10 * nameCutAfter {
		p.nameFailed(101, 101)
	}
	if p.safeLen != 101 {
		t.Fatalf("a length that was carried dropped to %d on loss alone", p.safeLen)
	}

	p = &path{nameLen: 101, safeLen: 101}
	for range 10 * nameCutAfter {
		p.nameFailed(101, 101) // nothing answered yet: a dead path, not a name limit
	}
	if p.safeLen != 101 {
		t.Fatalf("a path that never answered dropped to %d", p.safeLen)
	}

	// Slow answers: the long queries time out and cut the length, then come back late. The
	// late answers prove the length passes, so it is restored, but never above SafeQName.
	p = &path{nameLen: 101, safeLen: 101}
	p.nameAnswered(44, 101)
	for range nameCutAfter {
		p.nameFailed(101, 101)
	}
	if p.safeLen != 100 {
		t.Fatalf("setup: safe %d, want 100", p.safeLen)
	}
	p.nameAnswered(101, 101)
	if p.safeLen != 101 || p.nameLen != 101 {
		t.Fatalf("after a late 101-char answer: safe %d, cap %d, want 101", p.safeLen, p.nameLen)
	}
	p.nameAnswered(253, 101) // a promoted probe: the fallback stays at SafeQName
	if p.safeLen != 101 {
		t.Fatalf("a probe answer raised the safe length to %d", p.safeLen)
	}
}
