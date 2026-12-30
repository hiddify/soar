package soar

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"testing"
	"time"
)

// Losses of any kind do not take the long names from a path that carries them; a run of long ones
// without an answer does, and they are tried again later.
func TestH_LongNames(t *testing.T) {
	now := time.Now()
	p := &path{nameLen: 253, safeLen: 101}
	for range 10 {
		for range longNameCut - 1 {
			p.longNameFailed(253, now)
			p.longNameFailed(44, now)
		}
		p.nameAnswered(253, 101) // late, for instance
	}
	if p.nameLen != 253 {
		t.Fatalf("scattered losses cut the names to %d", p.nameLen)
	}
	for range longNameCut {
		p.longNameFailed(253, now)
		p.nameAnswered(44, 101) // short names pass
	}
	if p.nameLen != 101 {
		t.Fatalf("names of %d go on after a run of losses", p.nameLen)
	}
	if n := p.nextProbe(now, 253, p.nameLen); n != 0 {
		t.Fatalf("names of %d probed again at once", n)
	}
	now = now.Add(longNameRetest + time.Second)
	if n := p.nextProbe(now, 253, p.nameLen); n != 253 {
		t.Fatalf("names of %d probed after the wait, want 253", n)
	}
	p.probeFailed(253)
	searchName(t, p, now, 101) // nothing longer than 101 passes any more
	if p.nextProbe(now.Add(longNameRetest+time.Second), 253, p.nameLen) != 0 || p.nextProbe(now.Add(2*longNameRetest+time.Second), 253, p.nameLen) != 253 {
		t.Fatal("the wait does not double")
	}
}

// searchName answers the probes of p as a line does that passes names of limit characters, until p
// probes no more, and returns how many there were.
func searchName(t *testing.T, p *path, now time.Time, limit int) (probes int) {
	t.Helper()
	for n := p.nextProbe(now, 253, p.nameLen); n > 0; n = p.nextProbe(now, 253, p.nameLen) {
		if probes++; probes > 20 {
			t.Fatalf("a line that passes %d characters is still searched after %d probes: %d pass, %d do not", limit, probes, p.nameLen, p.nameCeil)
		}
		if n <= limit {
			p.nameAnswered(n, 101)
			p.probePassed(n)
		} else {
			p.probeFailed(n)
		}
		if p.nameLen == 253 {
			break
		}
	}
	return probes
}

// A path finds the longest name its line passes, not only whether the longest there may be does.
func TestH_NameSearch(t *testing.T) {
	for _, limit := range []int{101, 105, 110, 128, 139, 160, 177, 200, 245, 252, 253} {
		p := &path{nameLen: 101, safeLen: 101, nameOK: 101}
		now := time.Now()
		probes := searchName(t, p, now, limit)
		t.Logf("%d characters pass: found %d with %d probes", limit, p.nameLen, probes)
		if p.nameLen > limit || p.nameLen < limit-nameStep {
			t.Fatalf("%d characters pass, the path uses %d", limit, p.nameLen)
		}
		if limit == 253 {
			continue
		}
		// what was found stays, and one probe of the longest looks for a change once in a while
		found := p.nameLen
		now = now.Add(longNameRetest + time.Second)
		if n := p.nextProbe(now, 253, p.nameLen); n != 253 {
			t.Fatalf("after the wait names of %d are probed, want 253", n)
		}
		p.probeFailed(253)
		if n := p.nextProbe(now, 253, p.nameLen); n != 0 || p.nameLen != found {
			t.Fatalf("a lost probe starts the search again: %d is probed, %d used", n, p.nameLen)
		}
		now = now.Add(2*longNameRetest + time.Second)
		if n := p.nextProbe(now, 253, p.nameLen); n != 253 {
			t.Fatalf("names of %d are probed, want 253", n)
		}
		p.probePassed(253)
		if p.nameLen != 253 {
			t.Fatalf("the longest passes now, the path uses %d", p.nameLen)
		}
	}
}

// Where not even the safe length passes, no longer one is looked for until the path found its own.
func TestH_NameSearchWaitsForTheSafeLength(t *testing.T) {
	p := &path{nameLen: 101, safeLen: 101}
	now := time.Now()
	p.nameAnswered(69, 101) // the hello
	for range 2 {
		if n := p.nextProbe(now, 253, 101); n != 253 {
			t.Fatalf("names of %d are probed first, want 253", n)
		}
		p.probeFailed(253)
	}
	if n := p.nextProbe(now, 253, 101); n != 0 {
		t.Fatalf("names of %d are probed before one of 101 passed", n)
	}
	for p.nameLen > 90 { // a line that passes 90
		p.nameFailed(p.nameLen, p.nameLen)
	}
	p.nameAnswered(90, 101)
	if n := p.nextProbe(now, 253, p.nameLen); n != (90+253)/2 {
		t.Fatalf("names of %d are probed once the path found its length, want %d", n, (90+253)/2)
	}
}

// A run of losses takes the long names from a path, and it finds back to the length it knew with a few
// probes, or to a shorter one when the line passes less now.
func TestH_NameSearchAfterACut(t *testing.T) {
	for limit, most := range map[int]int{160: 4, 120: 10} {
		p := &path{nameLen: 101, safeLen: 101, nameOK: 101}
		now := time.Now()
		searchName(t, p, now, 160)
		if p.nameLen != 158 {
			t.Fatalf("setup: the path uses %d", p.nameLen)
		}
		for range longNameCut {
			p.longNameFailed(158, now)
		}
		if p.nameLen != 101 || p.nextProbe(now, 253, p.nameLen) != 0 {
			t.Fatalf("after the cut the path uses %d, or probes at once", p.nameLen)
		}
		probes := searchName(t, p, now.Add(longNameRetest+time.Second), limit)
		t.Logf("%d characters pass after the cut: found %d with %d probes", limit, p.nameLen, probes)
		if p.nameLen > limit || p.nameLen < limit-nameStep || probes > most {
			t.Fatalf("%d characters pass after the cut, the path uses %d after %d probes", limit, p.nameLen, probes)
		}
	}
}

// Through a resolver that passes names of 160 characters an upload uses them. It went on with 101, which
// carry less than half of it.
func TestH_UploadUsesTheLongestNameThatPasses(t *testing.T) {
	srv, pub := startServer(t)
	origin := startOrigin(t)
	c, err := NewClient(Config{Zone: testZone, ServerKey: pub, MaxPathWindow: 8,
		Resolvers: []string{meteredResolver(t, srv, 160, 1000, 20*time.Millisecond)}})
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
	up := make([]byte, 60<<10)
	rand.Read(up)
	go func() {
		conn.Write([]byte("echo\n"))
		conn.Write(up)
	}()
	got := make([]byte, len(up))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, up) {
		t.Fatal("the upload came back changed")
	}
	c.mu.Lock()
	nameLen := c.paths[0].nameLen
	c.mu.Unlock()
	t.Logf("names of %d characters", nameLen)
	if nameLen > 160 || nameLen < 160-nameStep {
		t.Fatalf("the path uses names of %d characters where 160 pass", nameLen)
	}
}
