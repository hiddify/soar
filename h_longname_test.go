package soar

import (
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
	if p.mayProbeName(now) {
		t.Fatal("probed again at once")
	}
	now = now.Add(longNameRetest + time.Second)
	if !p.mayProbeName(now) {
		t.Fatal("not probed again")
	}
	p.probeFails++ // it fails: twice as long
	if p.mayProbeName(now) || p.mayProbeName(now.Add(longNameRetest+time.Second)) || !p.mayProbeName(now.Add(2*longNameRetest+time.Second)) {
		t.Fatal("the wait does not double")
	}
}
