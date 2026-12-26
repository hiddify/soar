package soar

import "time"

const (
	// longNameCut is how many names longer than the safe length must be lost, with none answered
	// among them, before the path goes back to the safe length.
	longNameCut = 8
	// longNameRetest is the first wait before the longest name is probed again; it doubles up to
	// longNameRetestMax while the probes fail.
	longNameRetest    = 30 * time.Second
	longNameRetestMax = 10 * time.Minute
)

// longNameFailed records a lost query with an n-character name on a path that may carry names longer
// than its safe length. Losses alone say little about the length: Cloudflare's 1.1.1.1 holds a
// quarter of the queries of a busy zone back for up to three seconds, whatever their names, and two
// of them in a row used to take the long names from the path for good, after which every upload
// needed three times the queries, of which more were held back. So only a run of long names of which
// none is answered, late answers included, ends them, and they are probed again later.
func (p *path) longNameFailed(n int, now time.Time) {
	if n <= p.safeLen || p.nameLen <= p.safeLen {
		return
	}
	if p.longFails++; p.longFails < longNameCut {
		return
	}
	p.nameLen, p.longFails, p.probeFails = p.safeLen, 0, 2
}

// mayProbeName reports whether the path may probe the longest name now: twice at first, and once in
// a while after that.
func (p *path) mayProbeName(now time.Time) bool {
	if p.probeFails < 2 {
		return true
	}
	if p.longBlocked.IsZero() {
		p.longBackoff = min(max(2*p.longBackoff, longNameRetest), longNameRetestMax)
		p.longBlocked = now.Add(p.longBackoff)
	}
	if now.Before(p.longBlocked) {
		return false
	}
	p.longBlocked, p.probeFails = time.Time{}, 1
	return true
}
