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
	// nameStep is how closely the longest name that passes is looked for, in characters.
	nameStep = 8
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

// nextProbe is the name length to probe now, 0 for none. The longest comes first, as most networks pass
// any name. Where two probes of a length are lost, the path looks half way between it and the longest
// name that passes, until it knows that to within nameStep: a query with a name of 160 characters
// carries more than twice what one of 101 does, and a client that knew only 101 and 253 never found
// out. It looks only once a name of full characters came back, the length of a full query now: where not
// even that passes, the path has to find a shorter one first (nameFailed). Then the longest is tried
// again once in a while; a path that lost its long names (longNameFailed) goes on below the length it
// knows not to pass.
func (p *path) nextProbe(now time.Time, longest, full int) int {
	searching := p.nameCeil-p.nameLen > nameStep
	if p.probeFails >= 2 || p.nameCeil > 0 && !searching {
		if p.longBlocked.IsZero() {
			p.longBackoff = min(max(2*p.longBackoff, longNameRetest), longNameRetestMax)
			p.longBlocked = now.Add(p.longBackoff)
		}
		if now.Before(p.longBlocked) {
			return 0
		}
		p.longBlocked, p.probeFails = time.Time{}, 1
		if searching {
			p.probeFails = 0
		}
	}
	switch {
	case !searching:
		return longest
	case p.nameOK < full:
		return 0
	}
	return (p.nameLen + p.nameCeil) / 2
}

// probeFailed records a lost probe of a name of n characters.
func (p *path) probeFailed(n int) {
	if p.probeFails++; p.probeFails >= 2 && (p.nameCeil == 0 || n < p.nameCeil) {
		p.nameCeil, p.probeFails = n, 0 // on, half way down
	}
}

// probePassed records that a name of n characters passes.
func (p *path) probePassed(n int) {
	p.nameLen, p.probeFails = max(p.nameLen, n), 0
	if n >= p.nameCeil {
		p.nameCeil = 0
	}
}
