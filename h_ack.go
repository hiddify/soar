package soar

import "slices"

// maxToAck is how many ranges of downstream packets may wait to be acknowledged. A packet takes
// maxAckRanges of them at most; the rest go with the next ones.
const maxToAck = 4 * maxAckRanges

// ackRanges returns the downstream packets the next upstream packet acknowledges, in at most room
// bytes, the latest ones first. Caller holds s.mu.
//
// A query without stream data acknowledges everything that waits: it has the room, and the server
// hears of it whichever query is lost. While stream data waits, each acknowledgement goes out with two
// queries, and once more when one of them is lost. A name of 101 characters, the longest that passes in
// Iran, has some 27 bytes for all frames under a zone of 34, and with several resolvers the packets to
// acknowledge are a dozen ranges or more: repeated in every query until one was answered, they were
// three quarters of the upload, stream data a tenth, and most queries carried none while TLS hellos
// waited. A download next to it stopped the upload altogether.
func (s *session) ackRanges(room int) rangeSet {
	rs := s.toAck
	if s.streamsWait() {
		rs = rs.minus(s.acksOut.twice)
	}
	rs = rs[max(len(rs)-maxAckRanges, 0):]
	for len(rs) > 0 && ackLen(rs) > room {
		rs = rs[1:]
	}
	return slices.Clone(rs)
}

// streamsWait reports whether a stream has something to send. Caller holds s.mu.
func (s *session) streamsWait() bool {
	for _, st := range s.streams {
		if st.wantsSend() {
			return true
		}
	}
	return false
}

// ackCount is the downstream packets that the queries on their way acknowledge: those that at least one
// of them does, and those that two do. It follows the queries as they go out, are answered and are lost:
// looking through all of them for every packet is too slow on a fast line.
type ackCount struct{ once, twice rangeSet }

// sent counts a query that acknowledges rs.
func (a *ackCount) sent(rs rangeSet) {
	for _, r := range rs.minus(rs.minus(a.once)) { // those another one does too
		a.twice.add(r.lo, r.hi)
	}
	for _, r := range rs {
		a.once.add(r.lo, r.hi)
	}
}

// lost takes back a lost query that acknowledged rs. Where three or more did it now counts one, so
// these go out once more than they have to.
func (a *ackCount) lost(rs rangeSet) {
	a.once = a.once.minus(rs.minus(a.twice))
	a.twice = a.twice.minus(rs)
}

// delivered forgets what the server has heard of.
func (a *ackCount) delivered(rs rangeSet) {
	a.once, a.twice = a.once.minus(rs), a.twice.minus(rs)
}

// minus returns what is in s and not in o. It may share the spans of s.
func (s rangeSet) minus(o rangeSet) (left rangeSet) {
	if len(o) == 0 {
		return s
	}
	i := 0
	for _, r := range s {
		for i < len(o) && o[i].hi <= r.lo {
			i++
		}
		for j := i; j < len(o) && o[j].lo < r.hi; j++ {
			if r.lo < o[j].lo {
				left = append(left, span{r.lo, o[j].lo})
			}
			r.lo = min(o[j].hi, r.hi)
		}
		if r.lo < r.hi {
			left = append(left, r)
		}
	}
	return left
}
