package soar

import (
	"cmp"
	"slices"
)

// shortShare is how many data packets it takes until one starts with the shortest small send.
const shortShare = 3

// shortestFirst puts the small send with the least waiting in front, begun or not, for every
// shortShare-th data packet; small is in the order of sendOrder. Caller holds s.mu.
//
// Under load something begun always waits, and a new connection with little to send, as Telegram's,
// stood behind it for up to half a minute. It does not get every packet: a TLS hello would never end
// while shorter sends keep coming, and one of them opens the DNS server all apps wait for. All that
// waits counts here, not only the message a stream is at (see left): there is always another lookup.
func (s *session) shortestFirst(small []*stream) {
	if s.shortTurn++; s.shortTurn < shortShare || len(small) == 0 {
		return
	}
	s.shortTurn = 0
	short := slices.MinFunc(small, func(a, b *stream) int {
		return cmp.Or(a.sendable()-b.sendable(), int(b.id)-int(a.id)) // the newest of equals
	})
	i := slices.Index(small, short)
	copy(small[1:i+1], small[:i])
	small[0] = short
}

const (
	// shortMessage is the longest write that still goes ahead of the transfers when many of them wait in
	// one stream, and shortBacklog how much may wait there.
	shortMessage = 512
	shortBacklog = 4 * smallSend
	// maxEnds is how many writes of a stream are told apart; the last ones count as one beyond that.
	maxEnds = 256
)

// short reports whether the stream goes ahead of the transfers: what waits in it is a request, a TLS hello
// or a row of short messages. Caller holds s.mu.
func (st *stream) short() bool {
	all := st.sendable()
	return all <= smallSend || all <= shortBacklog && st.left() <= shortMessage
}

// left is how much is still to be sent of the first of the app's writes that waits, or of all that waits
// where the end of that write is not known. Caller holds s.mu.
//
// Judged by all that waits, a stream with many short messages came after every TLS hello. The connection
// to a DNS server inside the tunnel is such a stream: with the lookups of a phone's apps in it, 3 KB, it
// stood still for 7 seconds while the first apps answered sent their hellos, and the other lookups ran
// out of time.
func (st *stream) left() int {
	if len(st.spending) == 0 {
		return 0
	}
	for _, end := range st.ends {
		if end <= st.spending[0].lo {
			continue
		}
		n := 0
		for _, r := range st.spending {
			if hi := min(r.hi, end, st.smax); r.lo < hi {
				n += int(hi - r.lo)
			}
		}
		return n
	}
	return st.sendable()
}

// wrote notes that one of the app's writes ends here. Caller holds s.mu.
func (st *stream) wrote() {
	for len(st.ends) > 0 && st.ends[0] <= st.sbase {
		st.ends = st.ends[1:]
	}
	if len(st.ends) == maxEnds {
		st.ends = st.ends[:maxEnds-1]
	}
	st.ends = append(st.ends, st.send())
}
