package soar

import (
	"net"
	"time"
)

// A resolver may ask for one name several times: its retries, or, as Cloudflare's 1.1.1.1 does with
// most names, two queries at once. It takes one of the answers and drops the rest. Answered on its
// own, each copy got the next data of the session, and what the dropped answers carried was lost
// until a loss timer sent it again: transfers and handshakes stood still for seconds. So every copy
// of a query gets the answer of the first, whichever arrived first.

const (
	// maxReplies is how many answers a session keeps for copies still to come, for replyKept. Most
	// copies come within milliseconds.
	maxReplies = 256
	replyKept  = 3 * time.Second
	// maxCopies bounds the copies of one held query that are answered.
	maxCopies = 8
)

// sentReply is the answer a query got, before it was put in a DNS message.
type sentReply struct {
	upPN    uint64
	payload []byte
	at      time.Time
}

// queryCopy is another arrival of a query that is still held.
type queryCopy struct {
	q    *query
	addr net.Addr
}

// copyLocked handles a query whose packet arrived before: with the answer the first one got, or,
// while that is held, by noting it down to be answered along with it. done is false when neither
// applies any more. Caller holds ss.mu.
func (ss *srvSession) copyLocked(q *query, addr net.Addr, pn uint64, now time.Time) (out []sendItem, done bool) {
	for _, h := range ss.held {
		if h.upPN == pn {
			if len(h.copies) < maxCopies {
				h.copies = append(h.copies, queryCopy{q, addr})
			}
			return nil, true
		}
	}
	for i := range ss.replies {
		if r := &ss.replies[i]; r.payload != nil && r.upPN == pn && now.Sub(r.at) < replyKept {
			return replay(q, addr, r.payload), true
		}
	}
	return nil, false
}

// keepReplyLocked keeps the answer to hq and returns it for the copies that came while it was held.
// Caller holds ss.mu.
func (ss *srvSession) keepReplyLocked(hq *heldQuery, payload []byte, now time.Time) (out []sendItem) {
	r := sentReply{upPN: hq.upPN, payload: payload, at: now}
	if len(ss.replies) < maxReplies {
		ss.replies = append(ss.replies, r)
	} else {
		ss.replies[ss.nextReply] = r
		ss.nextReply = (ss.nextReply + 1) % maxReplies
	}
	for _, c := range hq.copies {
		out = append(out, replay(c.q, c.addr, payload)...)
	}
	hq.copies = nil
	return out
}

// replay puts an answer in a message for one copy of its query. A copy with less room than the
// first, or for another record type, gets none.
func replay(q *query, addr net.Addr, payload []byte) []sendItem {
	if len(payload) > capacity(q, q.edns) {
		return nil
	}
	return []sendItem{{msg: appendAnswer(make([]byte, 0, len(payload)+answerOverhead(q)+8), q, rcodeOK, payload), addr: addr, qsize: q.size}}
}
