package soar

import (
	"context"
	"crypto/ed25519"
	crand "crypto/rand"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"slices"
	"testing"
	"time"
)

// longZone is as long as the zones tunnel providers give their users, and iranBudget the room for frames
// in a query name of 101 characters under it.
const (
	longZone   = "abcdefgh1234.so.tunnel-example.com"
	iranBudget = 27
)

// owes makes s owe the server n acknowledgements, each a range of its own: every other packet was an
// empty answer to a poll, which is not acknowledged.
func owes(s *session, n int) {
	for i := range n {
		s.recvd.add(uint64(2*i), uint64(2*i+2))
		s.toAck.add(uint64(2*i), uint64(2*i+1))
	}
}

func acknowledges(p *sentPkt, pn uint64) bool { return p != nil && p.ack.contains(pn) }

// A TLS hello goes out at once, although the client owes the server many acknowledgements, and those go
// with it. They took every packet whole, one after the other, and the hello had to wait.
func TestH_AcksLeaveRoomForStreamData(t *testing.T) {
	s := orderSession(t, 4)
	hello := writeTo(t, s, 500)
	s.ctrlQ = nil
	owes(s, maxAckRanges)
	now := time.Now()
	told := make(map[uint64]int) // how many queries acknowledged a packet
	packets, ackBytes := 0, 0
	for hello.wantsSend() {
		if packets++; packets > 40 {
			t.Fatalf("after %d packets %d of 500 bytes are still not sent", packets, hello.sendable())
		}
		_, _, _, pkt := s.build([]byte{0}, iranBudget, now, 0)
		if len(pkt.ack) > 0 {
			ackBytes += ackLen(pkt.ack)
		}
		for i := range maxAckRanges {
			if acknowledges(pkt, uint64(2*i)) {
				told[uint64(2*i)]++
			}
		}
	}
	t.Logf("%d packets, %d bytes of acknowledgements", packets, ackBytes)
	for i := range maxAckRanges {
		if n := told[uint64(2*i)]; n != 2 {
			t.Fatalf("packet %d was acknowledged by %d queries on their way, want 2: %v", 2*i, n, told)
		}
	}
}

// With nothing else to send every query acknowledges all it can: the server hears of it whichever is lost.
func TestH_PollsAcknowledgeEverything(t *testing.T) {
	s := orderSession(t, 4)
	owes(s, 5)
	for i := range 4 {
		_, _, _, pkt := s.build([]byte{0}, iranBudget, time.Now(), 0)
		if pkt == nil || !slices.Equal(pkt.ack, s.toAck) {
			t.Fatalf("poll %d acknowledges %v, want all of %v", i, pkt, s.toAck)
		}
	}
}

// An acknowledgement whose queries are lost goes out again; one that another query delivered does not.
func TestH_LostAcknowledgementGoesOutAgain(t *testing.T) {
	s := orderSession(t, 4)
	writeTo(t, s, 4000)
	s.ctrlQ = nil
	owes(s, 1)
	next := func() *sentPkt {
		_, _, _, pkt := s.build([]byte{0}, iranBudget, time.Now(), 0)
		return pkt
	}
	first, second, third := next(), next(), next()
	if !acknowledges(first, 0) || !acknowledges(second, 0) || acknowledges(third, 0) {
		t.Fatalf("acknowledged by %v, %v and %v, want the first two", first.ack, second.ack, third.ack)
	}
	s.declareLost(first.pn)
	again := next()
	if !acknowledges(again, 0) || acknowledges(next(), 0) {
		t.Fatal("the acknowledgement of a lost query does not go out once more")
	}
	s.acked(s.sent[again.pn])
	if len(s.toAck) != 0 {
		t.Fatalf("still to acknowledge: %v", s.toAck)
	}
	s.declareLost(second.pn) // lost after the server heard of it
	if len(s.toAck) != 0 || acknowledges(next(), 0) {
		t.Fatalf("a delivered acknowledgement came back with a lost packet: %v", s.toAck)
	}
}

// More acknowledgements than one packet takes go out in turn, the latest first.
func TestH_AcknowledgementsThatDoNotFitFollow(t *testing.T) {
	s := orderSession(t, 4)
	writeTo(t, s, 4000)
	s.ctrlQ = nil
	owes(s, 2*maxAckRanges)
	told := make(map[uint64]bool)
	for range 12 {
		_, _, _, pkt := s.build([]byte{0}, iranBudget, time.Now(), 0)
		for i := range 2 * maxAckRanges {
			if acknowledges(pkt, uint64(2*i)) {
				told[uint64(2*i)] = true
			}
		}
	}
	if len(told) != 2*maxAckRanges {
		t.Fatalf("%d of %d packets acknowledged", len(told), 2*maxAckRanges)
	}
}

// The count of the acknowledgements on their way never says more than there are, or one would be held
// back that nobody carries, and nothing stays in it when no query is on its way.
func TestH_AckCountFollowsTheQueries(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	s := orderSession(t, 4)
	st := writeTo(t, s, 400)
	s.ctrlQ = nil
	now := time.Now()
	carried := func(pn uint64) (n int) {
		for _, p := range s.sent {
			if p.ack.contains(pn) {
				n++
			}
		}
		return n
	}
	var next uint64
	held := 0
	for step := range 20000 {
		switch k := r.IntN(10); {
		case k < 4: // an answer, sometimes after those of later packets, sometimes without data
			for pn := next + r.Uint64N(6); pn > 0; pn-- {
				if !s.recvd.contains(pn) {
					s.recvd.add(pn, pn+1)
					if r.IntN(4) > 0 {
						s.toAck.add(pn, pn+1)
					}
					next = max(next, pn)
					break
				}
			}
		case k < 7:
			if !st.wantsSend() && r.IntN(5) == 0 { // more to send, after a while without
				st.sbuf = append(st.sbuf, make([]byte, 400)...)
				st.smax = st.send()
				st.spending.add(st.send()-400, st.send())
			}
			s.build([]byte{0}, iranBudget+r.IntN(60), now, 0)
		default:
			if pns := slices.Sorted(maps.Keys(s.sent)); len(pns) > 0 {
				if pn := pns[r.IntN(len(pns))]; r.IntN(3) == 0 {
					s.declareLost(pn)
				} else {
					s.acked(s.sent[pn])
				}
			}
		}
		if len(s.acksOut.twice) > 0 {
			held++
		}
		for _, q := range s.acksOut.twice {
			for pn := q.lo; pn < q.hi; pn++ {
				if n := carried(pn); n < 2 {
					t.Fatalf("step %d: %d queries acknowledge packet %d, counted as two", step, n, pn)
				}
			}
		}
	}
	if held < 5000 {
		t.Fatalf("acknowledgements on their way twice in %d steps of 20000 only", held)
	}
	for pn := range s.sent {
		s.declareLost(pn)
	}
	if len(s.acksOut.once)+len(s.acksOut.twice) != 0 {
		t.Fatalf("no query is on its way, still counted: %v", s.acksOut)
	}
}

// An upload goes on while something downloads, over resolvers that pass names of 101 characters only
// and answer at different speeds. It stood still.
func TestH_UploadBesideADownload(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 8 s")
	}
	pub, priv, _ := ed25519.GenerateKey(crand.Reader)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	serveCtx, stop := context.WithCancel(context.Background())
	defer stop()
	go Serve(serveCtx, pc, ServerConfig{Zone: longZone, PrivateKey: priv, Dial: loopbackDial})
	srv := pc.LocalAddr().String()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				kind := make([]byte, 1)
				if _, err := io.ReadFull(conn, kind); err != nil {
					return
				}
				if kind[0] == 'u' {
					io.Copy(io.Discard, conn)
					return
				}
				for buf := make([]byte, 16<<10); ; {
					if _, err := conn.Write(buf); err != nil {
						return
					}
				}
			}()
		}
	}()
	c, err := NewClient(Config{Zone: longZone, ServerKey: pub, Resolvers: []string{
		meteredResolver(t, srv, 101, 60, 60*time.Millisecond),
		meteredResolver(t, srv, 101, 60, 90*time.Millisecond),
		meteredResolver(t, srv, 101, 40, 150*time.Millisecond),
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	open := func(kind string) *Conn {
		conn, err := c.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.Write([]byte(kind))
		return conn.(*Conn)
	}
	down := open("d")
	defer down.Close()
	go io.Copy(io.Discard, down)
	up := open("u")
	defer up.Close()
	go up.Write(make([]byte, 60<<10))
	<-ctx.Done()
	s := up.st.s
	s.mu.Lock()
	sent := up.st.sbase
	s.mu.Unlock()
	t.Logf("%d bytes uploaded in 8 s beside the download", sent)
	if sent < 5000 {
		t.Fatalf("%d bytes uploaded in 8 s beside a download, want 5000", sent)
	}
}

func TestH_IranBudget(t *testing.T) {
	z, err := parseZone(longZone)
	if err != nil {
		t.Fatal(err)
	}
	if room := z.maxPayload(101) - 4 - tagLen - 1; room != iranBudget {
		t.Fatalf("a name of 101 characters has room for %d bytes of frames", room)
	}
}
