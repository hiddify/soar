package soar

import (
	"testing"
	"time"
)

// sentIn builds packets as a name of 101 characters carries, and returns how many it takes until st has
// sent all it has, or limit. each runs before every packet.
func sentIn(t *testing.T, s *session, st *stream, limit int, each func(packet int)) int {
	t.Helper()
	for n := range limit {
		if !st.wantsSend() {
			return n
		}
		if each != nil {
			each(n)
		}
		if _, _, _, pkt := s.build([]byte{0}, iranBudget, time.Now(), 0); len(pkt.streams) == 0 {
			t.Fatalf("packet %d carries no stream data", n)
		}
	}
	return limit
}

// A new connection with little to send, as Telegram's, goes out at once although TLS hellos of other
// apps have begun. It waited for all of them to end.
func TestH_ShortSendDoesNotWaitForLongOnesBegun(t *testing.T) {
	s := orderSession(t, 16)
	var hellos []*stream
	for range 4 {
		hello := writeTo(t, s, 1700)
		hello.spending.remove(0, 200)
		hellos = append(hellos, hello)
	}
	telegram := writeTo(t, s, 420)
	s.ctrlQ = nil
	packets := sentIn(t, s, telegram, 400, nil)
	t.Logf("420 bytes sent in %d packets", packets)
	if packets > 40 { // some twenty for itself
		t.Fatalf("420 bytes took %d packets beside four hellos", packets)
	}
	left := 0
	for _, hello := range hellos {
		left += hello.sendable()
	}
	if left == 4*1500 {
		t.Fatal("the hellos got nothing meanwhile")
	}
}

// A long hello ends although shorter sends keep coming as fast as the tunnel carries them. With the
// shortest first in every packet it never did.
func TestH_LongHelloEndsWhileShortSendsKeepComing(t *testing.T) {
	s := orderSession(t, 256)
	hello := writeTo(t, s, 1700)
	hello.spending.remove(0, 100)
	s.ctrlQ = nil
	packets := sentIn(t, s, hello, 1000, func(packet int) {
		if packet%10 == 0 {
			writeTo(t, s, 200)
			s.ctrlQ = nil
		}
	})
	t.Logf("1600 bytes sent in %d packets", packets)
	if packets == 1000 {
		t.Fatalf("after 1000 packets %d of 1600 bytes still wait", hello.sendable())
	}
}

// A packet with more to send than it holds is full to the last byte. It was one short: the header was
// counted for the length of all that waits, which takes a byte more to write.
func TestH_DataPacketsAreFull(t *testing.T) {
	s := orderSession(t, 4)
	writeTo(t, s, 3000)
	s.ctrlQ = nil
	for i := range 20 {
		if _, out, _, _ := s.build([]byte{0}, iranBudget, time.Now(), 0); len(out) != 1+iranBudget {
			t.Fatalf("packet %d has %d bytes, want %d", i, len(out)-1, iranBudget)
		}
	}
}

// write has the app write n bytes at once.
func write(t *testing.T, st *stream, n int) {
	t.Helper()
	if _, err := (&Conn{st: st}).Write(make([]byte, n)); err != nil {
		t.Fatal(err)
	}
}

// The lookups of all apps wait in one stream, the connection to the DNS server: they go out at once
// although TLS hellos have begun. All of them together were more than a hello, so they came after the last.
func TestH_LookupsDoNotWaitForHellos(t *testing.T) {
	s := orderSession(t, 32)
	dns := writeTo(t, s, 0)
	write(t, dns, 600) // its own hello, sent and acknowledged
	dns.spending = nil
	dns.onAcked(0, 600, false)
	for range 12 {
		hello := writeTo(t, s, 1700)
		hello.spending.remove(0, 200)
	}
	for range 25 {
		write(t, dns, 45)
		write(t, dns, 75)
	}
	telegram := writeTo(t, s, 420)
	s.ctrlQ = nil
	telegramSent := 0
	packets := sentIn(t, s, dns, 900, func(packet int) {
		if telegram.wantsSend() {
			telegramSent = packet + 1
		}
	})
	t.Logf("25 lookups, 3000 bytes, sent in %d packets, a messenger's 420 bytes in %d", packets, telegramSent)
	if packets > 280 { // some 140 for themselves, two of three packets
		t.Fatalf("25 lookups took %d packets beside twelve hellos", packets)
	}
	if telegramSent > 80 { // some twenty for itself, one of three packets
		t.Fatalf("420 bytes took %d packets beside the lookups", telegramSent)
	}
}

// What a stream has left is the rest of the write it is at, also of one that was lost in part. Writes too
// long for a message still make a transfer.
func TestH_LeftOfTheFirstWrite(t *testing.T) {
	s := orderSession(t, 4)
	st := writeTo(t, s, 0)
	for range 60 {
		write(t, st, 100)
	}
	if st.left() != 100 || !st.short() {
		t.Fatalf("%d bytes left, short %v, want 100 of 6000", st.left(), st.short())
	}
	st.spending.remove(0, 230) // sent
	if st.left() != 70 {
		t.Fatalf("%d bytes left of the third write, want 70", st.left())
	}
	st.onLost(110, 140, false)
	if st.left() != 30 {
		t.Fatalf("%d bytes left of the second write, want the 30 lost", st.left())
	}
	st.spending.remove(110, 140)
	st.onAcked(0, 230, false)
	write(t, st, 100)
	if len(st.ends) != 59 || st.left() != 70 {
		t.Fatalf("%d writes kept and %d bytes left, want 59 and 70", len(st.ends), st.left())
	}
	for range 2 * maxEnds {
		write(t, st, 1)
	}
	if len(st.ends) != maxEnds || st.ends[maxEnds-1] != st.send() {
		t.Fatalf("%d writes kept, the last ends at %d of %d", len(st.ends), st.ends[len(st.ends)-1], st.send())
	}
	upload := writeTo(t, s, 0)
	for range 4 {
		write(t, upload, 1400)
	}
	if upload.short() {
		t.Fatal("an upload in writes of 1400 bytes goes ahead of requests")
	}
}
