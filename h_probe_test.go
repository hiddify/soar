package soar

import (
	"net"
	"testing"
	"time"
)

func TestH_Probe(t *testing.T) {
	addr, pub := startServer(t)
	probe, err := NewProbe("t.example.com", pub)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	for _, aaaa := range []bool{false, true} {
		query := probe.Query(aaaa)
		if _, err := conn.Write(query); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4096)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		if err := probe.Check(query, buf[:n]); err != nil {
			t.Fatalf("aaaa=%v: %v", aaaa, err)
		}
		// what a resolver that hijacks the zone sends: an empty answer, or one of its own
		q, err := parseQuery(query, probe.z)
		if err != nil {
			t.Fatal(err)
		}
		for name, answer := range map[string][]byte{
			"empty":  appendAnswer(nil, q, rcodeOK, nil),
			"forged": appendAnswer(nil, q, rcodeOK, make([]byte, helloReplyLen)),
		} {
			if probe.Check(query, answer) == nil {
				t.Fatalf("aaaa=%v: %s answer passed", aaaa, name)
			}
		}
	}
}
