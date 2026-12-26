package soar

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

// A resolver that sends every query on twice and takes the second answer: both copies must get the
// same one, or half of what the server sends is lost. With a pattern download, also through the
// polls the server holds.
func TestH_CopiesOfAQueryGetOneAnswer(t *testing.T) {
	srv, pub := startServer(t)
	origin := startOrigin(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	var mu sync.Mutex
	pairs, different := 0, 0
	go func() {
		buf := make([]byte, 4096)
		for {
			n, client, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			msg := bytes.Clone(buf[:n])
			go func() {
				up, err := net.Dial("udp", srv)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(msg)
				time.Sleep(2 * time.Millisecond)
				up.Write(msg)
				up.SetReadDeadline(time.Now().Add(3 * time.Second))
				var answers [2][]byte
				for i := range answers {
					b := make([]byte, 4096)
					n, err := up.Read(b)
					if err != nil {
						return
					}
					answers[i] = b[:n]
				}
				mu.Lock()
				pairs++
				if !bytes.Equal(answers[0], answers[1]) {
					different++
				}
				mu.Unlock()
				pc.WriteTo(answers[1], client)
			}()
		}
	}()
	c, err := NewClient(Config{Zone: testZone, ServerKey: pub, Resolvers: []string{pc.LocalAddr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialContext(context.Background(), "tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	const size = 100_000
	fmt.Fprintf(conn, "%d\n", size)
	if n, err := io.Copy(io.Discard, io.LimitReader(conn, size)); err != nil || n != size {
		t.Fatalf("%d bytes, %v", n, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if pairs < 50 || different > 0 {
		t.Fatalf("%d of %d queries sent twice got two answers", different, pairs)
	}
}
