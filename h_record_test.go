package soar

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// A network that drops TXT queries silently: the tunnel comes up over AAAA.
func TestH_DroppedTXTMovesToAAAA(t *testing.T) {
	srv, pub := startServer(t)
	origin := startOrigin(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, client, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			end, err := skipName(buf[:n], hdrLen)
			if err != nil || binary.BigEndian.Uint16(buf[end:]) == typeTXT {
				continue
			}
			msg := append([]byte(nil), buf[:n]...)
			go func() {
				up, err := net.Dial("udp", srv)
				if err != nil {
					return
				}
				defer up.Close()
				up.Write(msg)
				up.SetReadDeadline(time.Now().Add(3 * time.Second))
				answer := make([]byte, 4096)
				if n, err := up.Read(answer); err == nil {
					pc.WriteTo(answer[:n], client)
				}
			}()
		}
	}()
	c, err := NewClient(Config{Zone: testZone, ServerKey: pub, Resolvers: []string{pc.LocalAddr().String()}, TCP: "off"})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := c.DialContext(ctx, "tcp", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	conn.Write([]byte("5000\n"))
	if _, err := io.ReadFull(conn, make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
}
