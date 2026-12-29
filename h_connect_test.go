package soar

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

// Connect opens the session without a Dial, and the first Dial uses it. It ends with its context when
// no resolver answers.
func TestH_Connect(t *testing.T) {
	addr, pub := startServer(t)
	c, err := NewClient(Config{Zone: testZone, ServerKey: pub, Resolvers: []string{addr}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.Established() {
		t.Fatal("no session after Connect")
	}
	session := c.sess
	fetch(t, c, startOrigin(t), 10)
	if c.sess != session {
		t.Fatal("the first Dial opened another session")
	}

	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	silent, err := NewClient(Config{Zone: testZone, ServerKey: other, Resolvers: []string{"127.0.0.1:1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	short, cancelShort := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancelShort()
	if err := silent.Connect(short); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Connect without an answer: %v", err)
	}
}
