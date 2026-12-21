package connect

import (
	"context"
	"io"
	"testing"
	"time"
)

// A live session left idle longer than heard's 5 s window is still reused: the ICE keepalives keep it fresh.
func TestIdleSessionReused(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
	console := start(t, login(t, srv.URL, "laptop", KindConsole), false)
	hostID := host.Identity().Device
	waitFor(t, "host online", func() bool {
		for _, d := range console.Devices() {
			if d.ID == hostID && d.Online {
				return true
			}
		}
		return false
	})
	go func() {
		ln := host.Listener()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := console.Reach(ctx, hostID); err != nil {
		t.Fatal(err)
	}
	console.mu.Lock()
	first := console.toDevice[hostID]
	console.mu.Unlock()
	time.Sleep(9 * time.Second)
	start := time.Now()
	if err := console.Reach(ctx, hostID); err != nil {
		t.Fatal(err)
	}
	console.mu.Lock()
	second := console.toDevice[hostID]
	console.mu.Unlock()
	if first != second {
		t.Fatalf("an idle live session was re-made (took %v)", time.Since(start))
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("reusing took %v", d)
	}
}
