package connect

import (
	"context"
	"io"
	"net"
	"testing"
	"time"
)

// A page whose engine keeps to the connections it has, as WebKit on the iPhone does (measured in the Simulator,
// 2026-12-24: after the path died it held on to its two, and the first new one came about 30 s later). It goes on
// sending on them and opens no other until they end. A check that only runs when a stream is opened never looks then.
func TestPathDiesNothingNewOpened(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the dead session to be given up")
	}
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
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
	phone := start(t, login(t, srv.URL, "phone", KindApp), false)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	dial := func() net.Conn {
		c, err := phone.Dial(ctx, host.Identity().Device)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, make([]byte, 4)); err != nil {
			t.Fatal(err)
		}
		return c
	}
	// The page: two connections, one it talks on every second
	ws, requests := dial(), dial()
	go func() {
		for range time.Tick(time.Second) {
			if _, err := ws.Write([]byte("ping")); err != nil {
				return
			}
		}
	}()
	ended := make(chan struct{}, 2)
	for _, c := range []net.Conn{ws, requests} {
		go func() { io.Copy(io.Discard, c); ended <- struct{}{} }()
	}
	time.Sleep(3 * time.Second)
	select {
	case <-ended:
		t.Fatal("a connection ended before anything happened")
	default:
	}

	// The computer's sockets go, and nothing tells the phone
	host.mu.Lock()
	for _, s := range host.sessions {
		s.mu.Lock()
		a := s.agent
		s.mu.Unlock()
		go a.Close()
	}
	host.mu.Unlock()
	t0 := time.Now()
	<-ended
	first := time.Since(t0)
	dial().Close()
	took := time.Since(t0)
	t.Logf("RESULT the page's connections ended after %.1f s, a new one was answered after %.1f s", first.Seconds(), took.Seconds())
	if took > 10*time.Second {
		t.Fatalf("the page was stuck for %.1f s", took.Seconds())
	}
}
