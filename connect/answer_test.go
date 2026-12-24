package connect

import (
	"context"
	"io"
	"testing"
	"time"
)

// The path goes away without a word seconds before a stream is opened: the session still counts as heard from. What
// is opened on it must end within seconds, and the next stream get through on a new session, not hang until ICE fails.
func TestPathDiesUnnoticed(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out answerWait")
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
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	echo := func() error {
		s, err := phone.Dial(ctx, host.Identity().Device)
		if err != nil {
			return err
		}
		defer s.Close()
		if _, err := s.Write([]byte("ping")); err != nil {
			return err
		}
		_, err = io.ReadFull(s, make([]byte, 4))
		return err
	}
	if err := echo(); err != nil {
		t.Fatal(err)
	}
	// A session that answers is left alone
	kept := phone.toDevice[host.Identity().Device]
	time.Sleep(answerWait + time.Second)
	if err := echo(); err != nil || phone.toDevice[host.Identity().Device] != kept {
		t.Fatalf("a live session was given up (%v)", err)
	}
	// The host's sockets go, and nothing tells the phone
	host.mu.Lock()
	for _, s := range host.sessions {
		s.mu.Lock()
		a := s.agent
		s.mu.Unlock()
		go a.Close()
	}
	host.mu.Unlock()
	time.Sleep(200 * time.Millisecond)
	t0 := time.Now()
	if err := echo(); err == nil {
		t.Fatal("the dead session answered")
	}
	ended := time.Since(t0)
	if err := echo(); err != nil {
		t.Fatal(err)
	}
	t.Logf("what hung ended after %v, a new stream got its answer after %v", ended, time.Since(t0))
	if d := time.Since(t0); d > answerWait+4*time.Second {
		t.Fatalf("took %v", d)
	}
}
