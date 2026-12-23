package connect

import (
	"context"
	"io"
	"net"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// silentFirst forwards to srv, except that the first n connections get no answer: what a phone's dial meets when its
// packets are lost.
func silentFirst(t *testing.T, srv *httptest.Server, n int32) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	u, _ := url.Parse(srv.URL)
	var seen atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if seen.Add(1) <= n {
				t.Cleanup(func() { c.Close() })
				continue
			}
			go func() {
				defer c.Close()
				up, err := net.Dial("tcp", u.Host)
				if err != nil {
					return
				}
				defer up.Close()
				go io.Copy(up, c)
				io.Copy(c, up)
			}()
		}
	}()
	return "http://" + ln.Addr().String(), &seen
}

func TestDialHangsOnce(t *testing.T) {
	srv := newServer(t, newFakeGoogle(t))
	addr, _ := silentFirst(t, srv, 1)
	t0 := time.Now()
	ws, err := dialWS(context.Background(), &websocket.Dialer{HandshakeTimeout: 15 * time.Second}, wsURL(addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.Close()
	if d := time.Since(t0); d > dialAgainAfter+time.Second {
		t.Fatalf("connected after %v: waited for the dial that hung", d)
	}
}

// The network is gone for longer than a few dials: one that starts after it is back gets through, without waiting for
// those before it to time out.
func TestDialKeepsTrying(t *testing.T) {
	srv := newServer(t, newFakeGoogle(t))
	addr, _ := silentFirst(t, srv, 5)
	t0 := time.Now()
	ws, err := dialWS(context.Background(), &websocket.Dialer{HandshakeTimeout: 15 * time.Second}, wsURL(addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.Close()
	if d := time.Since(t0); d > 5*dialAgainAfter+time.Second {
		t.Fatalf("connected after %v", d)
	}
}

// The App is in front again while a dial hangs: the next one doesn't wait for the tick.
func TestDialAgainAtOnce(t *testing.T) {
	srv := newServer(t, newFakeGoogle(t))
	addr, _ := silentFirst(t, srv, 1)
	again := make(chan struct{}, 1)
	time.AfterFunc(300*time.Millisecond, func() { again <- struct{}{} })
	t0 := time.Now()
	ws, err := dialWS(context.Background(), &websocket.Dialer{HandshakeTimeout: 15 * time.Second}, wsURL(addr), again)
	if err != nil {
		t.Fatal(err)
	}
	ws.Close()
	if d := time.Since(t0); d > dialAgainAfter-500*time.Millisecond {
		t.Fatalf("connected after %v", d)
	}
}

func TestDialOnlyOnceWhenFine(t *testing.T) {
	srv := newServer(t, newFakeGoogle(t))
	addr, seen := silentFirst(t, srv, 0)
	ws, err := dialWS(context.Background(), &websocket.Dialer{HandshakeTimeout: 15 * time.Second}, wsURL(addr), nil)
	if err != nil {
		t.Fatal(err)
	}
	ws.Close()
	if n := seen.Load(); n != 1 {
		t.Fatalf("%d connections made, want 1", n)
	}
}

// Nothing listening: the error comes back at once, for the caller's own pause between tries
func TestDialRefused(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	t0 := time.Now()
	_, err := dialWS(context.Background(), &websocket.Dialer{HandshakeTimeout: 15 * time.Second}, wsURL("http://"+addr), nil)
	if err == nil || !strings.Contains(err.Error(), "refused") || time.Since(t0) > time.Second {
		t.Fatalf("err %v after %v", err, time.Since(t0))
	}
}
