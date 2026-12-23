//go:build !windows

package connect

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestMain also plays the phone of TestFrozenProcess: a process of its own, so it can really be stopped (SIGSTOP)
// the way Android freezes an App in the background, kernel sockets still filling up meanwhile.
func TestMain(m *testing.M) {
	if dir := os.Getenv("CONNECT_FREEZE_CHILD"); dir != "" {
		freezeChild(dir, os.Getenv("CONNECT_FREEZE_HOST"))
		return
	}
	os.Exit(m.Run())
}

// freezeChild opens a stream and keeps it (a WebView's pooled connection), says "up", and after each line on stdin
// (sent right after it is thawed) reports how long the old stream took to end and a new one took to get an answer.
func freezeChild(dir, host string) {
	t0 := time.Now()
	logf := func(f string, a ...any) {
		fmt.Fprintf(os.Stderr, "phone %6.2fs "+f+"\n", append([]any{time.Since(t0).Seconds()}, a...)...)
	}
	c, err := Start(Config{Dir: dir, Logf: logf})
	if err != nil {
		panic(err)
	}
	ctx := context.Background()
	echo := func(limit time.Duration) (io.ReadCloser, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		if err := c.Ready(ctx); err != nil {
			return nil, err
		}
		s, err := c.Dial(ctx, host)
		if err != nil {
			return nil, err
		}
		s.SetDeadline(time.Now().Add(limit))
		if _, err = s.Write([]byte("ping")); err == nil {
			_, err = io.ReadFull(s, make([]byte, 4))
		}
		if err != nil {
			s.Close()
			return nil, err
		}
		s.SetDeadline(time.Time{})
		return s, nil
	}
	old, err := echo(20 * time.Second)
	if err != nil {
		panic(err)
	}
	fmt.Println("up")
	bufio.NewReader(os.Stdin).ReadString('\n')
	thawed := time.Now()
	ended := make(chan time.Duration, 1)
	go func() { io.Copy(io.Discard, old); ended <- time.Since(thawed) }()
	// As the page does: a try hanging for 10 s is given up, and the next one starts
	var fresh time.Duration
	for {
		s, err := echo(10 * time.Second)
		if err == nil {
			fresh = time.Since(thawed)
			s.Close()
			break
		}
		logf("a new stream: %v", err)
	}
	select {
	case d := <-ended:
		fmt.Printf("old=%d fresh=%d\n", d.Milliseconds(), fresh.Milliseconds())
	case <-time.After(8 * time.Second):
		fmt.Printf("old=-1 fresh=%d\n", fresh.Milliseconds())
	}
}

// A phone's App frozen in the background for longer than the other side keeps a session: on waking, what it had open
// must end and a new stream must get through at once, not after the timers of a session only this side believes in.
func TestFrozenProcess(t *testing.T) {
	if testing.Short() {
		t.Skip("freezes a process for 38 s")
	}
	old, fresh := freeze(t, goneAfter+5*time.Second)
	if old < 0 || old > 1500 {
		t.Errorf("the connection opened before the freeze took %d ms to end", old)
	}
	if fresh > 5000 {
		t.Errorf("a new stream took %d ms", fresh)
	}
}

// A short freeze leaves the session alive on both sides: it is kept, and what was open on it goes on.
func TestBrieflyFrozenProcessKeepsSession(t *testing.T) {
	if testing.Short() {
		t.Skip("freezes a process for 10 s")
	}
	old, fresh := freeze(t, 10*time.Second)
	if old != -1 {
		t.Errorf("the connection opened before the freeze ended after %d ms", old)
	}
	if fresh > 4000 {
		t.Errorf("a new stream took %d ms", fresh)
	}
}

// Woken in the middle of making a session: the attempt is started over at once, and its caller gets the session.
func TestWokenWhileDialing(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
	phone := start(t, login(t, srv.URL, "phone", KindApp), false)
	got := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	t0 := time.Now()
	go func() { got <- phone.Reach(ctx, host.Identity().Device) }()
	waitFor(t, "a session being made", func() bool {
		phone.mu.Lock()
		defer phone.mu.Unlock()
		return len(phone.toDevice) == 1
	})
	phone.woke(time.Minute)
	if err := <-got; err != nil {
		t.Fatal(err)
	}
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("took %v", d)
	}
}

// On waking, the page's connections come all at once with the beat: none may be handed the session being ended.
func TestWakeRace(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
	phone := start(t, login(t, srv.URL, "phone", KindApp), false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for range 20 {
		if err := phone.Reach(ctx, host.Identity().Device); err != nil {
			t.Fatal(err)
		}
		phone.wakeMu.Lock()
		phone.lastBeat = phone.lastBeat.Add(-time.Minute)
		phone.wakeMu.Unlock()
		t0 := time.Now()
		got := make(chan error, 8)
		for range cap(got) {
			go func() { got <- phone.Reach(ctx, host.Identity().Device) }()
		}
		for range cap(got) {
			if err := <-got; err != nil {
				t.Fatal(err)
			}
		}
		if d := time.Since(t0); d > 2*time.Second {
			t.Fatalf("took %v", d)
		}
		time.Sleep(100 * time.Millisecond) // the control plane limits how fast a device may talk
	}
}

// freeze stops a phone's process for d and returns how many ms after waking the stream opened before it ended (-1:
// still open 8 s later) and a new one got its answer.
func freeze(t *testing.T, d time.Duration) (old, fresh int) {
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
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "CONNECT_FREEZE_CHILD="+login(t, srv.URL, "phone", KindApp),
		"CONNECT_FREEZE_HOST="+host.Identity().Device)
	cmd.Stderr = os.Stderr
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	r := bufio.NewReader(out)
	if l, err := r.ReadString('\n'); strings.TrimSpace(l) != "up" {
		t.Fatalf("the phone didn't come up: %q %v", l, err)
	}
	time.Sleep(3 * time.Second)
	if err := cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	time.Sleep(d)
	io.WriteString(in, "\n")
	if err := cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	l, err := r.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	t.Log(strings.TrimSpace(l))
	if _, err := fmt.Sscanf(l, "old=%d fresh=%d", &old, &fresh); err != nil {
		t.Fatalf("%q: %v", l, err)
	}
	return old, fresh
}
