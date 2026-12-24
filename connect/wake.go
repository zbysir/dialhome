package connect

import (
	"context"
	"errors"
	"time"
)

// Noticing that this process didn't run for a while: Android froze the App in the background, a laptop slept.
//
// Nothing here can tell from the connections themselves. Their timers stood still (or ran on a clock that stops in
// deep sleep), and the kernel kept receiving meanwhile: on waking, the packets queued in the sockets are read at once
// and look like the other side answering right now. So a session the other device gave up minutes ago passed for a
// live one: what was opened on it hung until some timer fired (13 s in TestFrozenProcess, about 30 s on a phone).
// A beat that comes late is the one sure sign.
const (
	beatEvery = 2 * time.Second
	// wakeGap: a beat this late means we didn't run. Well above what a busy machine delays a goroutine by.
	wakeGap = 6 * time.Second
	// goneAfter: nothing heard from us for this long, and the other side's ICE agent has failed for good.
	goneAfter = disconnected + failedICE
	// staleDrain: how long after waking what the sockets had queued may still be coming in.
	staleDrain = 500 * time.Millisecond
	// upWait: how long a new session waits for a control-plane connection that has just gone away to be back.
	upWait = 6 * time.Second
)

func (c *Client) beat() {
	t := time.NewTicker(beatEvery)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			c.checkWake()
		case <-c.ctx.Done():
			return
		}
	}
}

// checkWake runs on every beat, and before a session is used: on waking, a caller may well come before the beat.
// Whoever comes second waits for the first to finish: going on would mean using a session about to be ended.
func (c *Client) checkWake() {
	c.wakeMu.Lock()
	defer c.wakeMu.Unlock()
	// The wall clock: the monotonic one stands still while an Android phone or a Linux machine is in deep sleep
	now := time.Now().Round(0)
	gap := now.Sub(c.lastBeat)
	c.lastBeat = now
	if gap >= wakeGap {
		c.woke(gap)
	}
}

func (c *Client) woke(gap time.Duration) {
	c.cfg.Logf("connect: didn't run for %v", gap.Round(time.Second))
	c.resetPaces()
	if gap < goneAfter {
		c.probeWS()
		c.doubtSessions()
		return
	}
	// Sessions the other side has given up: end them now, so that whatever hangs on their streams (a WebView's pooled
	// connections) sees them close and dials again. The control plane's connection is replaced rather than probed: a
	// probe takes any frame queued during the sleep for an answer, and a new session's offer would be lost on it.
	var gone []*session
	c.mu.Lock()
	for _, s := range c.sessions {
		s.mu.Lock()
		up := s.qc != nil
		s.mu.Unlock()
		if !up {
			continue // still being made: establish starts over (wokeCh)
		}
		gone = append(gone, s)
		delete(c.sessions, s.id)
		if c.toDevice[s.peer] == s {
			delete(c.toDevice, s.peer)
		}
	}
	c.setConnected(false)
	close(c.wokeCh)
	c.wokeCh = make(chan struct{})
	c.mu.Unlock()
	select {
	case c.reconnectCh <- struct{}{}:
	default:
	}
	for _, s := range gone {
		go s.close()
	}
}

// doubtSessions: something happened that may have cut the sessions (a short sleep, another network). Only what comes
// in from now on counts as a sign of life (quiet).
func (c *Client) doubtSessions() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.toDevice {
		s.mu.Lock()
		s.doubt = time.Now().Add(staleDrain)
		s.mu.Unlock()
	}
}

// setConnected: call with c.mu held.
func (c *Client) setConnected(up bool) {
	if up == c.connected {
		return
	}
	c.connected = up
	if up {
		close(c.upCh)
		close(c.newWS)
		c.newWS = make(chan struct{})
		// Without it no session could be made: one that is waited for needn't wait any longer
		for _, p := range c.paces {
			p.next = time.Time{}
		}
	} else {
		c.upCh = make(chan struct{})
		c.downAt = time.Now()
	}
}

// waitUp waits for the control plane when its connection was lost only just now (waking up, switching networks):
// signalling goes through it. One that has been away for longer fails right away, so the caller tries another route.
func (c *Client) waitUp() error {
	c.mu.Lock()
	up, ch, away := c.connected, c.upCh, time.Since(c.downAt)
	c.mu.Unlock()
	if up {
		return nil
	}
	if away < upWait {
		ctx, cancel := context.WithTimeout(c.ctx, upWait-away)
		defer cancel()
		select {
		case <-ch:
			return nil
		case <-ctx.Done():
		}
	}
	return errors.New("not connected to the Connect server")
}

// untilWoken is ctx, ended also when this process wakes from a long sleep.
func (c *Client) untilWoken(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	c.mu.Lock()
	woke := c.wokeCh
	c.mu.Unlock()
	go func() {
		select {
		case <-woke:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}
