package connect

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// dialAgainAfter: a dial to the control plane normally takes well under a second, TLS included.
	dialAgainAfter = 2 * time.Second
	// maxDials at once. Not reached by the ticks alone (each dial gives up after its own 15 s), only by a burst of again.
	maxDials = 10
	// dialFor: how long to keep starting new ones before reporting that the control plane can't be reached.
	dialFor = 30 * time.Second
)

// dialWS connects to the control plane. A dial that shows nothing after dialAgainAfter isn't waited for: another one
// starts beside it, and the first to get through wins. The packets of a phone's first dial after its screen comes on
// can be lost while the mobile network is still waking up, and that one dial then sat there for its whole 15 s
// timeout, with every request failing meanwhile, though a new one gets through at once. Beside it rather than instead
// of it, so a network that is just slow still gets there.
//
// New ones keep starting for as long as this runs: with only the first four, a network that came back after the fourth
// waited for all of them to time out (up to 9 s, measured in the iOS App). again (may be nil) starts one right away:
// the network changed, or the App is in front again.
func dialWS(ctx context.Context, d *websocket.Dialer, url string, again <-chan struct{}) (*websocket.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel() // ends the dials still under way
	type result struct {
		ws  *websocket.Conn
		err error
	}
	got := make(chan result)
	under := 0 // dials under way
	dial := func() {
		if under == maxDials {
			return
		}
		under++
		one := *d
		if one.NetDialContext == nil {
			// A resolver of its own: lookups of one name through the same resolver are merged, so the new dial would
			// wait for the very lookup the first one hangs on
			one.NetDialContext = (&net.Dialer{Resolver: &net.Resolver{}}).DialContext
		}
		go func() {
			ws, _, err := one.DialContext(ctx, url, nil)
			select {
			case got <- result{ws, err}:
			case <-ctx.Done(): // another one won, or nobody wants it any more
				if ws != nil {
					ws.Close()
				}
			}
		}()
	}
	dial()
	t := time.NewTicker(dialAgainAfter)
	defer t.Stop()
	end := time.After(dialFor)
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-end:
			return nil, errors.New("control plane: no answer")
		case <-again:
			t.Reset(dialAgainAfter)
			dial()
		case <-t.C:
			dial()
		case r := <-got:
			if r.err == nil {
				return r.ws, nil
			}
			if under--; under == 0 {
				return nil, r.err
			}
		}
	}
}
