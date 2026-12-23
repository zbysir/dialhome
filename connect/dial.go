package connect

import (
	"context"
	"net"
	"time"

	"github.com/gorilla/websocket"
)

const (
	// dialAgainAfter: a dial to the control plane normally takes well under a second, TLS included.
	dialAgainAfter = 2 * time.Second
	maxDials       = 4
)

// dialWS connects to the control plane. A dial that shows nothing after dialAgainAfter isn't waited for: another one
// starts beside it, and the first to get through wins. The packets of a phone's first dial after its screen comes on
// can be lost while the mobile network is still waking up, and that one dial then sat there for its whole 15 s
// timeout, with every request failing meanwhile, though a new one gets through at once. Beside it rather than instead
// of it, so a network that is just slow still gets there.
func dialWS(ctx context.Context, d *websocket.Dialer, url string) (*websocket.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		ws  *websocket.Conn
		err error
	}
	got := make(chan result, maxDials)
	dial := func() {
		one := *d
		if one.NetDialContext == nil {
			// A resolver of its own: lookups of one name through the same resolver are merged, so the new dial would
			// wait for the very lookup the first one hangs on
			one.NetDialContext = (&net.Dialer{Resolver: &net.Resolver{}}).DialContext
		}
		ws, _, err := one.DialContext(ctx, url, nil)
		got <- result{ws, err}
	}
	started, failed := 1, 0
	go dial()
	t := time.NewTicker(dialAgainAfter)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if started < maxDials {
				started++
				go dial()
			}
		case r := <-got:
			if r.err != nil {
				if failed++; failed < started {
					continue
				}
				return nil, r.err
			}
			go func(left int) { // others that got through as well
				for ; left > 0; left-- {
					if r := <-got; r.ws != nil {
						r.ws.Close()
					}
				}
			}(started - failed - 1)
			return r.ws, nil
		}
	}
}
