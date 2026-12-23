package connect

import (
	"net"
	"testing"
	"time"

	"github.com/pion/turn/v4"
)

// An allocation whose owner is gone without giving it back stops counting soon; one in use stays, whichever way its
// packets go.
func TestTURNTakesBackIdleAllocations(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := pc.LocalAddr().String()
	pc.Close()
	ts, err := StartTURN(TURNConfig{Listen: addr, PublicIP: net.ParseIP("127.0.0.1"), Secret: []byte("s"), Realm: "t",
		allowPrivate: true, idle: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer ts.Close()
	allocate := func() (net.PacketConn, net.PacketConn) {
		t.Helper()
		user, pass, err := turn.GenerateLongTermTURNRESTCredentials("s", "acct:dev", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		c, err := turn.NewClient(&turn.ClientConfig{STUNServerAddr: addr, TURNServerAddr: addr, Conn: conn, Username: user, Password: pass, Realm: "t"})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.Listen(); err != nil {
			t.Fatal(err)
		}
		relay, err := c.Allocate()
		if err != nil {
			t.Fatal(err)
		}
		return conn, relay
	}
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	killed, _ := allocate()
	killed.Close() // no refresh to zero: the process died
	outConn, out := allocate()
	defer outConn.Close()
	inConn, in := allocate()
	defer inConn.Close()
	if _, err := in.WriteTo([]byte("hi"), peer.LocalAddr()); err != nil { // lets the peer in
		t.Fatal(err)
	}
	if n := ts.AllocationCount(); n != 3 {
		t.Fatalf("%d allocations, want 3", n)
	}
	for range 15 {
		out.WriteTo([]byte("x"), peer.LocalAddr())
		peer.WriteTo([]byte("y"), in.LocalAddr())
		time.Sleep(200 * time.Millisecond)
	}
	if n := ts.AllocationCount(); n != 2 {
		t.Fatalf("%d allocations after 3 s, want the 2 in use", n)
	}
}
