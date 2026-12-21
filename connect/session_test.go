package connect

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestIsFakeIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"198.18.0.1", true},
		{"198.18.2.189", true},
		{"198.19.255.254", true},
		{"198.17.255.254", false},
		{"198.20.0.1", false},
		{"10.49.68.171", false},
		{"100.64.0.1", false},
		{"2409:8962:e8f:127b::1", false},
	}
	for _, tc := range cases {
		if got := isFakeIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isFakeIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

// 同一台设备重试发来新的 offer 时，host 上还没建好连接的旧 incoming 会话要立刻关掉，不能挂满 30s 占着 TURN 配额。
func TestNewOfferClosesPendingIncomingSession(t *testing.T) {
	g := newFakeGoogle(t)
	srv := newServer(t, g)
	host := start(t, login(t, srv.URL, "mac", KindHost), true)
	console := start(t, login(t, srv.URL, "phone", KindApp), false)
	hostID := host.Identity().Device
	waitFor(t, "host online", func() bool {
		for _, d := range console.Devices() {
			if d.ID == hostID && d.Online {
				return true
			}
		}
		return false
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 发第一个不会完成 ICE 的 offer
	var ans1 answer
	if err := console.Request(ctx, hostID, kindOffer, offer{SID: "sid-old", Ufrag: "u1", Pwd: "p1"}, &ans1); err != nil {
		t.Fatalf("first offer: %v", err)
	}
	waitFor(t, "old session present", func() bool {
		host.mu.Lock()
		defer host.mu.Unlock()
		return host.sessions["sid-old"] != nil
	})

	// 同一设备发第二个 offer，旧的未就绪会话应立刻被关闭移除
	var ans2 answer
	if err := console.Request(ctx, hostID, kindOffer, offer{SID: "sid-new", Ufrag: "u2", Pwd: "p2"}, &ans2); err != nil {
		t.Fatalf("second offer: %v", err)
	}
	waitFor(t, "old pending session closed", func() bool {
		host.mu.Lock()
		defer host.mu.Unlock()
		return host.sessions["sid-old"] == nil && host.sessions["sid-new"] != nil
	})
}
