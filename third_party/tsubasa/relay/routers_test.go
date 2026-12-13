// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"reflect"
	"testing"
)

type tapRouter struct {
	name    string
	log     *[]string
	out     bool
	in      bool
	rewrite byte // inbound: what it writes over the packet's first byte, 0 for nothing
}

func (r *tapRouter) RouteOutbound(pkt []byte) bool {
	*r.log = append(*r.log, r.name+" out")
	return r.out
}

func (r *tapRouter) RouteInbound(pkt []byte) bool {
	*r.log = append(*r.log, r.name+" in "+string(pkt[:1]))
	if r.rewrite != 0 {
		pkt[0] = r.rewrite
	}
	return r.in
}

func TestRoutersAskInTurnOutAndInReverseIn(t *testing.T) {
	var log []string
	desk := &tapRouter{name: "desk", log: &log, out: true, in: true}
	apps := &tapRouter{name: "apps", log: &log, out: true, in: true, rewrite: 'r'} // undoes its rewrite inbound
	chain := Routers{desk, apps}
	if !chain.RouteOutbound([]byte("x")) {
		t.Fatal("both let it through, the chain did not")
	}
	// Inbound the one after undoes its rewrite before the one before reads it.
	if !chain.RouteInbound([]byte("x")) {
		t.Fatal("inbound held")
	}
	want := []string{"desk out", "apps out", "apps in x", "desk in r"}
	if !reflect.DeepEqual(log, want) {
		t.Fatalf("order %q, want %q", log, want)
	}
	// The first to take a packet ends it.
	log = nil
	desk.out, desk.in = false, true
	apps.in = false
	if chain.RouteOutbound([]byte("x")) || chain.RouteInbound([]byte("x")) {
		t.Fatal("a packet one of them took went on")
	}
	want = []string{"desk out", "apps in x"}
	if !reflect.DeepEqual(log, want) {
		t.Fatalf("order %q, want %q", log, want)
	}
}

// The TUN side writes a packet only when the router lets it.
func TestRoutedAppWritesOnlyWhatTheRouterLetsThrough(t *testing.T) {
	var log []string
	r := &tapRouter{name: "r", log: &log, in: false}
	a := &routedApp{inner: &tunApp{}, r: r} // a nil device: writing to it would panic
	if err := a.WritePacket([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(log, []string{"r in x"}) {
		t.Fatalf("log %q", log)
	}
}
