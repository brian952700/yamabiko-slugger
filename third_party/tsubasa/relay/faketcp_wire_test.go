// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"testing"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

func TestCalibratedMaxWire(t *testing.T) {
	const ov = fakeTCPWireOverhead
	cases := []struct {
		name       string
		cal        int
		calF, curF bool
		want       int
	}{
		{"udp->udp", 1400, false, false, 1400},
		{"udp-calibrated->faketcp", 1400, false, true, 1400 - ov}, // the dual-server auto-switch case
		{"faketcp->faketcp", 1388, true, true, 1388},              // no double trim
		{"faketcp-calibrated->udp", 1388, true, false, 1388 + ov}, // regain the headroom
	}
	for _, c := range cases {
		if got := calibratedMaxWire(c.cal, c.calF, c.curF); got != c.want {
			t.Errorf("%s: calibratedMaxWire(%d,%v,%v)=%d, want %d", c.name, c.cal, c.calF, c.curF, got, c.want)
		}
	}
}

func TestLinkConfigTrimsFakeTCPWireBudget(t *testing.T) {
	const base = 1452
	cases := []struct {
		transport string
		want      int
	}{
		{"", base},
		{"udp", base},
		{"auto", base},
		{"faketcp", base - fakeTCPWireOverhead},
	}
	for _, c := range cases {
		cfg := Config{Transport: c.transport, MaxWire: base}
		if got := cfg.linkConfig().MaxWire; got != c.want {
			t.Errorf("transport %q MaxWire = %d, want %d", c.transport, got, c.want)
		}
	}
}

func TestParseFakeTCPListenAddr(t *testing.T) {
	ap, err := parseFakeTCPListenAddr(":4500")
	if err != nil {
		t.Fatal(err)
	}
	if ap.String() != "0.0.0.0:4500" {
		t.Fatalf(":4500 parsed as %v", ap)
	}
	for _, addr := range []string{":0", "[::]:4500", "not-an-addr"} {
		if _, err := parseFakeTCPListenAddr(addr); err == nil {
			t.Fatalf("parseFakeTCPListenAddr(%q) should fail", addr)
		}
	}
}

func TestApplyCalibrationRecordsCurrentWireTransport(t *testing.T) {
	win := sizing.Window{Lo: 312, Hi: 532}

	explicit := &Client{cfg: Config{Transport: "faketcp"}}
	explicit.applyCalibration(win, 1388)
	if !explicit.calFakeTCP {
		t.Fatal("explicit transport=faketcp calibration should be recorded as fake-TCP")
	}

	autoUDP := &Client{cfg: Config{Transport: "auto"}}
	autoUDP.applyCalibration(win, 1400)
	if autoUDP.calFakeTCP {
		t.Fatal("transport=auto before switching should record calibration as UDP")
	}

	autoFake := &Client{cfg: Config{Transport: "auto"}}
	autoFake.useFakeTCP.Store(true)
	autoFake.applyCalibration(win, 1388)
	if !autoFake.calFakeTCP {
		t.Fatal("transport=auto after switching should record calibration as fake-TCP")
	}
}
