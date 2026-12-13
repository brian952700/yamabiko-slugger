// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import "testing"

func TestValidateTransportFlags(t *testing.T) {
	for _, c := range []struct {
		mode, transport, tcpListen string
		ok                         bool
	}{
		{"client", "udp", "", true},
		{"client", "faketcp", "", true},
		{"client", "auto", "", true},
		{"server", "udp", "", true},
		{"server", "udp", ":443", true},
		{"server", "faketcp", "", true},
		{"server", "auto", "", true},
		{"", "udp", "", false},
		{"server", "bogus", "", false},
		{"server", "faketcp", ":443", false},
		{"server", "auto", ":443", false},
	} {
		err := validateTransportFlags(c.mode, c.transport, c.tcpListen)
		if c.ok && err != nil {
			t.Fatalf("validateTransportFlags(%q,%q,%q): %v", c.mode, c.transport, c.tcpListen, err)
		}
		if !c.ok && err == nil {
			t.Fatalf("validateTransportFlags(%q,%q,%q) should fail", c.mode, c.transport, c.tcpListen)
		}
	}
}

func TestValidateTCPFlags(t *testing.T) {
	for _, c := range []struct {
		listen, cert, key string
		ok                bool
	}{
		{"", "", "", true},
		{":443", "", "", true},
		{":443", "cert.pem", "key.pem", true},
		{":443", "cert.pem", "", false},
		{"", "cert.pem", "key.pem", false},
	} {
		if err := validateTCPFlags(c.listen, c.cert, c.key); (err == nil) != c.ok {
			t.Fatalf("validateTCPFlags(%q,%q,%q) = %v, want ok=%v", c.listen, c.cert, c.key, err, c.ok)
		}
	}
}
