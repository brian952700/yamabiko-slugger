// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"strings"
	"testing"
)

func TestValidateFakeTCPListenFlags(t *testing.T) {
	okCases := []struct {
		name          string
		mode          string
		transport     string
		listen        string
		tcpListen     string
		faketcpListen string
	}{
		{"empty_udp", "server", "udp", ":15300", ":15300", ""},
		{"upstream_auto_preserved", "server", "auto", ":15300", "", ""},
		{"upstream_auto_with_distinct_tcp", "server", "auto", ":15300", ":443", ""},
		{"upstream_faketcp_preserved", "server", "faketcp", ":443", "", ""},
		{"triple_distinct_port", "server", "udp", ":15300", ":15300", ":15301"},
		{"triple_distinct_range", "server", "udp", ":15300", ":15300", ":15400-15463"},
		{"triple_ipv4_host", "server", "udp", ":15300", "0.0.0.0:443", "0.0.0.0:15301"},
		{"triple_ipv6_host", "server", "udp", ":15300", ":15300", "[::1]:15301"},
		{"dual_udp_faketcp_distinct", "server", "udp", ":15300", "", ":15301"},
		{"client_ignores_faketcp_listen", "client", "udp", ":15300", "", ":15301"},
	}
	for _, tc := range okCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateTransportFlags(tc.mode, tc.transport, tc.listen, tc.tcpListen); err != nil {
				t.Fatalf("validateTransportFlags failed: %v", err)
			}
			if err := validateFakeTCPListenFlags(tc.mode, tc.transport, tc.tcpListen, tc.faketcpListen); err != nil {
				t.Fatalf("validateFakeTCPListenFlags failed: %v", err)
			}
		})
	}

	t.Run("auto_overlaps_tcp_listen", func(t *testing.T) {
		err := validateTransportFlags("server", "auto", ":15300", ":15300")
		if err == nil || !strings.Contains(err.Error(), "overlaps") {
			t.Fatalf("err = %v, want overlaps error", err)
		}
	})

	errCases := []struct {
		name          string
		transport     string
		tcpListen     string
		faketcpListen string
		wantSubstr    string
	}{
		{"overlap_exact", "udp", ":15300", ":15300", "overlaps"},
		{"overlap_in_range", "udp", ":15300", ":15290-15310", "overlaps"},
		{"overlap_boundary_lo", "udp", "127.0.0.1:15400", ":15400-15410", "overlaps"},
		{"overlap_boundary_hi", "udp", ":15410", "0.0.0.0:15400-15410", "overlaps"},
		{"transport_auto_conflict", "auto", "", ":15301", "cannot be combined"},
		{"transport_faketcp_conflict", "faketcp", "", ":15301", "cannot be combined"},
		{"range_too_wide", "udp", ":15300", ":15400-15464", "exceeds maximum of 64"},
		{"port_zero", "udp", ":15300", ":0", "1..65535"},
		{"reversed_range", "udp", ":15300", ":15410-15400", "FIRST-LAST"},
		{"malformed", "udp", ":15300", "notaport", "invalid -faketcp-listen"},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateFakeTCPListenFlags("server", tc.transport, tc.tcpListen, tc.faketcpListen)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSubstr)
			}
		})
	}
}
