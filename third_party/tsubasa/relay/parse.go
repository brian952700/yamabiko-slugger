// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package relay

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/AFK-in-RL/tsubasa/sizing"
)

// ipUDPHeader is the IPv4 + UDP header that sits in front of the wire payload.
// qbreak reports the drop window in IP-total-length units; tsubasa shapes the UDP
// payload, so we subtract this to convert.
const ipUDPHeader = 28

// ParseWindowIPTotal parses "lo-hi" expressed as IPv4 total length (the unit
// qbreak headlines) and converts it to a wire/UDP-payload window. "", "none"
// and "0" yield an inactive window (no shaping).
func ParseWindowIPTotal(s string) (sizing.Window, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "none" || s == "0" || s == "auto" {
		return sizing.Window{}, nil
	}
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return sizing.Window{}, fmt.Errorf("window %q: want LO-HI (IP total length)", s)
	}
	loN, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil {
		return sizing.Window{}, fmt.Errorf("window low %q: %w", lo, err)
	}
	hiN, err := strconv.Atoi(strings.TrimSpace(hi))
	if err != nil {
		return sizing.Window{}, fmt.Errorf("window high %q: %w", hi, err)
	}
	if hiN < loN {
		return sizing.Window{}, fmt.Errorf("window %q: high < low", s)
	}
	w := sizing.Window{Lo: loN - ipUDPHeader, Hi: hiN - ipUDPHeader}
	if w.Lo < 0 {
		w.Lo = 0
	}
	if w.Hi < 0 {
		w.Hi = 0
	}
	return w, nil
}

// ParsePolicy maps a flag string to a sizing.Policy.
func ParsePolicy(s string) (sizing.Policy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return sizing.Auto, nil
	case "padup", "pad-up", "pad":
		return sizing.PadUp, nil
	case "split":
		return sizing.Split, nil
	default:
		return sizing.Auto, fmt.Errorf("policy %q: want auto|padup|split", s)
	}
}

// Password resolves the PSK password, preferring the TSUBASA_PASSWORD environment
// variable (not visible in `ps`) over the -password flag.
func Password(flagVal string) (string, error) {
	if v := os.Getenv("TSUBASA_PASSWORD"); v != "" {
		return v, nil
	}
	if flagVal != "" {
		return flagVal, nil
	}
	return "", errors.New("no password: set TSUBASA_PASSWORD env or pass -password")
}

// UpstreamPassword resolves a middle node's upstream-segment PSK (toward the next
// hop), preferring TSUBASA_UP_PASSWORD, then the -up-password flag, and finally
// falling back to the downstream password so a single-PSK chain just works.
func UpstreamPassword(flagVal, fallback string) string {
	if v := os.Getenv("TSUBASA_UP_PASSWORD"); v != "" {
		return v
	}
	if flagVal != "" {
		return flagVal
	}
	return fallback
}

// ParsePortRange parses an optional UDP port-hopping range "LO-HI" (e.g.
// "15000-15999"). Empty string returns (0, 0, nil) meaning port hopping is off.
func ParsePortRange(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "none" || s == "0" {
		return 0, 0, nil
	}
	loS, hiS, ok := strings.Cut(s, "-")
	if !ok {
		return 0, 0, fmt.Errorf("port-hop %q: want LO-HI (e.g. 15000-15999)", s)
	}
	lo, err := strconv.Atoi(strings.TrimSpace(loS))
	if err != nil {
		return 0, 0, fmt.Errorf("port-hop low %q: %w", loS, err)
	}
	hi, err := strconv.Atoi(strings.TrimSpace(hiS))
	if err != nil {
		return 0, 0, fmt.Errorf("port-hop high %q: %w", hiS, err)
	}
	if lo < 1 || hi > 65535 || hi < lo {
		return 0, 0, fmt.Errorf("port-hop %q: ports must satisfy 1 <= LO <= HI <= 65535", s)
	}
	return lo, hi, nil
}
