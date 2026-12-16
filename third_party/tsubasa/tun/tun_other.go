// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !freebsd

package tun

import (
	"errors"
	"time"
)

// errUnsupported is returned on platforms without a TUN backend (Linux uses
// /dev/net/tun, Windows uses Wintun; macOS utun is future work).
var errUnsupported = errors.New("tun: VPN mode is supported on Linux and Windows only")

// Device is a stub on unsupported platforms so the rest of the tree builds.
type Device struct{}

func Open(string) (*Device, error)                { return nil, errUnsupported }
func (d *Device) Name() string                    { return "" }
func (d *Device) Read([]byte) (int, error)        { return 0, errUnsupported }
func (d *Device) Write([]byte) (int, error)       { return 0, errUnsupported }
func (d *Device) SetReadDeadline(time.Time) error { return errUnsupported }
func (d *Device) Close() error                    { return nil }
