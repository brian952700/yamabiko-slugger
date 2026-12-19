// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build !linux && !windows && !freebsd && !darwin

package tun

import (
	"errors"
	"time"
)

// errUnsupported is returned on systems without a TUN backend: Linux has
// /dev/net/tun, Windows Wintun, FreeBSD tun(4) and macOS utun.
var errUnsupported = errors.New("tun: there is no adapter on this system (Linux, Windows, FreeBSD and macOS have one)")

// Device is a stub on unsupported platforms so the rest of the tree builds.
type Device struct{}

func Open(string) (*Device, error)                { return nil, errUnsupported }
func (d *Device) Name() string                    { return "" }
func (d *Device) Read([]byte) (int, error)        { return 0, errUnsupported }
func (d *Device) Write([]byte) (int, error)       { return 0, errUnsupported }
func (d *Device) SetReadDeadline(time.Time) error { return errUnsupported }
func (d *Device) Close() error                    { return nil }
