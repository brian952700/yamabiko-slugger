// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//go:build windows

package netcfg

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// SystemResolvers: the DNS servers of the adapter with that index.
func SystemResolvers(ifIndex int, _ string) []netip.Addr {
	size := uint32(16 << 10)
	for range 3 {
		buf := make([]byte, size)
		aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET,
			windows.GAA_FLAG_SKIP_UNICAST|windows.GAA_FLAG_SKIP_ANYCAST|windows.GAA_FLAG_SKIP_MULTICAST, 0, aa, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return nil
		}
		var servers []string
		for ; aa != nil; aa = aa.Next {
			if int(aa.IfIndex) != ifIndex {
				continue
			}
			for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
				if ip := d.Address.IP(); ip != nil {
					servers = append(servers, ip.String())
				}
			}
		}
		return usableResolvers(servers)
	}
	return nil
}
