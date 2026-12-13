// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

package main

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/AFK-in-RL/tsubasa/conf"
	"github.com/AFK-in-RL/tsubasa/crypto"
	"github.com/AFK-in-RL/tsubasa/relay"
)

// loadPeers reads the -peers file: one section per client, holding the client's
// own password and the inner addresses it may use.
//
//	[alice]
//	password = "a long random secret of her own"
//	ips = ["10.9.0.2"]
//
//	[bob]
//	password = "another"
//	ips = ["10.9.0.3", "10.9.1.0/24"]
//
// An address without a prefix length is that one address.
func loadPeers(path string) ([]relay.Peer, error) {
	d, err := conf.ParseFile(path)
	if err != nil {
		return nil, err
	}
	peers, err := peersFromDoc(d, crypto.DerivePSK)
	if err != nil {
		return nil, err
	}
	if len(peers) > relay.MaxClients {
		return nil, fmt.Errorf("peers: %d clients, at most %d", len(peers), relay.MaxClients)
	}
	return peers, nil
}

// peersFromDoc is the file's clients, each under the key derive gives its password.
func peersFromDoc(d *conf.Doc, derive func(string) []byte) ([]relay.Peer, error) {
	var names []string
	seen := make(map[string]bool)
	for _, key := range d.Keys() {
		name, field, ok := strings.Cut(key, ".")
		if !ok {
			return nil, fmt.Errorf("peers: %q is outside any [client] section", key)
		}
		if field != "password" && field != "ips" && field != "refuse" {
			return nil, fmt.Errorf("peers: [%s] has an unknown key %q (want password, ips, refuse)", name, field)
		}
		if !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("peers: no [client] sections")
	}
	peers := make([]relay.Peer, 0, len(names))
	for _, name := range names {
		pw := d.Str(name+".password", "")
		if pw == "" {
			return nil, fmt.Errorf("peers: [%s] has no password", name)
		}
		p := relay.Peer{Name: name, PSK: derive(pw), Refuse: strings.TrimSpace(d.Str(name+".refuse", ""))}
		for _, raw := range d.Strs(name + ".ips") {
			raw = strings.TrimSpace(raw)
			pfx, err := netip.ParsePrefix(raw)
			if err != nil {
				addr, aerr := netip.ParseAddr(raw)
				if aerr != nil {
					return nil, fmt.Errorf("peers: [%s]: %q is neither an address nor a CIDR", name, raw)
				}
				pfx = netip.PrefixFrom(addr, addr.BitLen())
			}
			if pfx != pfx.Masked() {
				return nil, fmt.Errorf("peers: [%s]: %s has bits set beyond its prefix length (did you mean %s?)", name, raw, pfx.Masked())
			}
			p.AllowedIPs = append(p.AllowedIPs, pfx)
		}
		if len(p.AllowedIPs) == 0 {
			return nil, fmt.Errorf("peers: [%s] has no ips: a client with a key of its own must be bound to its inner address", name)
		}
		peers = append(peers, p)
	}
	return peers, nil
}
