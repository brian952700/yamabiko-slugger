#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# tsubasa-tun end to end on FreeBSD, as root: a server on the host and a
# client in a vnet jail, joined by an epair. Checks that the tunnel carries
# pings, that -gateway NATs the client out the host's default route (pf),
# that -routes 0.0.0.0/0 keeps the server reachable, and that everything is
# undone on exit: no tun interface, no pf rule, forwarding as it was; and
# that a server that was killed, which leaves its interface, starts again.
# Usage: tools/freebsd/e2e.sh DIR   (DIR holds a tsubasa-tun built for FreeBSD)
set -eu
B=$(cd "${1:?usage: e2e.sh DIR}" && pwd)
export TSUBASA_PASSWORD="freebsd e2e, not a secret"
J=tsue2e
fail() { echo "FAIL: $*"; exit 1; }
cleanup() {
	pkill -f "$B/tsubasa-tun" 2>/dev/null || true
	sleep 1
	jail -r $J 2>/dev/null || true
	ifconfig epair39a destroy 2>/dev/null || true
}
trap cleanup EXIT
cleanup
route -n get default >/dev/null 2>&1 || fail "this host has no default route, which -gateway NATs out of"
fwd0=$(sysctl -n net.inet.ip.forwarding)
tuns0=$(ifconfig -l | tr ' ' '\n' | grep -c '^tun' || true)

kldload -n if_epair 2>/dev/null || true
a=$(ifconfig epair create)          # epairNa
b=${a%a}b
ifconfig "$a" name epair39a >/dev/null
jail -c name=$J vnet persist path=/ host.hostname=$J
ifconfig "$b" vnet $J
ifconfig epair39a inet 192.0.2.1/24 up
jexec $J ifconfig lo0 up
jexec $J ifconfig "$b" inet 192.0.2.2/24 up
jexec $J route -n add default 192.0.2.1 >/dev/null

echo "== tunnel"
"$B/tsubasa-tun" -mode server -listen 192.0.2.1:39792 -tun-addr 10.89.0.1/24 -gateway > /tmp/tsue2e-srv.log 2>&1 &
sleep 1
jexec $J env TSUBASA_PASSWORD="$TSUBASA_PASSWORD" "$B/tsubasa-tun" -mode client -server 192.0.2.1:39792 \
	-tun-addr 10.89.0.2/24 -routes 0.0.0.0/0 > /tmp/tsue2e-cli.log 2>&1 &
sleep 4
jexec $J ping -c 3 -t 5 10.89.0.1 >/dev/null || { tail /tmp/tsue2e-srv.log /tmp/tsue2e-cli.log; fail "no ping through the tunnel"; }
echo "ok: pings through the tunnel"
jexec $J route -n get 1.1.1.1 | grep -q "interface: tsub0" || fail "0.0.0.0/0 does not go through the tunnel"
jexec $J route -n get 192.0.2.1 | grep -q "interface: $b" || fail "the server is not kept on the epair"
echo "ok: routes (the internet through the tunnel, the server kept direct)"
pfctl -s nat 2>/dev/null | grep -q "10.89.0.0/24" || fail "no NAT rule while -gateway runs"
[ "$(sysctl -n net.inet.ip.forwarding)" = 1 ] || fail "forwarding is off while -gateway runs"
if jexec $J ping -c 3 -t 5 1.1.1.1 >/dev/null; then
	echo "ok: out through the gateway's NAT"
elif pfctl -s state 2>/dev/null | grep "1\.1\.1\.1" | grep -q "(10\.89\.0\.2"; then
	# The pings left under the host's address; nothing came back for them.
	echo "ok: pf translated the client's pings (1.1.1.1 did not answer: is this host online?)"
else
	pfctl -s state 2>/dev/null | head -5
	fail "the client's pings to 1.1.1.1 were not translated by pf"
fi

echo "== undo on exit"
pkill -TERM -f "$B/tsubasa-tun" || true
sleep 2
[ "$(ifconfig -l | tr ' ' '\n' | grep -c '^tun' || true)" = "$tuns0" ] || fail "a tun interface is left: $(ifconfig -l)"
! ifconfig tsub0 >/dev/null 2>&1 || fail "tsub0 is left"
! pfctl -s nat 2>/dev/null | grep -q "10.89.0.0/24" || fail "the NAT rule is left"
[ "$(sysctl -n net.inet.ip.forwarding)" = "$fwd0" ] || fail "forwarding not restored"
echo "ok: interfaces, pf and forwarding as they were"

echo "== after a kill"
"$B/tsubasa-tun" -mode server -listen 192.0.2.1:39792 -tun-addr 10.89.0.1/24 > /tmp/tsue2e-srv.log 2>&1 &
sleep 2
pkill -KILL -f "$B/tsubasa-tun" || true
sleep 1
ifconfig tsub0 >/dev/null 2>&1 || fail "expected the killed server's interface to be left (has FreeBSD changed?)"
"$B/tsubasa-tun" -mode server -listen 192.0.2.1:39792 -tun-addr 10.89.0.1/24 > /tmp/tsue2e-srv.log 2>&1 &
sleep 2
grep -q "tsub0 up" /tmp/tsue2e-srv.log || { tail /tmp/tsue2e-srv.log; fail "the server did not start over the interface a killed one left"; }
ifconfig tsub0 | grep -q "inet 10.89.0.1 " || fail "the interface taken over has no address"
pkill -TERM -f "$B/tsubasa-tun" || true
sleep 2
[ "$(ifconfig -l | tr ' ' '\n' | grep -c '^tun' || true)" = "$tuns0" ] || fail "a tun interface is left: $(ifconfig -l)"
! ifconfig tsub0 >/dev/null 2>&1 || fail "tsub0 is left"
echo "ok: a start over a killed server's interface, and nothing left after it"
echo PASS
