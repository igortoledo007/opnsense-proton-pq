#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Igor Toledo
#
# Keeps a post-quantum pre-shared key on Proton VPN WireGuard tunnels of an OPNsense firewall.
# Run it from cron every minute. It is idempotent: a tunnel that already has the key and a recent handshake is left
# alone. Only the peer is re-created; the interface is never destroyed and config.xml is never written, so after a
# reboot, a WAN failover or anything else that puts the classical peer back, the next run negotiates again.
#
# Tunnels are listed in $PQ_ETC/tunnels.conf, one per line:   <interface> <client certificate> [fib]
# A fib other than 0 is for a second tunnel: every server has its local agent at the same inner address, so each
# extra tunnel needs its own routing table holding only the host route to it.
PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/bin:/usr/local/sbin
ETC=${PQ_ETC:-/usr/local/etc/pq-proton}
PQPROTON=${PQPROTON:-/usr/local/opnsense/scripts/pq-proton/pqproton}
AGENT=${PQ_AGENT:-10.2.0.1}
PORT=${PQ_AGENT_PORT:-65433}
STALE=${PQ_STALE:-300}   # seconds without a handshake, with a PSK set, before going back to classical
RETRY=${PQ_RETRY:-300}   # seconds to wait after a failed exchange
case $STALE in ''|*[!0-9]*) STALE=300 ;; esac
case $RETRY in ''|*[!0-9]*) RETRY=300 ;; esac
umask 077
T=$(mktemp -d /tmp/pq-proton.XXXXXX) || exit 1
trap 'rm -rf "$T"' EXIT

log() { logger -t pq-proton "$dev: $*"; echo "$dev: $*"; }
hs() { wg show "$dev" latest-handshakes | awk '{print $2 + 0}'; }
wait_hs() { i=0; while [ $i -lt "$2" ]; do [ "$(hs)" -ge "$1" ] && return 0; sleep 1; i=$((i + 1)); done; return 1; }
# pf states of the tunnel's UDP port: without this the old state can keep the new handshake from leaving
states() { pfctl -vvss 2>/dev/null | awk -v p="$1" '/^[a-z]/ {h = ($2 == "udp" && $0 ~ ("^[^>]*:" p "[ )]"))}
	h && /id:/ {for (i = 1; i <= NF; i++) {if ($i == "id:") a = $(i+1); if ($i == "creatorid:") print a "/" $(i+1)}}'; }
recreate() {
	for p in $(wg show "$dev" peers); do wg set "$dev" peer "$p" remove; done
	states "$port" | while read -r id; do pfctl -k id -k "$id" >/dev/null 2>&1; done
	wg syncconf "$dev" "$1"
}
exchange() {
	[ -n "$name" ] || return 1
	PSK=$(setfib "$fib" "$PQPROTON" -wg-key "$conf" -cert "$cert" -ca "$ETC/proton-roots.pem" \
		-agent "$AGENT:$PORT" -server-name "$name" -bind "$src" -timeout 8s 2>"$T/err") && [ ${#PSK} -eq 44 ]
}
discover() {
	echo | setfib "$fib" openssl s_client -connect "$AGENT:$PORT" -bind "$src" -groups X25519MLKEM768 2>/dev/null |
		openssl x509 -noout -ext subjectAltName 2>/dev/null | tr ',' '\n' | sed -n 's/^ *DNS://p' |
		grep -E '^[a-z0-9.-]+\.protonvpn\.net$' | awk '/^node-/ {print; f = 1; exit} NR == 1 {first = $0} END {if (!f) print first}'
}

tunnel() {
	dev=$1; cert=$2; fib=${3:-0}
	case $cert in /*) ;; *) cert=$ETC/$cert ;; esac
	conf=/usr/local/etc/wireguard/$dev.conf
	[ -r "$conf" ] && [ -r "$cert" ] && ifconfig "$dev" >/dev/null 2>&1 || return 0
	grep -qi '^PresharedKey' "$conf" && return 0          # a static PSK is configured: not ours to manage
	[ "$(wg show "$dev" peers | wc -l)" -eq 1 ] || return 0
	now=$(date +%s); h=$(hs); age=$((now - h))
	if [ "$(wg show "$dev" preshared-keys | awk '{print $2}')" != "(none)" ]; then
		[ "$age" -le "$STALE" ] && return 0
		port=$(wg show "$dev" listen-port)
		log "PSK set and no handshake for ${age}s: recreating the peer (back to classical)"
		recreate "$conf"; return 0
	fi
	[ "$h" -gt 0 ] && [ "$age" -le 180 ] || return 0     # tunnel is not up: nothing to protect yet
	f=/var/run/pq-proton.$dev.fail
	[ -e "$f" ] && [ $((now - $(stat -f %m "$f"))) -lt "$RETRY" ] && return 0
	port=$(wg show "$dev" listen-port); src=$(ifconfig "$dev" | awk '/inet /{print $2; exit}')
	if [ "$fib" -gt 0 ]; then
		[ "$(sysctl -n net.fibs)" -gt "$fib" ] || sysctl net.fibs=$((fib + 1)) >/dev/null
		setfib "$fib" route -n get -host "$AGENT" 2>/dev/null | grep -q "interface: $dev\$" || {
			setfib "$fib" route -n delete -host "$AGENT" >/dev/null 2>&1
			setfib "$fib" route -n add -host "$AGENT" -iface "$dev" >/dev/null
		}
	fi
	name=$(cat "$ETC/$dev.name" 2>/dev/null)
	if ! exchange; then
		name=$(discover)
		if ! exchange; then
			touch "$f"; log "exchange failed (server ${name:-unknown}): $(grep -v warning "$T/err" | head -c 300)"
			return 0
		fi
		echo "$name" > "$ETC/$dev.name"
	fi
	awk -v k="$PSK" '{print} /^PublicKey/ {print "PresharedKey = " k}' "$conf" > "$T/$dev"
	PSK=
	t=$(date +%s); recreate "$T/$dev"
	if wait_hs "$t" 25; then
		rm -f "$f"; log "post-quantum PSK active ($name, handshake in $(($(date +%s) - t))s)"
	else
		touch "$f"; log "no handshake with the PSK: recreating the peer (back to classical)"
		recreate "$conf"
	fi
	rm -f "$T/$dev"
}

[ -r "$ETC/tunnels.conf" ] || exit 0
grep -v '^[[:space:]]*\(#\|$\)' "$ETC/tunnels.conf" > "$T/list"
while read -r a b c; do tunnel "$a" "$b" "$c" < /dev/null; done < "$T/list"
exit 0
