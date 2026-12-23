# opnsense-proton-pq

[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=igortoledo007_opnsense-proton-pq&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=igortoledo007_opnsense-proton-pq) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/igortoledo007/opnsense-proton-pq/badge)](https://scorecard.dev/viewer/?uri=github.com/igortoledo007/opnsense-proton-pq)

Post-quantum pre-shared keys for Proton VPN WireGuard tunnels configured by hand, on OPNsense (FreeBSD) and Linux.

> Independent project, not affiliated with or supported by Proton AG, the OPNsense project or Deciso B.V.
> Experimental. Proton VPN does not officially offer post-quantum protection for manual WireGuard configurations
> yet; what is described here can stop working at any time. Use it only with your own account.

## Why

The WireGuard handshake uses X25519 only, so traffic recorded today could be decrypted by a future quantum computer
("harvest now, decrypt later"). WireGuard's own answer is the optional pre-shared key (PSK), mixed into the handshake.

Proton VPN started to use that PSK in its applications: the client creates a random key and hands it to the VPN
server through a channel that is itself protected by a post-quantum key exchange. A router or firewall with a
manual `.conf` has no application to do that. `pqproton` is a small client that does only this step.

## How it works

1. The classical WireGuard tunnel comes up as usual.
2. Through the tunnel, `pqproton` opens TLS 1.3 to the server's *local agent* (`10.2.0.1:65433`), offering only the
   hybrid group `X25519MLKEM768` (no classical fallback), with mutual authentication:
   - the server is validated against the Proton VPN root certificates and its node name;
   - the client presents the certificate that Proton issued for the key of the WireGuard configuration.
3. It sends `HELLO 3` and `HSET session-settings wireguard_psk <32 random bytes, base64>` (RESP3).
4. When the server acknowledges, `pqproton` prints the PSK on stdout. On failure stdout stays empty, the reason goes
   to stderr and the exit status is not zero.
5. The caller sets the PSK on the peer (`wg set <if> peer <key> preshared-key <file>`); the next handshake uses it.

The WireGuard private key of a configuration made on the Proton account page is the signing scalar of an Ed25519
key (it is derived from the Ed25519 seed the same way Ed25519 derives its scalar). `pqproton -wg-key` signs the TLS
handshake with that scalar directly, so the `.conf` is the only secret needed. Signatures use a hedged random nonce.

## Contents

| Path | What it does |
|---|---|
| `pqproton/` | The client. Pure Go, one dependency (`filippo.io/edwards25519`). Builds for FreeBSD and Linux without cgo. |
| `fakeagent/` | Test server that speaks the same protocol, with its own throw-away CA. Used by the tests; never needed in production. |
| `scripts/pq-proton.sh` | Idempotent script for cron: negotiates when a tunnel has no PSK, applies it by re-creating the peer, verifies the handshake and falls back to the classical peer when it does not complete. |
| `scripts/*.example` | Tunnel list and cron entry for the script. |
| `tools/request-certificate.js` | Browser-console script that asks Proton for the client certificate (see below). |

## Build

Go 1.25 or newer.

```sh
cd pqproton
CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w" -o ../bin/pqproton-freebsd-amd64
go test ./...        # needs the sibling fakeagent/ directory
```

## The certificate

The local agent only accepts a client certificate issued by Proton for the key in use, and the PSK is only accepted
when that certificate was requested with the `PostQuantum` experiment. The account page requests a certificate
without it when it generates the `.conf`, and does not keep the result. Until Proton offers an official option:

1. Print the public key of the configuration (a public value):
   `pqproton -wg-key wg-XX.conf -print-pubkey=raw`
2. Put it in `tools/request-certificate.js`, sign in at `https://account.protonvpn.com`, open the browser console and
   paste the script. It uses the session of that tab and asks `POST /api/vpn/v1/certificate` for a persistent
   certificate with `"Experiments": {"PostQuantum": 1}` and `"Renew": true`, keeping the device name and features
   of the configuration.
3. Save the `Certificate` field of the answer as `client.pem`. In the JSON file the line breaks are escaped; decode
   it, for example: `jq -r '.keys[0].response.Certificate' proton-pq-certs.json > client.pem`.

The issued certificate looks the same with or without the experiment; only the exchange in the tunnel shows
whether it was honoured.
Whether Proton grants the experiment to every account is not known.

The server's root certificates are published by Proton in its GPL sources (`ProtonVPN/python-proton-vpn-api-core`,
files `proton/vpn/connection/constants.py` and `src/local_agent/agent_connector.rs`). Save them as one PEM file.

## Use

By hand, for one tunnel that is already up:

```sh
umask 077
if pqproton -wg-key /usr/local/etc/wireguard/wg1.conf -cert client.pem -ca proton-roots.pem \
            -server-name node-xx-00.protonvpn.net -bind 10.2.0.2 > psk.new && [ -s psk.new ]; then
    wg set wg1 peer "$PEER_PUBLIC_KEY" preshared-key psk.new
fi
rm -f psk.new
```

Apply the key only when the exchange succeeded: `wg` removes the pre-shared key when it is given an empty file.
With `wg set … preshared-key` the key takes effect at the next handshake (within about two minutes).

`-server-name` is the node name in the server certificate. It can be read through the tunnel (OpenSSL 3.5 or newer):
`openssl s_client -connect 10.2.0.1:65433 -groups X25519MLKEM768 -CAfile proton-roots.pem`.

### On OPNsense, unattended

`scripts/pq-proton.sh` does the whole cycle from cron, one tunnel per line of `tunnels.conf`:

```
/usr/local/opnsense/scripts/pq-proton/pqproton        the client
/usr/local/opnsense/scripts/pq-proton/pq-proton.sh    the script
/usr/local/etc/pq-proton/tunnels.conf                 <interface> <certificate> [fib]
/usr/local/etc/pq-proton/proton-roots.pem             server roots
/usr/local/etc/cron.d/pq-proton.cron                  see scripts/pq-proton.cron.example
```

- It never destroys or restarts the WireGuard interface. It re-creates only the peer (`wg set … peer … remove`, then
  `wg syncconf` with a temporary file that has the `PresharedKey` line), so the new handshake happens at once; the
  tunnel is interrupted for the seconds the handshake takes.
- `config.xml` is not written. After a reboot, a WAN failover or anything else that puts the classical peer back,
  the next run negotiates again. A tunnel with the key and no handshake for `PQ_STALE` seconds (default 300) goes
  back to the classical peer.
- The node name is discovered through the tunnel and remembered; a failed exchange is retried after `PQ_RETRY`
  seconds (default 300).
- Every server has its local agent at the same inner address. A second tunnel therefore gets its own routing table:
  put a fib number in the third column and the script creates the table (`net.fibs`) and the host route in it.

## Results

OPNsense 26.7 (FreeBSD 15), two Proton VPN nodes, 16 December 2026:

| Check | Result |
|---|---|
| Exchange with the local agent | accepted, about one second |
| Handshake with the delivered PSK | completes (1 to 6 s), tunnel passes traffic |
| Handshake with a wrong PSK | refused (no handshake in 20 s, twice) |
| Handshake with no PSK, same key | still accepted (1 to 6 s) |
| Peer put back to classical, cron every minute | PSK active again in under a minute |

So the server keeps the PSK and still accepts a classical handshake from the same key: falling back never locks the
tunnel out, and the post-quantum protection holds for as long as the client keeps using the PSK.

## Caveats and what is not known

- How long the server keeps the PSK, and what happens when the session moves to another node.
- Certificate lifetime in practice (the persistent one is issued for one year), renewal and revocation behaviour.
- Tested against two nodes and one account. IPv6 inside the tunnel was not tested.
- The official client retries once and changes server on failure; `pqproton` makes one attempt and leaves the
  policy to the caller.
- A failed exchange can be ambiguous (the server may have stored the key while the answer was lost). The observed
  fallback to the classical handshake is what makes this safe today.

## Credits

The protocol was learned from what Proton publishes: the open-source Proton VPN clients and libraries
(`python-proton-vpn-api-core`, `local-agent-rs`, `go-vpn-lib`, `WebClients`) and the crates in Proton's public Rust
registry. Thank you to Proton for keeping that work open. No code was copied from them; `pqproton` and `fakeagent`
were written from scratch.

## License

GPL-3.0-or-later. See `LICENSE.md`.

## Signature

Every release file has a detached Ed25519 signature beside it (`<file>.sig`), made with the key in
[igortoledo-pkg.pub](igortoledo-pkg.pub). SHA-256 of the public key (DER):
`f4b8106502ac77152453e15664e876e3e3490d6225cbb8d5ab3df3dc4b52c521`. To check it, with the OpenSSL that ships with
OPNsense:

```sh
openssl pkeyutl -verify -rawin -pubin -inkey igortoledo-pkg.pub -in <file> -sigfile <file>.sig
```
