# aprsutils

[![Go Reference](https://pkg.go.dev/badge/github.com/APRSCN/aprsutils.svg)](https://pkg.go.dev/github.com/APRSCN/aprsutils)

A Go library of building blocks for working with the [APRS-IS](http://www.aprs-is.net/)
network and the [APRS](http://www.aprs.org/) protocol. It provides packet
parsing, server-side filtering, `q`-construct processing, an APRS-IS client,
passcode generation and a handful of related utilities.

It is the algorithm/utility layer behind the
[`aprsgo`](https://github.com/APRSCN/aprsgo) APRS-IS server, but each package is
usable on its own.

## Development

This workspace targets Go 1.26.0 or later as specified in `go.mod`. The paired
APRSGo build requires Go 1.26.5 or later. Project comments and new identifiers
use British English, retaining protocol and public API spellings. Follow the
[coding standards](https://standards.gh.ink/). Run `go vet ./...`, `go test ./...`
and `go test -race ./...` locally. The server's `scripts/check-workspace.sh`
also checks both modules together. GitHub Actions checks formatting, runs vet,
regular and race tests, and exercises four fuzz targets on each push and pull
request with `GOWORK=off`.

## Install

```sh
go get github.com/APRSCN/aprsutils
```

```go
import "github.com/APRSCN/aprsutils"
```

Requires a recent Go toolchain (see [`go.mod`](go.mod) for the exact version).
This README describes the repair workspace; newly added APIs are not available
in the server's currently pinned release v1.4.4. Use the matching local workspace
until these library changes are released.

## Packages

| Import path | Purpose |
|---|---|
| `github.com/APRSCN/aprsutils` | Top-level helpers: passcode, callsign validation, Base91, distance, logger interface. |
| `.../aprsutils/parser` | Parse raw APRS packets into a structured `Parsed` value. |
| `.../aprsutils/filter` | Compile and evaluate APRS-IS server filters (the `a/b/d/e/f/g/m/o/p/q/r/s/t/u` classes). |
| `.../aprsutils/qConstruct` | Apply the APRS-IS `q`-construct algorithm (path rewriting, loop/duplicate detection). |
| `.../aprsutils/client` | Connect to an APRS-IS server over TCP (full stream) or UDP (submit). |
| `.../aprsutils/wire` | Bounded CR/LF/CRLF line reader and APRS content limits. |
| `.../aprsutils/utils` | Small string helpers used across the library. |

---

## Top-level helpers (`aprsutils`)

### Passcode

```go
code := aprsutils.Passcode("N0CALL") // APRS-IS login passcode for a callsign
```

The passcode uses the upper-case callsign root with the SSID stripped, up to
nine characters. Odd-length roots include their final character. Reference
vectors include `TEST1 = 17907` and `ABCDEFGHI = 15082`.

### Callsign validation

```go
ok := aprsutils.ValidateCallsign("N0CALL-9") // true
```

Use `ValidateLoginCallsign` for a public APRS-IS login. It checks the route
SSID and excludes eight hexadecimal digits reserved for IPv4 traces.
`ValidateQIdentifier` accepts both IPv4 and IPv6 trace addresses in a Q path.

### Base91

```go
n, err := aprsutils.ToDecimal("<*e7")  // Base91 text -> integer
s, err := aprsutils.FromDecimal(12345) // integer -> Base91 text
s, err = aprsutils.FromDecimal(123, 4) // zero/"!"-padded to a fixed width
```

### Distance

Great-circle / geodesic distance between two `lat,lon` pairs, returned in
**kilometres**:

```go
km := aprsutils.CalculateDistanceVincentyInverse(lat1, lon1, lat2, lon2) // WGS-84, high accuracy
km = aprsutils.CalculateDistanceHaversine(lat1, lon1, lat2, lon2)        // spherical approximation
```

`CalculateDistanceVincentyInverse` returns `NaN` if the iteration fails to
converge (near-antipodal points).

### Logger

The library logs through a small interface so callers can plug in their own
logger (e.g. `zap`):

```go
type Logger interface {
	Debug(context.Context, ...any)
	Info(context.Context, ...any)
	Warn(context.Context, ...any)
	Error(context.Context, ...any)
}
```

`aprsutils.NewLogger()` returns a default implementation that writes to stdout.

---

## parser

Parse a raw APRS-IS line into a structured value.

```go
import "github.com/APRSCN/aprsutils/parser"

p, err := parser.Parse("N0CALL>APRS,TCPIP*:!4903.50N/07201.75W-Test")
if err != nil {
	return // malformed packet
}

fmt.Println(p.From)        // "N0CALL"
fmt.Println(p.To)          // "APRS"
fmt.Println(p.Path)        // ["TCPIP*"]
fmt.Println(p.Lat, p.Lon)  // 49.0583, -72.0291
fmt.Println(p.HasPosition) // true
```

`Parsed` exposes the source/destination callsigns, digipeater path, position,
symbol, comment, object/item names, weather, telemetry, message fields and a
`PacketType` bitmask used by type filters.

Third-party envelopes keep their outer `Raw`, `From`, `To`, and `Path`, while
decoded position/type/message/object fields describe the inner payload.
`SubPacket` retains the nested headers. `ErrThirdParty` marks malformed recognised
envelopes or excessive nesting; relays must distinguish it from undecodable
payloads. A lone `}` prefix without a recognisable header remains opaque.
APRSGo separately requires at least two inner path elements for relay admission.

NMEA position decoding supports GPRMC, GPGGA, GPGLL, GPWPL and PNTS version 1,
including GPS/SPC/SYM destination symbols. Coordinates are range checked; a
valid position does not require a known symbol. RMC status V and absent
checksums are accepted for APRS relay compatibility. This is not a general NMEA
instrument decoder. CWOP type classification follows the outer CW/DW/EW source,
independently of weather content.

Wire content is limited to 510 bytes excluding CRLF, and third-party nesting
to eight levels. The server may forward a structurally valid header even when
the payload cannot be decoded; that ingress policy belongs to APRSGo's data
plane, not to this parser.

### PacketType

`PacketType` is a bitmask describing the packet category; test it with `Has`:

```go
if p.PacketType.Has(parser.TypePosition) { /* ... */ }
```

Available bits include `TypePosition`, `TypeObject`, `TypeItem`, `TypeMessage`,
`TypeQuery`, `TypeStatus`, `TypeTelemetry`, `TypeUserDef`, `TypeWeather`,
`TypeNWS`, `TypeBulletin`, `TypeThirdParty`, `TypeNMEA` and `TypeCWOP`.

### Options

```go
// Skip validation of the destination (tocall) field; useful for lenient
// server-side parsing of arbitrary inbound traffic.
p, err := parser.Parse(raw, parser.WithDisableToCallsignValidate())
```

---

## filter

Compile an APRS-IS server filter once, then evaluate it against parsed packets.

```go
import "github.com/APRSCN/aprsutils/filter"

f, err := filter.CompileChecked("r/33/-96/100 t/m") // within 100 km OR messages
if err != nil {
	return // retain the previous filter when updating a live session
}
if f.Match(&p, nil) {
	// packet passes the filter
}
```

`CompileChecked` rejects the whole update if a clause is invalid or the filter
exceeds 7680 bytes or 384 clauses. `CompileAccepted` keeps valid clauses in
aprsc mode and reports the active specification through `String`. Resource
limits apply to the whole request. An empty filter matches nothing. Compiled
filters are immutable and reusable. Callers must synchronise their own Context
state. `Match` checks negative clauses before positive clauses. `Decide` also
exposes `NoMatch` for server rules that fall through to a user's filter.

Legacy `Compile` skips invalid clauses and returns a filter matching nothing
for oversized input. Use `CompileChecked` for untrusted input and configuration.

### Stateful filters (m/, f/, t/ ranges)

Filters that depend on station positions (e.g. `m/` "my range", `f/` "friend
range") need a position source. Pass a `Context`:

```go
type Context interface {
	ClientPosition() (filter.Position, bool)          // the connecting client's last position
	StationPosition(call string) (filter.Position, bool) // any station's last position
}
```

Pass `nil` when no positional state is available; such filters then simply do
not match.

For `q//I` analytics, a Context can also implement `IGateContext.KnownIGate`.
The caller owns the one-hour qAR/qAr entry history; the filter package does not
maintain a global station cache.

Supported filter classes: `a` (area), `b` (budlist, exact), `d` (digipeater),
`e` (entry station), `f` (friend range), `g` (group/message-to), `m` (my
range), `o`/`os` (object/strict object), `p` (prefix), `q` (q-construct),
`r` (range), `s` (symbol, three layers), `t` (type, incl. `t/c` CWOP),
`u` (unproto destination). Each term may be negated with a leading `-`.

---

## qConstruct

Apply the APRS-IS `q`-construct algorithm: rewrite the `q`-path, detect loops
and duplicate logins, and decide whether a packet should be dropped.

```go
import "github.com/APRSCN/aprsutils/qConstruct"

cfg := &qConstruct.QConfig{
	ServerLogin:    "MYSRV",
	ClientLogin:    "N0CALL",
	ConnectionType: qConstruct.ConnectionVerified,
	IsVerified:     true,
}

res, err := qConstruct.QConstruct(p, cfg)
if err != nil || res.ShouldDrop || res.IsLoop {
	// drop the packet
	return
}

// Splice the new path back into the raw line.
raw, err = qConstruct.Replace(raw, p.To, res.Path)
```

`ConnectionType` selects the handling rules for `ConnectionDirectUDP`,
`ConnectionUnverified`, `ConnectionVerifiedClientOnly`, `ConnectionVerified`,
`ConnectionOutboundServer`, `ConnectionCorePeer`, `ConnectionSendOnly` and
`ConnectionClientOnly`. Use verified `ConnectionSendOnly` for authenticated
uploads without a return path (qAO or qAo). `ConnectionDirectUDP` implements
the aprsc datagram behaviour (qAU).

Server implementations can pass a `TransitPolicy` to `QConstructWithPolicy`
to reject unverified traffic and consult other verified local logins. These
two options moved out of the unpublished workspace version of `QConfig` so
that its released v1.4.4 field set and comparability are preserved. For
example, `qConstruct.QConstructWithPolicy(p, cfg, qConstruct.TransitPolicy{DisallowUnverified: true, IsLocalLogin: logins.Contains})`
uses the current login registry for this packet. The ordinary `QConstruct`
entry point applies the zero policy.

`QResult` reports the rewritten `Path`, whether the packet `ShouldDrop` (with a
`DropReason`) and whether it is a routing loop (`IsLoop`).

`Replace` rewrites only the header (path) segment of the raw line, leaving the
payload untouched.

---

## client

An APRS-IS client supporting two transports:

- **TCP** — a persistent stream: login handshake, packet receive loop,
  heartbeat and (optional) automatic reconnect.
- **UDP** — "submit" mode: each datagram is prefixed with the login line so the
  server can authenticate and inject packets independently. There is no receive
  loop in UDP mode.

```go
import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"github.com/APRSCN/aprsutils/client"
)

ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
defer stop()

c := client.NewClient(
	"MYCALL", "<passcode>",     // replace with your callsign and passcode
	client.IGate, client.TCP,   // mode, protocol
	"rotate.aprs.net", 14580,   // host, port
	client.WithFilter("r/33/-96/100"),
	client.WithHandler(func(packet string) {
		fmt.Println("RX:", packet)
	}),
)

if err := c.ConnectContext(ctx); err != nil {
	log.Fatal(err)
}
defer c.Close()

if err := c.SendPacket("MYCALL>APRS:>hello from aprsutils"); err != nil {
	log.Print(err)
}

c.Wait() // block until the client is closed
```

### Modes and protocols

```go
client.Fullfeed // receive everything (no filter)
client.IGate    // receive filtered traffic (use WithFilter)
client.ReadOnly // reject outgoing business packets; control traffic still allowed

client.TCP      // persistent stream
client.UDP      // submit-only datagrams
```

### Options

| Option | Effect |
|---|---|
| `WithLogger(l)` | Use a custom `aprsutils.Logger`. |
| `WithHandler(fn)` | Callback for each received packet (TCP). |
| `WithSoftwareAndVersion(name, ver)` | Advertise software name/version in the login line. |
| `WithFilter(spec)` | Request a filter except in Fullfeed mode. |
| `WithRetryTimes(n)` | Attempts after each TCP session ends; default 5, `0` disables. |
| `WithBufSize(n)` | Reader bytes, clamped to 16–8194; does not change line limits. |
| `WithDialTimeout(d)` | Dial deadline; default 10 seconds. |
| `WithLoginTimeout(d)` | Entire TCP login handshake deadline; default 15 seconds. |
| `WithReadTimeout(d)` | Deadline per received line; default 90 seconds. |
| `WithWriteTimeout(d)` | Deadline per send; default 10 seconds. |
| `WithRequireVerified(true)` | Reject an unverified logresp; used by APRSGo uplinks. |
| `WithKeepAlive(idle, interval, count)` | Configure TCP socket keepalive. |
| `WithLocalAddr(v4, v6)` | Bind a source address for each remote address family. |
| `WithDialContext(fn)` | Supply a cancellable dialler, for example for Linux SCTP. |
| `WithStreamTransport(fn)` | Wrap the stream before login, for example for TLS. |
| `WithServerIDCheck(fn)` | Validate the announced server identity before forwarding traffic. |
| `WithStreamFraming(f)` | Replace text login, reads and heartbeats with a framed stream protocol. |
| `WithInvalidPacketHandler(fn)` | Observe rejected incoming packet lines. |
| `WithTrafficHandler(fn)` | Observe actual transport bytes, including control/framing and partial I/O. |

Timeout options accept positive durations; zero/negative values retain defaults.

### Lifecycle and callbacks

TCP `Connect`/`ConnectContext` returns only after a matching, valid `logresp`.
Unverified logins are accepted unless `WithRequireVerified(true)` is set. UDP
Connect only opens a local submit socket; there is no remote login acknowledgement.
An initial failure ends that Client: create a new one for another initial attempt.

The `ConnectContext` context owns the **entire lifetime**, including retries;
cancelling it closes the active socket and interrupts dial/login/I/O. `Close`
requests shutdown without waiting. `Wait` returns after shutdown and all owned
workers exit; call it from the supervising goroutine. Retry exhaustion also ends
the Client. There is no replay of packets lost during disconnects.

Packet handlers execute serially in the receive worker and must return promptly.
They may call `Close`, but must not call `Wait` on their own Client. Traffic
handlers can execute on send and receive paths concurrently: keep them short,
synchronise their state, and do not call methods on that Client from them.

`SendPacket` expects unterminated content, adds CRLF, and enforces the 510-byte
business packet limit. `#` control lines may contain up to 8192 bytes. Embedded
CR/LF/NUL is rejected. Complete writes increment sent-packet counters; a partial
write ends that session. TCP may reconnect; UDP failures close the Client.

### Transferring a verified full feed

A supervisor can call `PauseInput(ctx)` from outside the handlers on a verified
full feed with retries disabled and no transport wrapper. A binary framer must
implement `PausableFraming`. Drain outgoing writes, keep the returned
`StreamState` private, and duplicate the socket for the replacement process.
The state records the original endpoints and unread input. Transfer the framer's
own sequence state separately. The JSON representation omits `Conn`.

The replacement supplies its inherited socket in `Conn` and calls
`AdoptStream(ctx, state)` on a fresh, equivalently configured client. It checks
the identity and endpoints, then consumes pending bytes before reading the
socket. Only transfer state from a trusted process. Never run two readers on
the same socket. On rollback, discard the copy and invoke the release callback
on the original client. The adopter owns its socket only after success.

### Accessors

`Callsign`, `Filter`, `Mode`, `Protocol`, `Host`, `Port`, `Up`, `Uptime`,
`Server` (upstream software banner), `ServerID` (upstream callsign from the
`logresp` line), `RemoteAddr` (resolved IP:port of the current session) and
`GetStats` (byte/packet counters and rates), `ResetStats`, and `LastError`.
`LastError` preserves the first transport failure of the latest established
session and clears on a successful reconnect. Inspect the returned error from
an initial Connect failure directly. Library byte rates use one-second windows;
APRSGo's server metrics use their own minute windows.

---

## Testing

```sh
go test ./...
go test -race ./...
go vet ./...
```

## License

See [LICENSE](LICENSE).
