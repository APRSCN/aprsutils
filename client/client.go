package client

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/APRSCN/aprsutils"
)

// Mode controls feed selection and whether business packets may be sent.
type Mode string

const (
	// Fullfeed requests all traffic without a client filter.
	Fullfeed Mode = "fullfeed"
	// IGate selects a user-filtered stream with packet submission.
	IGate Mode = "igate"
	// ReadOnly prevents business packet submission on the link.
	ReadOnly Mode = "ro"
)

// Protocol selects TCP streaming or UDP submission.
type Protocol string

const (
	// TCP selects the stream client, with an optional custom dialler.
	TCP Protocol = "tcp"
	// UDP selects the send-only datagram client.
	UDP Protocol = "udp"
)

// Stats contains cumulative traffic and the most recent per-second rate sample.
type Stats struct {
	TotalSentBytes  uint64
	TotalRecvBytes  uint64
	CurrentSentRate uint64
	CurrentRecvRate uint64
	PacketsSent     uint64
	PacketsReceived uint64
	ConnectionTime  time.Duration
	LastActivity    time.Time
}

// Client owns one connection lifecycle, including optional reconnect attempts.
// Use NewClient; the zero value is not ready to connect.
type Client struct {
	trafficHandler       func(sentBytes, receivedBytes int)
	invalidPacketHandler func(error)
	lastError            error // guarded by mu; first transport failure of latest session
	callsign             string
	passcode             string
	filter               string
	mode                 Mode
	protocol             Protocol
	host                 string
	port                 int
	uptime               time.Time
	up                   bool
	retryTimes           int
	logger               aprsutils.Logger
	handler              func(packet string)
	server               string // server software banner
	serverID             string // server callsign from logresp
	software             string
	version              string

	conn    net.Conn
	bufSize int

	readTimeout     time.Duration
	dialTimeout     time.Duration
	loginTimeout    time.Duration
	writeTimeout    time.Duration
	retryDelay      time.Duration
	requireVerified bool
	dialContext     func(context.Context, string, string) (net.Conn, error)
	wrapStream      func(context.Context, net.Conn) (net.Conn, error)
	verifyServerID  func(net.Conn, string) error
	framing         StreamFraming

	// TCP keepalive parameters for the connection. When kaEnable is true they
	// are applied to the connected TCP socket so a dead idle peer is detected.
	kaEnable   bool
	kaIdle     time.Duration
	kaInterval time.Duration
	kaCount    int

	// localAddrV4 / localAddrV6 optionally bind the local source address used
	// for outbound connections, selected by the remote address family. Empty
	// means let the OS choose.
	localAddrV4 string
	localAddrV6 string

	// udpLogin prefixes each UDP submit datagram; unused for TCP.
	udpLogin string

	// mu protects lifecycle state. The separate write lock serialises
	// writes without blocking Close
	mu         sync.Mutex
	writeMu    sync.Mutex
	pulseMu    sync.Mutex
	inputPause atomic.Pointer[inputPause]
	ctx        context.Context
	cancel     context.CancelFunc
	parentStop func() bool
	done       chan struct{}
	closed     bool
	started    bool
	wg         sync.WaitGroup

	// I/O updates cumulative totals and window accumulators. updateStats
	// publishes the rates once a second.
	totalSentBytes  atomic.Uint64
	totalRecvBytes  atomic.Uint64
	packetsSent     atomic.Uint64
	packetsReceived atomic.Uint64
	currentSent     atomic.Uint64 // bytes sent in the current 1s window
	currentRecv     atomic.Uint64 // bytes received in the current 1s window
	currentSentRate atomic.Uint64 // last computed send rate (bytes/s)
	currentRecvRate atomic.Uint64 // last computed recv rate (bytes/s)
	lastActivity    atomic.Int64  // unix nanoseconds of last send/recv (0 = none)

	// statsMu guards lastStatsUpdate, which is normally touched only by the
	// single updateStats goroutine but may also be reset by ResetStats.
	statsMu         sync.Mutex
	lastStatsUpdate time.Time
}

// Callsign returns the configured login identity.
func (c *Client) Callsign() string {
	return c.callsign
}

// Filter returns the requested filter expression.
func (c *Client) Filter() string {
	return c.filter
}

// Mode returns the configured feed mode.
func (c *Client) Mode() Mode {
	return c.mode
}

// Protocol returns the configured transport.
func (c *Client) Protocol() Protocol {
	return c.protocol
}

// Host returns the configured remote host before address resolution.
func (c *Client) Host() string {
	return c.host
}

// Port returns the configured remote service port.
func (c *Client) Port() int {
	return c.port
}

// Uptime returns the start time of the last established session, or zero before
// connection.
func (c *Client) Uptime() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.uptime
}

// Up reports whether the client currently has an established session.
func (c *Client) Up() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.up
}

// Server returns the server software banner obtained during login.
func (c *Client) Server() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.server
}

// ServerID returns the upstream server's callsign, parsed from its logresp
// line (empty until login completes).
func (c *Client) ServerID() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.serverID
}

// RemoteAddr returns the resolved remote address of the active connection
// (e.g. "44.135.0.1:10152"), or "" if not connected. Unlike Host(), which is
// the configured (possibly DNS) hostname, this reflects the actual IP a
// rotating DNS name resolved to for the current session.
func (c *Client) RemoteAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return ""
	}
	return c.conn.RemoteAddr().String()
}

// LocalAddr returns the address used for the active connection or an
// empty string while disconnected
func (c *Client) LocalAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil || c.conn.LocalAddr() == nil {
		return ""
	}
	return c.conn.LocalAddr().String()
}

// GetStats returns the current statistics
func (c *Client) GetStats() Stats {
	if c == nil {
		return Stats{}
	}

	s := Stats{
		TotalSentBytes:  c.totalSentBytes.Load(),
		TotalRecvBytes:  c.totalRecvBytes.Load(),
		CurrentSentRate: c.currentSentRate.Load(),
		CurrentRecvRate: c.currentRecvRate.Load(),
		PacketsSent:     c.packetsSent.Load(),
		PacketsReceived: c.packetsReceived.Load(),
	}

	// Connection time (only meaningful while up).
	c.mu.Lock()
	up, uptime := c.up, c.uptime
	c.mu.Unlock()
	if up && !uptime.IsZero() {
		s.ConnectionTime = time.Since(uptime)
	}

	if na := c.lastActivity.Load(); na != 0 {
		s.LastActivity = time.Unix(0, na)
	}

	return s
}

// ResetStats resets all statistics to zero
func (c *Client) ResetStats() {
	c.totalSentBytes.Store(0)
	c.totalRecvBytes.Store(0)
	c.packetsSent.Store(0)
	c.packetsReceived.Store(0)
	c.currentSent.Store(0)
	c.currentRecv.Store(0)
	c.currentSentRate.Store(0)
	c.currentRecvRate.Store(0)

	c.statsMu.Lock()
	c.lastStatsUpdate = time.Now()
	c.statsMu.Unlock()
}

// Option configures a Client before its first connection attempt.
type Option func(*Client)

// WithLogger replaces the default logger.
func WithLogger(logger aprsutils.Logger) Option {
	return func(c *Client) {
		c.logger = logger
	}
}

// WithInvalidPacketHandler lets a relay count and skip complete, malformed
// data lines. A framing overflow or authentication error still closes the link.
func WithInvalidPacketHandler(handler func(error)) Option {
	return func(c *Client) { c.invalidPacketHandler = handler }
}

// WithHandler runs handler in the TCP receive worker. It must return promptly
// and must not call Wait on the same Client; it may call Close.
func WithHandler(handler func(packet string)) Option {
	return func(c *Client) {
		c.handler = handler
	}
}

// WithSoftwareAndVersion sets the software identity in the login line.
func WithSoftwareAndVersion(software string, version string) Option {
	return func(c *Client) {
		c.software = software
		c.version = version
	}
}

// WithFilter requests a server-side filter, except in Fullfeed mode.
func WithFilter(filter string) Option {
	return func(c *Client) {
		c.filter = filter
	}
}

// WithRetryTimes sets how many times the client tries to reconnect itself
// after the link drops. Set it to 0 to disable internal reconnection entirely:
// in that mode the client does not reconnect on its own, and when the link
// drops it releases Wait() so an external supervisor can dial a fresh
// connection (see Wait for the full contract).
func WithRetryTimes(retryTimes int) Option {
	return func(c *Client) {
		c.retryTimes = retryTimes
	}
}

// WithBufSize requests a reader buffer size in bytes, clamped to wire limits.
func WithBufSize(bufSize int) Option {
	return func(c *Client) {
		c.bufSize = bufSize
	}
}

// WithReadTimeout sets the per-read deadline applied while receiving from the
// server. A zero or negative value keeps the built-in default.
func WithReadTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.readTimeout = d
		}
	}
}

// WithKeepAlive enables TCP keepalive on the connection: probing starts after
// the socket has been idle for idle, probes are sent every interval, and the
// link is dropped after count failed probes. It has no effect on UDP.
func WithKeepAlive(idle, interval time.Duration, count int) Option {
	return func(c *Client) {
		c.kaEnable = true
		c.kaIdle = idle
		c.kaInterval = interval
		c.kaCount = count
	}
}

// WithLocalAddr binds the local source address for outbound connections. v4 is
// used when connecting to an IPv4 remote, v6 for IPv6; either may be empty to
// let the OS choose for that family.
func WithLocalAddr(v4, v6 string) Option {
	return func(c *Client) {
		c.localAddrV4 = v4
		c.localAddrV6 = v6
	}
}

// NewClient creates a new APRS client
func NewClient(
	callsign string, passcode string,
	mode Mode, protocol Protocol,
	host string, port int,
	options ...Option,
) *Client {
	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		ctx: ctx, cancel: cancel,
		dialTimeout: 10 * time.Second, loginTimeout: 15 * time.Second,
		writeTimeout: 10 * time.Second, readTimeout: 90 * time.Second, retryDelay: time.Second,
		callsign:        callsign,
		passcode:        passcode,
		mode:            mode,
		protocol:        protocol,
		host:            host,
		port:            port,
		software:        aprsutils.Name,
		version:         aprsutils.Version,
		done:            make(chan struct{}),
		lastStatsUpdate: time.Now(),
	}

	if callsign == "" {
		c.callsign = "N0CALL"
	}

	c.logger = aprsutils.NewLogger()

	c.handler = c.handlePacket

	c.retryTimes = 5

	c.bufSize = 1024

	for _, option := range options {
		option(c)
	}

	return c
}

// addSentBytes includes framing, control traffic and partial writes.
func (c *Client) addSentBytes(bytes int) {
	if bytes <= 0 {
		return
	}
	c.totalSentBytes.Add(uint64(bytes))
	if c.trafficHandler != nil {
		c.trafficHandler(bytes, 0)
	}
	c.currentSent.Add(uint64(bytes))
	c.lastActivity.Store(time.Now().UnixNano())
}

// addRecvBytes includes control traffic, read-ahead and partial input.
func (c *Client) addRecvBytes(bytes int) {
	if bytes <= 0 {
		return
	}
	c.totalRecvBytes.Add(uint64(bytes))
	if c.trafficHandler != nil {
		c.trafficHandler(0, bytes)
	}
	c.currentRecv.Add(uint64(bytes))
	c.lastActivity.Store(time.Now().UnixNano())
}

// updateStats periodically updates the current rate statistics
func (c *Client) updateStats() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			now := time.Now()

			c.statsMu.Lock()
			elapsed := now.Sub(c.lastStatsUpdate).Seconds()
			c.lastStatsUpdate = now
			c.statsMu.Unlock()

			if elapsed > 0 {
				// Swap out the current-window accumulators and convert to a
				// per-second rate.
				sent := c.currentSent.Swap(0)
				recv := c.currentRecv.Swap(0)
				c.currentSentRate.Store(uint64(float64(sent) / elapsed))
				c.currentRecvRate.Store(uint64(float64(recv) / elapsed))
			}
		}
	}
}

func (c *Client) internalHandler(packet string) {
	c.packetsReceived.Add(1)
	c.handler(packet)
}

// handlePacket is the default callback when no handler was supplied.
func (c *Client) handlePacket(packet string) {
	c.logger.Debug(c.ctx, "Received packet: ", packet)
}

// WithTrafficHandler observes actual transport byte counts, including login,
// control lines and partial writes. The handler must be quick and thread-safe;
// it must not call methods on this Client.
func WithTrafficHandler(handler func(sentBytes, receivedBytes int)) Option {
	return func(c *Client) { c.trafficHandler = handler }
}
