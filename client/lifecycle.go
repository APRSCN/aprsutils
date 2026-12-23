package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/APRSCN/aprsutils"
	"github.com/APRSCN/aprsutils/wire"
)

var (
	// ErrClosed indicates that a closed client cannot start or continue an
	// operation.
	ErrClosed = errors.New("client is closed")
	// ErrStarted indicates that the client already began connecting.
	ErrStarted = errors.New("client connection already started")
	// ErrLogin marks an invalid or rejected upstream login response.
	ErrLogin = errors.New("upstream login rejected")
)

type session struct {
	conn   net.Conn
	reader *wire.Reader
}

// Connect waits for a TCP logresp, or opens a UDP submit socket. An initial
// failure ends this Client; use a new Client for another initial attempt.
func (c *Client) Connect() error { return c.ConnectContext(context.Background()) }

// ConnectContext binds the entire client lifetime, including retries, to ctx.
// Cancellation and Close interrupt dialling, login and blocked socket I/O.
func (c *Client) ConnectContext(ctx context.Context) error {
	return c.start(ctx, c.openSession)
}

func (c *Client) start(ctx context.Context, open func() (session, error)) error {
	if err := ctx.Err(); err != nil {
		c.Close()
		return err
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return ErrClosed
	}
	if c.started {
		c.mu.Unlock()
		return ErrStarted
	}
	c.started = true
	c.wg.Add(1)
	c.parentStop = context.AfterFunc(ctx, c.Close)
	c.mu.Unlock()
	defer c.wg.Done()

	s, err := open()
	if err != nil {
		c.Close()
		return err
	}
	c.wg.Go(func() { c.updateStats() })
	if c.protocol == TCP {
		c.wg.Add(2)
		go c.runSession(s)
		go func() { defer c.wg.Done(); c.heartBeat() }()
	}
	return nil
}

func (c *Client) openSession() (_ session, err error) {
	if c.protocol != TCP && c.protocol != UDP {
		return session{}, fmt.Errorf("unsupported protocol %q", c.protocol)
	}
	if !aprsutils.ValidateCallsign(c.callsign) {
		return session{}, fmt.Errorf("invalid login callsign")
	}
	login := c.loginLine()
	if len(login) > wire.MaxCommandLength || strings.ContainsAny(login, "\r\n\x00") {
		return session{}, fmt.Errorf("invalid login line")
	}
	ctx, cancel := context.WithTimeout(c.ctx, c.dialTimeout)
	conn, err := c.dial(ctx)
	if err == nil && c.protocol == TCP {
		c.applyKeepAlive(conn)
		if c.wrapStream != nil {
			raw := conn
			conn, err = c.wrapStream(ctx, raw)
			if err != nil {
				_ = raw.Close()
			}
		}
	}
	cancel()
	if err != nil {
		return session{}, err
	}
	stopClose := context.AfterFunc(c.ctx, func() { _ = conn.Close() })
	defer func() {
		stopClose()
		if err != nil {
			_ = conn.Close()
		}
	}()
	reader := wire.NewReader(conn, c.bufSize)
	banner, serverID := "", ""
	if c.protocol == TCP {
		if c.framing == nil {
			banner, serverID, err = c.handshake(conn, reader, login)
		} else {
			banner, serverID, err = c.frameHandshake(conn, reader)
		}
		if err == nil && c.verifyServerID != nil {
			err = c.verifyServerID(conn, serverID)
		}
		if err != nil {
			return session{}, err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.ctx.Err() != nil {
		return session{}, ErrClosed
	}
	c.conn, c.up, c.uptime = conn, true, time.Now()
	c.lastError = nil
	c.server, c.serverID = banner, serverID
	c.udpLogin = login + "\r\n"
	return session{conn: conn, reader: reader}, nil
}

func (c *Client) applyKeepAlive(conn net.Conn) {
	if tcp, ok := conn.(*net.TCPConn); ok && c.kaEnable {
		_ = tcp.SetKeepAliveConfig(net.KeepAliveConfig{Enable: true, Idle: c.kaIdle, Interval: c.kaInterval, Count: c.kaCount})
	}
}

func (c *Client) loginLine() string {
	pass := c.passcode
	if pass == "" {
		pass = "-1"
	}
	line := fmt.Sprintf("user %s pass %s vers %s %s", c.callsign, pass, c.software, c.version)
	if c.mode != Fullfeed && c.filter != "" {
		line += " filter " + c.filter
	}
	return line
}

type loginWriter struct {
	conn   net.Conn
	client *Client
}

// Write sends login bytes and counts the bytes accepted by the socket.
func (w loginWriter) Write(data []byte) (int, error) {
	n, err := w.conn.Write(data)
	w.client.addSentBytes(n)
	if err == nil && n != len(data) {
		err = io.ErrShortWrite
	}
	return n, err
}

func (c *Client) frameHandshake(conn net.Conn, reader *wire.Reader) (string, string, error) {
	if err := conn.SetDeadline(time.Now().Add(c.loginTimeout)); err != nil {
		return "", "", err
	}
	before := reader.BytesRead()
	banner, id, err := c.framing.Login(reader, loginWriter{conn, c})
	c.addRecvBytes(int(reader.BytesRead() - before))
	if err != nil {
		return "", "", err
	}
	if !aprsutils.ValidateCallsign(id) {
		return "", "", ErrLogin
	}
	return banner, id, conn.SetDeadline(time.Time{})
}

func (c *Client) handshake(conn net.Conn, reader *wire.Reader, login string) (banner, serverID string, err error) {
	if err = conn.SetDeadline(time.Now().Add(c.loginTimeout)); err != nil {
		return
	}
	line := login + "\r\n"
	n, err := io.WriteString(conn, line)
	c.addSentBytes(n)
	if err != nil {
		return "", "", err
	}
	if n != len(line) {
		return "", "", io.ErrShortWrite
	}
	for {
		line, err = c.readLine(reader)
		if err != nil {
			return "", "", err
		}
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "#") {
			return "", "", fmt.Errorf("%w: data before logresp", ErrLogin)
		}
		fields := strings.Fields(strings.TrimSpace(strings.TrimPrefix(line, "#")))
		if len(fields) == 0 {
			continue
		}
		if !strings.EqualFold(fields[0], "logresp") {
			if banner == "" {
				banner = strings.TrimSpace(strings.TrimPrefix(line, "#"))
			} else {
				c.logger.Debug(c.ctx, "Uplink server comment before login response, skipped")
			}
			continue
		}
		if len(fields) < 5 || !aprsutils.ValidateCallsign(fields[1]) || !strings.EqualFold(fields[1], c.callsign) || !strings.EqualFold(fields[3], "server") {
			return "", "", fmt.Errorf("%w: malformed logresp", ErrLogin)
		}
		// APRS-IS permits a comma before optional adjunct information.
		// Only the identifier participates in certificate and loop checks
		serverID = fields[4]
		if len(fields) > 5 {
			serverID = strings.TrimSuffix(serverID, ",")
		}
		if !aprsutils.ValidateCallsign(serverID) {
			return "", "", fmt.Errorf("%w: invalid server ID", ErrLogin)
		}
		status := strings.TrimSuffix(strings.ToLower(fields[2]), ",")
		if status != "verified" && status != "unverified" || c.requireVerified && status != "verified" {
			return "", "", ErrLogin
		}
		if err = conn.SetDeadline(time.Time{}); err != nil {
			return "", "", err
		}
		return banner, serverID, nil
	}
}

// runSession owns receiving and reconnection. A single loop retains ownership
// across retries, so an earlier socket can never close a later session.
func (c *Client) runSession(s session) {
	defer c.wg.Done()
	defer c.Close()
	for {
		err := c.receive(s)
		if c.ctx.Err() == nil {
			c.setLastError(err)
		}
		c.dropSession(s.conn)
		if c.ctx.Err() != nil {
			return
		}
		c.logger.Debug(c.ctx, "APRS-IS link ended: ", err)
		reconnected := false
		for attempt := 0; attempt < c.retryTimes; attempt++ {
			if !sleepContext(c.ctx, c.retryDelay) {
				return
			}
			next, err := c.openSession()
			if err != nil {
				continue
			}
			s, reconnected = next, true
			break
		}
		if !reconnected {
			return
		}
	}
}

func (c *Client) receive(s session) error {
	for {
		if err := s.conn.SetReadDeadline(time.Now().Add(c.readTimeout)); err != nil {
			return err
		}
		if c.pauseReader(s, nil) {
			continue
		}
		if c.framing != nil {
			before := s.reader.BytesRead()
			n, err := c.framing.Receive(s.reader)
			c.addRecvBytes(int(s.reader.BytesRead() - before))
			if n > 0 {
				c.packetsReceived.Add(uint64(n))
			}
			if err != nil && !c.pauseReader(s, err) {
				return err
			}
			continue
		}
		line, err := c.readLine(s.reader)
		if err != nil && c.pauseReader(s, err) {
			continue
		}
		if errors.Is(err, wire.ErrInvalidLine) && c.invalidPacketHandler != nil {
			c.invalidPacketHandler(err)
			continue
		}
		if err != nil {
			return err
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if err := wire.ValidatePacket(line); err != nil {
			if c.invalidPacketHandler != nil {
				c.invalidPacketHandler(err)
				continue
			}
			return err
		}
		c.internalHandler(line)
	}
}

func (c *Client) dropSession(conn net.Conn) {
	c.mu.Lock()
	if c.conn == conn {
		c.conn = nil
		c.up = false
	}
	c.mu.Unlock()
	_ = conn.Close()
	// UDP has no receive worker to terminate the client after a socket failure.
	if c.protocol == UDP {
		c.Close()
	}
}

// Close requests shutdown without waiting, so a packet handler may call it.
// Wait joins the client's receive and maintenance goroutines.
func (c *Client) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed, c.up = true, false
	conn, stop := c.conn, c.parentStop
	c.conn = nil
	c.cancel()
	close(c.done)
	c.mu.Unlock()
	if stop != nil {
		stop()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

// Wait returns after final disconnection or Close and all internal workers exit.
// A packet callback must not call Wait on its own Client.
func (c *Client) Wait() { <-c.done; c.wg.Wait() }

func sleepContext(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// WithRequireVerified rejects unverified TCP logresp replies when required.
func WithRequireVerified(required bool) Option {
	return func(c *Client) { c.requireVerified = required }
}

// WithDialTimeout overrides the ten-second default when d is positive.
func WithDialTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.dialTimeout = d
		}
	}
}

// WithLoginTimeout bounds the whole TCP handshake; the default is 15 seconds.
func WithLoginTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.loginTimeout = d
		}
	}
}

// WithWriteTimeout overrides the ten-second send deadline when d is positive.
func WithWriteTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.writeTimeout = d
		}
	}
}

// LastError returns the first transport failure of the latest session.
// Cleanup errors do not replace the failure that ended that session.
func (c *Client) LastError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.lastError
}

func (c *Client) setLastError(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lastError == nil {
		c.lastError = err
	}
}

func (c *Client) readLine(reader *wire.Reader) (string, error) {
	before := reader.BytesRead()
	line, err := reader.ReadLine(wire.MaxCommandLength)
	c.addRecvBytes(int(reader.BytesRead() - before))
	return line, err
}
