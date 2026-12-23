package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/APRSCN/aprsutils"
	"github.com/APRSCN/aprsutils/wire"
)

// ErrHandoff marks an incompatible or already paused stream.
var ErrHandoff = errors.New("incompatible stream handoff")

// StreamState describes a verified full feed at a packet boundary. Keep both
// the socket and metadata private. An adopting process supplies its copy of
// Conn separately and uses the same configuration and framing state.
type StreamState struct {
	Conn     net.Conn  `json:"-"`
	Local    string    `json:"local"`
	Remote   string    `json:"remote"`
	Call     string    `json:"call"`
	Server   string    `json:"server"`
	ServerID string    `json:"server_id"`
	Since    time.Time `json:"since"`
	Binary   bool      `json:"binary"`
	Pending  []byte    `json:"pending,omitempty"`
}

type inputPause struct {
	ready, resume chan struct{}
	pending       []byte
}

// PausableFraming reports the bytes consumed by an interrupted Receive.
// PendingFrame runs on the read worker only after a timeout. Implementations
// must include the frame header and omit any previously completed messages.
type PausableFraming interface {
	StreamFraming
	PendingFrame() []byte
}

func (c *Client) canTransfer() bool {
	_, framed := c.framing.(PausableFraming)
	return c.protocol == TCP && c.mode == Fullfeed && c.retryTimes == 0 && c.requireVerified &&
		c.wrapStream == nil && (c.framing == nil || framed)
}

// PauseInput stops the receive worker and keepalives for a verified full feed
// without retries or a transport wrapper. It waits for any active packet
// handler to return, so handlers must not call it. The caller must drain its
// own sends before duplicating Conn. On success, call the returned release
// function to resume after an abandoned handoff. Close also unblocks workers.
func (c *Client) PauseInput(ctx context.Context) (StreamState, func(), error) {
	if err := ctx.Err(); err != nil {
		return StreamState{}, nil, err
	}
	c.mu.Lock()
	if !c.up || c.conn == nil || c.closed {
		c.mu.Unlock()
		return StreamState{}, nil, ErrClosed
	}
	p := &inputPause{ready: make(chan struct{}), resume: make(chan struct{})}
	if !c.canTransfer() || !c.inputPause.CompareAndSwap(nil, p) {
		c.mu.Unlock()
		return StreamState{}, nil, ErrHandoff
	}
	state := StreamState{Conn: c.conn, Local: c.conn.LocalAddr().String(), Remote: c.conn.RemoteAddr().String(),
		Call: c.callsign, Server: c.server, ServerID: c.serverID, Since: c.uptime, Binary: c.framing != nil}
	c.mu.Unlock()

	release := sync.OnceFunc(func() { close(p.resume) })
	if err := state.Conn.SetReadDeadline(time.Now()); err != nil {
		c.inputPause.CompareAndSwap(p, nil)
		release()
		return StreamState{}, nil, err
	}
	select {
	case <-p.ready:
		state.Pending = p.pending
		return state, release, nil
	case <-c.done:
		release()
		return StreamState{}, nil, ErrClosed
	case <-ctx.Done():
		release()
		return StreamState{}, nil, ctx.Err()
	}
}

func (c *Client) pauseReader(s session, readErr error) bool {
	p := c.inputPause.Load()
	if p == nil {
		return false
	}
	var partial []byte
	if readErr != nil {
		var timeout net.Error
		if !errors.As(readErr, &timeout) || !timeout.Timeout() {
			return false
		}
		if c.framing != nil {
			partial = c.framing.(PausableFraming).PendingFrame()
		}
	}
	// Wait for any outstanding heartbeat. Future ticks see inputPause
	c.pulseMu.Lock()
	c.pulseMu.Unlock()
	p.pending = s.reader.Pending(partial)
	close(p.ready)
	select {
	case <-p.resume:
	case <-c.done:
	}
	s.reader.Resume(p.pending)
	c.inputPause.CompareAndSwap(p, nil)
	return true
}

// AdoptStream starts a fresh client on a trusted socket previously captured
// with PauseInput. It checks endpoint, login, framing and server identity,
// skips a second login and replays unread bytes before reading the socket.
// On success the client owns Conn until Close or cancellation of ctx. On
// failure the caller retains ownership. Never use untrusted state or sockets.
func (c *Client) AdoptStream(ctx context.Context, saved StreamState) error {
	if !c.canTransfer() || saved.Conn == nil || saved.Call != c.callsign || !aprsutils.ValidateCallsign(saved.ServerID) ||
		saved.Local != saved.Conn.LocalAddr().String() || saved.Remote != saved.Conn.RemoteAddr().String() ||
		saved.Binary != (c.framing != nil) || saved.Since.IsZero() || len(saved.Pending) > 3*wire.MaxCommandLength+2 {
		return ErrHandoff
	}
	return c.start(ctx, func() (session, error) {
		if c.verifyServerID != nil {
			if err := c.verifyServerID(saved.Conn, saved.ServerID); err != nil {
				return session{}, fmt.Errorf("verify inherited server ID: %w", err)
			}
		}
		if err := saved.Conn.SetDeadline(time.Time{}); err != nil {
			return session{}, err
		}
		c.applyKeepAlive(saved.Conn)
		reader := wire.NewReader(saved.Conn, c.bufSize)
		reader.Resume(saved.Pending)
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.closed || c.ctx.Err() != nil {
			return session{}, ErrClosed
		}
		c.conn, c.up, c.uptime = saved.Conn, true, saved.Since
		c.server, c.serverID = saved.Server, saved.ServerID
		return session{conn: saved.Conn, reader: reader}, nil
	})
}
