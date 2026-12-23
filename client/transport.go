package client

import (
	"context"
	"io"
	"net"
)

// StreamFraming implements an alternate APRS stream protocol. Login and
// Receive run on the reader. The heartbeat worker may call Ping concurrently.
// Login must verify the remote signature and the login acknowledgement.
type StreamFraming interface {
	Login(io.Reader, io.Writer) (banner, serverID string, err error)
	Receive(io.Reader) (packets int, err error)
	Ping() error
}

// WithStreamFraming selects framed input and disables plaintext output.
func WithStreamFraming(f StreamFraming) Option {
	return func(c *Client) { c.framing = f }
}

// WithDialContext supplies a context-aware replacement for the network dialler.
// It owns local address selection and must honour cancellation and deadlines.
func WithDialContext(dial func(context.Context, string, string) (net.Conn, error)) Option {
	return func(c *Client) { c.dialContext = dial }
}

// WithStreamTransport wraps each stream before sending the login. A failure
// closes the socket. The wrapper must finish or abort when its context expires.
func WithStreamTransport(wrap func(context.Context, net.Conn) (net.Conn, error)) Option {
	return func(c *Client) { c.wrapStream = wrap }
}

// WithServerIDCheck verifies the server named in logresp before starting
// packet processing. Checks run in registration order until one fails.
// Passing nil has no effect and cannot disable an existing check
func WithServerIDCheck(check func(net.Conn, string) error) Option {
	return func(c *Client) {
		if check == nil {
			return
		}
		previous := c.verifyServerID
		if previous == nil {
			c.verifyServerID = check
			return
		}
		c.verifyServerID = func(conn net.Conn, id string) error {
			if err := previous(conn, id); err != nil {
				return err
			}
			return check(conn, id)
		}
	}
}
