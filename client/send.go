package client

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/APRSCN/aprsutils/wire"
)

// ErrReadOnly indicates an attempted packet submission on a receive-only link.
var ErrReadOnly = errors.New("client link is read-only")

// SendPacket writes a complete CRLF line. UDP submit includes the login envelope.
// A write failure closes that session, allowing the receive owner to reconnect.
func (c *Client) SendPacket(packet string) error {
	if c.framing != nil {
		return wire.ErrInvalidLine
	}
	comment := strings.HasPrefix(packet, "#")
	if !comment {
		if c.mode == ReadOnly {
			return ErrReadOnly
		}
		if err := wire.ValidatePacket(packet); err != nil {
			return err
		}
	} else if len(packet) > wire.MaxCommandLength || strings.ContainsAny(packet, "\r\n\x00") {
		return wire.ErrInvalidLine
	}
	var count uint64
	if !comment {
		count = 1
	}
	return c.writePackets(packet+"\r\n", count)
}

// SendPackets sends complete plaintext lines in one stream write. It validates
// the whole group before handing any part to the transport.
func (c *Client) SendPackets(packets []string) error {
	if len(packets) == 0 {
		return nil
	}
	if c.mode == ReadOnly {
		return ErrReadOnly
	}
	if c.protocol != TCP || c.framing != nil {
		return errors.New("packet groups require a stream")
	}
	var b strings.Builder
	for _, p := range packets {
		if p == "" || p[0] == '#' {
			return wire.ErrInvalidLine
		}
		if err := wire.ValidatePacket(p); err != nil {
			return err
		}
		if b.Len()+len(p)+2 > wire.MaxCommandLength {
			return wire.ErrTooLong
		}
		b.WriteString(p)
		b.WriteString("\r\n")
	}
	return c.writePackets(b.String(), uint64(len(packets)))
}

// SendFrame writes one complete binary frame from the configured protocol.
// The packet count excludes control frames, which read-only links may send.
func (c *Client) SendFrame(data []byte, packets int) error {
	if c.framing == nil || c.protocol != TCP || len(data) == 0 || packets < 0 {
		return wire.ErrInvalidLine
	}
	if len(data) > wire.MaxCommandLength {
		return wire.ErrTooLong
	}
	if packets > 0 && c.mode == ReadOnly {
		return ErrReadOnly
	}
	return c.writePackets(string(data), uint64(packets))
}

func (c *Client) writePackets(line string, count uint64) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.mu.Lock()
	conn, up, login := c.conn, c.up, c.udpLogin
	c.mu.Unlock()
	if conn == nil || !up {
		return ErrClosed
	}
	if c.protocol == UDP {
		line = login + line
	}
	if err := conn.SetWriteDeadline(time.Now().Add(c.writeTimeout)); err != nil {
		c.setLastError(err)
		c.dropSession(conn)
		return err
	}
	n, err := io.WriteString(conn, line)
	c.addSentBytes(n)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		c.setLastError(err)
		c.dropSession(conn)
		return err
	}
	c.packetsSent.Add(count)
	return nil
}

func (c *Client) heartBeat() {
	interval := 5 * time.Minute
	if c.framing != nil {
		interval = 5 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-c.done:
			return
		case <-ticker.C:
			if !c.sendHeartbeat() {
				return
			}
		}
	}
}

func (c *Client) sendHeartbeat() bool {
	c.pulseMu.Lock()
	defer c.pulseMu.Unlock()
	if !c.Up() || c.inputPause.Load() != nil {
		return true
	}
	if c.framing != nil {
		return c.framing.Ping() == nil
	}
	_ = c.SendPacket(fmt.Sprintf("# %s keepalive %d", c.software, time.Now().Unix()))
	return true
}
