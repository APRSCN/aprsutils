// Package wire defines APRS-IS line framing and input limits.
package wire

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
)

const (
	// MaxPacketLength excludes the two bytes reserved for canonical CRLF.
	MaxPacketLength = 510
	// MaxCommandLength allows a bounded login or filter command.
	MaxCommandLength = 8192
)

var (
	// ErrTooLong indicates that a configured or protocol size limit was exceeded.
	ErrTooLong = errors.New("APRS-IS line too long")
	// ErrInvalidLine indicates a forbidden delimiter in a line or packet.
	ErrInvalidLine = errors.New("APRS-IS line contains a control delimiter")
)

// Reader accepts LF, CRLF and CR line endings. ErrInvalidLine discards one
// complete line and permits another read. Other errors require connection close.
type Reader struct {
	r      *bufio.Reader
	skipLF bool
	meter  *readMeter
}

// NewReader creates a single-owner reader and clamps the buffer to the command limit.
func NewReader(r io.Reader, bufferSize int) *Reader {
	meter := &readMeter{Reader: r}
	// A terminator may arrive on the next read, even at the command limit
	return &Reader{r: bufio.NewReaderSize(meter, min(max(bufferSize, 16), MaxCommandLength)), meter: meter}
}

type readMeter struct {
	io.Reader
	bytes   uint64
	replay  []byte
	partial []byte
}

// Read reads bytes from the transport and accounts for the bytes consumed.
func (m *readMeter) Read(p []byte) (int, error) {
	if len(m.replay) > 0 {
		n := copy(p, m.replay)
		m.replay = m.replay[n:]
		if len(m.replay) == 0 {
			m.replay = nil
		}
		return n, nil
	}
	n, err := m.Reader.Read(p)
	m.bytes += uint64(n)
	return n, err
}

// BytesRead counts bytes fetched from the underlying reader, including read
// ahead and partial/error input. Like ReadLine, it has a single-goroutine owner.
func (r *Reader) BytesRead() uint64 { return r.meter.bytes }

// ReadLine returns a line without its terminator. It retains at most limit
// bytes and returns ErrTooLong as soon as the next content byte is read.
func (r *Reader) ReadLine(limit int) (string, error) {
	return r.readLine(limit, false)
}

// ReadPaddedLine tolerates leading NUL and space padding from old weather
// stations. Padding counts towards the limit and embedded NUL still fails.
func (r *Reader) ReadPaddedLine(limit int) (string, error) {
	return r.readLine(limit, true)
}

func (r *Reader) readLine(limit int, padded bool) (string, error) {
	if limit < 0 || limit > MaxCommandLength {
		return "", ErrTooLong
	}
	r.meter.partial = nil
	// Most lines fit a single packet. Retain an independent copy only
	// when an interrupted read may need to resume in a new process
	var buf [MaxPacketLength + 2]byte
	line := buf[:0]
	invalid := false
	start := 0
	for {
		b, err := r.r.ReadByte()
		if err != nil {
			r.meter.partial = bytes.Clone(line)
			return "", err
		}
		if r.skipLF {
			r.skipLF = false
			if b == '\n' {
				continue
			}
		}
		if b == '\r' || b == '\n' {
			r.skipLF = b == '\r'
			if invalid {
				return "", ErrInvalidLine
			}
			return string(line[start:]), nil
		}
		if padded && start == len(line) && (b == 0 || b == ' ') {
			start++
		} else if b == 0 {
			invalid = true
		}
		if len(line) == limit {
			return "", ErrTooLong
		}
		line = append(line, b)
	}
}

// SwitchToBinary discards only whole plaintext lines before the first
// binary frame. It keeps any bytes already read from the socket and limits
// the total preamble to prevent an unlimited stream of ignored logins.
func (r *Reader) SwitchToBinary(start byte, limit int, discarded func()) error {
	if r.skipLF {
		b, err := r.r.Peek(1)
		if err != nil {
			return err
		}
		if b[0] == '\n' {
			_, _ = r.r.Discard(1)
		}
		r.skipLF = false
	}
	begin := true
	for n := 0; n <= limit; n++ {
		b, err := r.r.Peek(1)
		if err != nil {
			return err
		}
		if begin && b[0] == start {
			return nil
		}
		_, _ = r.r.Discard(1)
		newline := b[0] == '\n' || b[0] == '\r'
		if !begin && newline && discarded != nil {
			discarded()
		}
		begin = newline
	}
	return ErrTooLong
}

// Read supplies binary frames from the same buffered connection.
func (r *Reader) Read(p []byte) (int, error) { return r.r.Read(p) }

// Pending returns a copy of a partial input line or interrupted binary frame
// followed by any unread bytes. Only the reader owner may call it
func (r *Reader) Pending(frame []byte) []byte {
	buffered, _ := r.r.Peek(r.r.Buffered())
	pending := make([]byte, 0, len(r.meter.partial)+len(frame)+len(buffered)+len(r.meter.replay))
	pending = append(pending, r.meter.partial...)
	pending = append(pending, frame...)
	pending = append(pending, buffered...)
	return append(pending, r.meter.replay...)
}

// Resume takes ownership of a Pending snapshot, replacing any previous replay
// without charging already received bytes to the network a second time.
// An LF after an already processed CR is equivalent to an empty line.
func (r *Reader) Resume(pending []byte) {
	r.meter.partial = nil
	r.skipLF = false
	r.meter.replay = pending
	r.r.Reset(r.meter)
}

// ValidatePacket checks an unterminated packet before parsing or forwarding.
func ValidatePacket(packet string) error {
	if len(packet) > MaxPacketLength {
		return ErrTooLong
	}
	if strings.ContainsAny(packet, "\x00\r\n") {
		return ErrInvalidLine
	}
	return nil
}
