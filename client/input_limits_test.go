package client

import (
	"bufio"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/APRSCN/aprsutils/wire"
)

func TestCompleteOversizedPacketClosesLinkWithoutDelivery(t *testing.T) {
	packets := make(chan string, 1)
	served := make(chan struct{})
	c := pipeClient(t, func(conn net.Conn) {
		defer close(served)
		acceptLogin(conn, "# logresp TEST verified, server FAKEUP\r\n")
		prefix := "SRC>APRS:>"
		_, _ = io.WriteString(conn, prefix+strings.Repeat("x", wire.MaxPacketLength+1-len(prefix))+"\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}, WithRetryTimes(0), WithHandler(func(raw string) { packets <- raw }))
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-served:
	case <-time.After(time.Second):
		t.Fatal("complete 511-byte packet did not close the link")
	}
	c.Wait()
	if !errors.Is(c.LastError(), wire.ErrTooLong) {
		t.Fatalf("close reason = %v", c.LastError())
	}
	select {
	case raw := <-packets:
		t.Fatalf("oversized packet delivered: %q", raw)
	default:
	}
}

func TestOverlongServerInputClosesLink(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	result := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			result <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		r := bufio.NewReader(conn)
		if _, err := r.ReadString('\n'); err != nil {
			result <- err
			return
		}
		_, _ = io.WriteString(conn, "# logresp TEST verified, server FAKEUP\r\n")
		_, _ = io.WriteString(conn, strings.Repeat("x", wire.MaxCommandLength+1))
		_, err = r.ReadByte()
		result <- err
	}()
	c := NewClient("TEST", "29939", Fullfeed, TCP, "127.0.0.1", ln.Addr().(*net.TCPAddr).Port, WithRetryTimes(0))
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("client sent data after invalid input")
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			t.Fatal("client did not close oversized input")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("fake server did not finish")
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("client lifecycle did not finish")
	}
}
