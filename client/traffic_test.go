package client

import (
	"bufio"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTrafficCountsMixedTerminatorsReadAheadAndPartialInput(t *testing.T) {
	var tx, rx atomic.Int64
	login := make(chan string, 1)
	packets := make(chan string, 1)
	finish := make(chan struct{})
	var once sync.Once
	release := func() { once.Do(func() { close(finish) }) }
	defer release()
	payload := "# logresp TEST verified, server REF\r\n# keepalive\rSRC>APRS:>hello\nunfinished"
	c := pipeClient(t, func(conn net.Conn) {
		line, _ := bufio.NewReader(conn).ReadString('\n')
		login <- line
		_, _ = io.WriteString(conn, payload)
		<-finish
	}, WithRetryTimes(0), WithHandler(func(packet string) { packets <- packet }), WithTrafficHandler(func(sent, received int) { tx.Add(int64(sent)); rx.Add(int64(received)) }))
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-packets:
	case <-time.After(time.Second):
		t.Fatal("buffered packet missing")
	}
	release()
	c.Wait()
	wantTX := len(<-login)
	got := c.GetStats()
	if got.TotalRecvBytes != uint64(len(payload)) || got.TotalSentBytes != uint64(wantTX) || got.PacketsReceived != 1 {
		t.Fatal(got)
	}
	if tx.Load() != int64(wantTX) || rx.Load() != int64(len(payload)) {
		t.Fatal(tx.Load(), rx.Load())
	}
}

type shortWriteConn struct{ net.Conn }

func (c shortWriteConn) Write(p []byte) (int, error) { return 3, nil }

func TestTrafficCountsPartialWriteWithoutSuccessfulPacket(t *testing.T) {
	var tx atomic.Int64
	c := pipeClient(t, func(conn net.Conn) {
		acceptLogin(conn, "# logresp TEST verified, server REF\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}, WithRetryTimes(0), WithTrafficHandler(func(sent, received int) { tx.Add(int64(sent)) }))
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	before := tx.Load()
	c.mu.Lock()
	c.conn = shortWriteConn{c.conn}
	c.mu.Unlock()
	if err := c.SendPacket("SRC>APRS:>hello"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	c.Wait()
	if got := c.GetStats(); got.PacketsSent != 0 || got.TotalSentBytes != uint64(before+3) || tx.Load() != before+3 {
		t.Fatal(got)
	}
}
