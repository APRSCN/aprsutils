package client

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func pipeClient(t *testing.T, serve func(net.Conn), options ...Option) *Client {
	t.Helper()
	local, remote := net.Pipe()
	serverDone := make(chan struct{})
	go func() { defer close(serverDone); defer remote.Close(); serve(remote) }()
	options = append(options, func(c *Client) {
		c.dialContext = func(context.Context, string, string) (net.Conn, error) { return local, nil }
	})
	c := NewClient("TEST", "29939", Fullfeed, TCP, "unused", 10152, options...)
	t.Cleanup(func() {
		c.Close()
		_ = local.Close()
		_ = remote.Close()
		wait := make(chan struct{})
		go func() { c.Wait(); close(wait) }()
		select {
		case <-wait:
		case <-time.After(time.Second):
			t.Error("client cleanup blocked")
		}
		select {
		case <-serverDone:
		case <-time.After(time.Second):
			t.Error("fake server cleanup blocked")
		}
	})
	return c
}

func acceptLogin(conn net.Conn, response string) {
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = bufio.NewReader(conn).ReadString('\n')
	_, _ = io.WriteString(conn, response)
}

func TestConnectWaitsForMatchingVerifiedLogresp(t *testing.T) {
	for _, tc := range []struct {
		name, response string
		wantError      bool
	}{
		{"verified", "# fake banner\r\n# logresp TEST verified, server FAKEUP\r\n", false},
		{"with adjunct", "# fake banner\r\n# logresp TEST verified, server FAKEUP, adjunct filter r/0/0/1 active\r\n", false},
		{"UDP and adjunct", "# fake banner\r\n# logresp TEST verified, server FAKEUP UDP, adjunct\r\n", false},
		{"misplaced separator", "# logresp TEST verified, server FAKEUP,, adjunct\r\n", true},
		{"invalid login echo", "# logresp TE\u017fT verified, server FAKEUP\r\n", true},
		{"unverified", "# logresp TEST unverified, server FAKEUP\r\n", true},
		{"wrong login", "# logresp OTHER verified, server FAKEUP\r\n", true},
		{"invalid status", "# logresp TEST notverified, server FAKEUP\r\n", true},
		{"invalid server", "# logresp TEST verified, server bad/server\r\n", true},
		{"data before login", "SRC>APRS:>premature\r\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := pipeClient(t, func(conn net.Conn) { acceptLogin(conn, tc.response); _, _ = io.Copy(io.Discard, conn) }, WithRetryTimes(0), WithRequireVerified(true))
			err := c.Connect()
			if (err != nil) != tc.wantError {
				t.Fatalf("Connect error = %v", err)
			}
			if tc.wantError {
				if c.Up() || !errors.Is(err, ErrLogin) {
					t.Fatalf("invalid login state: up=%v err=%v", c.Up(), err)
				}
			} else if !c.Up() || c.ServerID() != "FAKEUP" || c.Server() != "fake banner" {
				t.Fatal("login metadata was not published")
			}
		})
	}
}

func TestLoginAndFirstPacketShareReadBuffer(t *testing.T) {
	packets := make(chan string, 1)
	c := pipeClient(t, func(conn net.Conn) {
		acceptLogin(conn, "# logresp TEST verified, server FAKEUP\r\nSRC>APRS:>first packet\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}, WithRetryTimes(0), WithHandler(func(p string) { packets <- p }))
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	select {
	case p := <-packets:
		if p != "SRC>APRS:>first packet" {
			t.Fatal(p)
		}
	case <-time.After(time.Second):
		t.Fatal("first packet lost after logresp")
	}
}

func TestCloseInterruptsDial(t *testing.T) {
	entered := make(chan struct{})
	c := NewClient("TEST", "29939", Fullfeed, TCP, "unused", 10152, func(c *Client) {
		c.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		}
	})
	defer c.Close()
	finished := make(chan error, 1)
	go func() { finished <- c.Connect() }()
	<-entered
	c.Close()
	select {
	case err := <-finished:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("dial cancellation: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close did not interrupt dial")
	}
	c.Wait()
}

func TestLoginTimeoutAndReadTimeout(t *testing.T) {
	for _, stage := range []string{"login", "receive"} {
		t.Run(stage, func(t *testing.T) {
			c := pipeClient(t, func(conn net.Conn) {
				response := ""
				if stage == "receive" {
					response = "# logresp TEST verified, server FAKEUP\r\n"
				}
				acceptLogin(conn, response)
				_, _ = io.Copy(io.Discard, conn)
			}, WithRetryTimes(0), WithLoginTimeout(50*time.Millisecond), WithReadTimeout(50*time.Millisecond))
			err := c.Connect()
			if stage == "login" {
				var ne net.Error
				if !errors.As(err, &ne) || !ne.Timeout() {
					t.Fatalf("expected login timeout: %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { c.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("timeout did not finish client")
			}
			if c.Up() {
				t.Fatal("timed out session still up")
			}
		})
	}
}

type observedWriteConn struct {
	net.Conn
	writing chan struct{}
}

func (c *observedWriteConn) Write(p []byte) (int, error) {
	if !strings.HasPrefix(string(p), "user ") {
		select {
		case c.writing <- struct{}{}:
		default:
		}
	}
	return c.Conn.Write(p)
}

func TestBlockedWriteEndsByTimeoutOrClose(t *testing.T) {
	for _, cancel := range []bool{false, true} {
		t.Run(map[bool]string{false: "timeout", true: "close"}[cancel], func(t *testing.T) {
			writing := make(chan struct{}, 1)
			release := make(chan struct{})
			defer close(release)
			c := pipeClient(t, func(conn net.Conn) { acceptLogin(conn, "# logresp TEST verified, server FAKEUP\r\n"); <-release }, WithRetryTimes(0), WithWriteTimeout(50*time.Millisecond))
			baseDial := c.dialContext
			c.dialContext = func(ctx context.Context, n, a string) (net.Conn, error) {
				conn, err := baseDial(ctx, n, a)
				return &observedWriteConn{Conn: conn, writing: writing}, err
			}
			if err := c.Connect(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- c.SendPacket("SRC>APRS:>blocked") }()
			<-writing
			if cancel {
				c.Close()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("blocked write succeeded")
				}
			case <-time.After(time.Second):
				t.Fatal("blocked writer retained the state lock")
			}
			if c.Up() {
				t.Fatal("failed write left session up")
			}
		})
	}
}

func TestReadOnlyNeverUploadsPackets(t *testing.T) {
	next := make(chan string, 1)
	c := pipeClient(t, func(conn net.Conn) {
		acceptLogin(conn, "# logresp TEST verified, server FAKEUP\r\n")
		line, _ := bufio.NewReader(conn).ReadString('\n')
		next <- line
		_, _ = io.Copy(io.Discard, conn)
	}, WithRetryTimes(0), func(c *Client) { c.mode = ReadOnly })
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := c.SendPacket("SRC>APRS:>must not upload"); !errors.Is(err, ErrReadOnly) {
		t.Fatal(err)
	}
	if err := c.SendPacket("# probe"); err != nil {
		t.Fatal(err)
	}
	select {
	case line := <-next:
		if line != "# probe\r\n" {
			t.Fatalf("read-only leaked %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("probe missing")
	}
}

func TestParentCancellationStopsLiveClient(t *testing.T) {
	c := pipeClient(t, func(conn net.Conn) {
		acceptLogin(conn, "# logresp TEST verified, server FAKEUP\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}, WithRetryTimes(0))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("parent cancellation did not stop live client")
	}
}

func TestClientReconnectsWithFreshSessionMetadata(t *testing.T) {
	var servers sync.WaitGroup
	var calls int
	packets := make(chan string, 1)
	release := make(chan struct{})
	dropFirst := make(chan struct{})
	var firstOnce sync.Once
	endFirst := func() { firstOnce.Do(func() { close(dropFirst) }) }
	c := NewClient("TEST", "29939", Fullfeed, TCP, "unused", 10152, WithRetryTimes(1), WithRequireVerified(true), WithHandler(func(p string) { packets <- p }), func(c *Client) {
		c.retryDelay = time.Millisecond
		c.dialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			calls++
			attempt := calls
			local, remote := net.Pipe()
			servers.Go(func() {
				defer remote.Close()
				if attempt == 1 {
					acceptLogin(remote, "# logresp TEST verified, server FIRST\r\n")
					<-dropFirst
					return
				}
				acceptLogin(remote, "# logresp TEST verified, server SECOND\r\nSRC>APRS:>after reconnect\r\n")
				<-release
			})
			return local, nil
		}
	})
	defer func() { endFirst(); close(release); c.Close(); c.Wait(); servers.Wait() }()
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	endFirst()
	select {
	case p := <-packets:
		if p != "SRC>APRS:>after reconnect" || c.ServerID() != "SECOND" {
			t.Fatalf("reconnect state: %q %q", p, c.ServerID())
		}
	case <-time.After(time.Second):
		t.Fatal("reconnection did not deliver packet")
	}
}

func TestUDPWriteFailureEndsLifetime(t *testing.T) {
	local, remote := net.Pipe()
	defer remote.Close()
	c := NewClient("TEST", "29939", Fullfeed, UDP, "unused", 8080,
		WithWriteTimeout(50*time.Millisecond), func(c *Client) {
			c.dialContext = func(context.Context, string, string) (net.Conn, error) { return local, nil }
		})
	defer c.Close()
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	if err := c.SendPacket("SRC>APRS:>blocked"); err == nil {
		t.Fatal("write without a receiver succeeded")
	}
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("failed UDP socket retained maintenance workers")
	}
}
