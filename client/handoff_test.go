package client

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestPausedInputResumesPartialText(t *testing.T) {
	for _, adopt := range []bool{true, false} {
		name := "rollback"
		if adopt {
			name = "replacement"
		}
		t.Run(name, func(t *testing.T) {
			peer := make(chan net.Conn, 1)
			packets := make(chan string, 2)
			opts := []Option{WithRetryTimes(0), WithRequireVerified(true), WithHandler(func(packet string) { packets <- packet })}
			c := pipeClient(t, func(conn net.Conn) {
				acceptLogin(conn, "# upstream 1\r\n# logresp TEST verified, server HUB\r\n")
				peer <- conn
				_, _ = io.Copy(io.Discard, conn)
			}, opts...)
			if err := c.ConnectContext(t.Context()); err != nil {
				t.Fatal(err)
			}
			remote := <-peer
			const prefix = "SRC>APRS,qAR,GATE:>part"
			if _, err := io.WriteString(remote, prefix); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			state, release, err := c.PauseInput(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer release()
			if string(state.Pending) != prefix || state.ServerID != "HUB" || state.Server != "upstream 1" {
				t.Fatalf("unexpected state: %+v", state)
			}
			if _, _, err := c.PauseInput(ctx); !errors.Is(err, ErrHandoff) {
				t.Fatalf("second pause: %v", err)
			}
			if adopt {
				// net.Pipe has no descriptor. A fresh pipe with the same
				// addresses simulates the socket in the new process
				c.Close()
				c.Wait()
				state.Conn, remote = net.Pipe()
				defer remote.Close()
				next := NewClient("TEST", "29939", Fullfeed, TCP, "unused", 10152, opts...)
				wrong := state
				wrong.ServerID = "not a callsign"
				if err := next.AdoptStream(ctx, wrong); !errors.Is(err, ErrHandoff) {
					t.Fatalf("bad identity: %v", err)
				}
				wrong = state
				wrong.Remote = "other server"
				if err := next.AdoptStream(ctx, wrong); !errors.Is(err, ErrHandoff) {
					t.Fatalf("bad endpoint: %v", err)
				}
				if err := next.AdoptStream(ctx, state); err != nil {
					t.Fatal(err)
				}
				defer func() { next.Close(); next.Wait() }()
				if next.ServerID() != "HUB" || !next.Uptime().Equal(state.Since) {
					t.Fatal("lost uplink identity or connection time")
				}
			} else {
				release()
			}
			if err := remote.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(remote, "ial\r\nABC>APRS:>next\r\n"); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{prefix + "ial", "ABC>APRS:>next"} {
				select {
				case got := <-packets:
					if got != want {
						t.Fatalf("got %q want %q", got, want)
					}
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				}
			}
		})
	}
}

func TestCancelPauseDuringHandler(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	c := pipeClient(t, func(conn net.Conn) {
		acceptLogin(conn, "# logresp TEST verified, server HUB\r\nSRC>APRS:>blocking\r\n")
		_, _ = io.Copy(io.Discard, conn)
	}, WithRequireVerified(true), WithRetryTimes(0), WithHandler(func(string) { close(started); <-finish }))
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer close(finish)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("handler did not start")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, _, err := c.PauseInput(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected pause result: %v", err)
	}
}
