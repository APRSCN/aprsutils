package wire

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestResumeAgainBeforeReplayedInputIsDrained(t *testing.T) {
	input := []byte("a\n" + strings.Repeat("b", 71) + "\n")
	r := NewReader(strings.NewReader("socket\r\n"), 16)
	r.Resume(input)
	if s, err := r.ReadLine(MaxPacketLength); err != nil || s != "a" {
		t.Fatalf("first line: %q %v", s, err)
	}
	pending := r.Pending(nil)
	if !bytes.Equal(pending, input[2:]) {
		t.Errorf("only %d of %d unread bytes saved", len(pending), len(input)-2)
	}
	if r.BytesRead() != 0 {
		t.Error("replay counted as network traffic")
	}
	r.Resume(pending)
	if s, err := r.ReadLine(MaxPacketLength); err != nil || s != strings.Repeat("b", 71) {
		t.Fatalf("second line: %q %v", s, err)
	}
	if s, err := r.ReadLine(MaxPacketLength); err != nil || s != "socket" {
		t.Fatalf("fresh input: %q %v", s, err)
	}
	if r.BytesRead() != 8 {
		t.Fatalf("network byte count %d", r.BytesRead())
	}
}

func TestSwitchToBinaryKeepsPrefetchedBytes(t *testing.T) {
	data := []byte{2, 0, 0, 4, 3, 2, 13, 10, 3}
	for _, ending := range []string{"\r", "\n", "\r\n"} {
		prefix := "#is2 hello v=1" + ending + "user first pass -1" + ending + "# preamble\x02" + ending
		for _, size := range []int{16, 32, 8192} {
			r := NewReader(bytes.NewReader(append([]byte(prefix), data...)), size)
			if _, err := r.ReadLine(MaxCommandLength); err != nil {
				t.Fatal(err)
			}
			discarded := 0
			if err := r.SwitchToBinary(2, MaxCommandLength, func() { discarded++ }); err != nil || discarded != 2 {
				t.Fatalf("discarded %d: %v", discarded, err)
			}
			got, err := io.ReadAll(r)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("binary payload: %x %v", got, err)
			}
		}
	}
	if err := NewReader(strings.NewReader("line\n\x02"), 16).SwitchToBinary(2, 4, nil); !errors.Is(err, ErrTooLong) {
		t.Fatalf("preamble limit: %v", err)
	}
}

func TestResumeAfterPartialLinePreservesValidation(t *testing.T) {
	for _, prefix := range []string{"AB", "A\x00B"} {
		r := NewReader(strings.NewReader(prefix), 16)
		if _, err := r.ReadLine(100); !errors.Is(err, io.EOF) {
			t.Fatal(err)
		}
		next := NewReader(strings.NewReader("C\nnext\n"), 16)
		next.Resume(r.Pending(nil))
		s, err := next.ReadLine(100)
		if prefix == "AB" && (err != nil || s != "ABC") || prefix != "AB" && !errors.Is(err, ErrInvalidLine) {
			t.Fatalf("partial input %q: %q %v", prefix, s, err)
		}
		if s, err = next.ReadLine(100); err != nil || s != "next" {
			t.Fatal("lost next record")
		}
	}
}

func TestResumeCommandAcrossBufferGrowth(t *testing.T) {
	command := strings.Repeat("C", MaxCommandLength)
	for _, split := range []int{0, 1, MaxPacketLength, 511, 512, 513, 4096, MaxCommandLength} {
		first := NewReader(strings.NewReader(command[:split]), 128*1024)
		if _, err := first.ReadLine(MaxCommandLength); !errors.Is(err, io.EOF) {
			t.Fatalf("split %d: %v", split, err)
		}
		tail := command[split:] + "\r\nok\r\n"
		next := NewReader(strings.NewReader(tail), 128*1024)
		next.Resume(first.Pending(nil))
		if got, err := next.ReadLine(MaxCommandLength); got != command || err != nil {
			t.Fatalf("split %d, resumed %d bytes: %v", split, len(got), err)
		}
		if got, err := next.ReadLine(MaxCommandLength); got != "ok" || err != nil {
			t.Fatalf("split %d, next line %q: %v", split, got, err)
		}
		if n := first.BytesRead() + next.BytesRead(); n != uint64(len(command)+6) {
			t.Fatalf("split %d, network byte count %d", split, n)
		}
	}
}

func FuzzResumeBinary(f *testing.F) {
	f.Add([]byte("first\r\n\x02\x00\x00\x04test\x03"), uint8(2), uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, first, second uint8) {
		if len(data) > 2*MaxCommandLength {
			t.Skip()
		}
		a := min(int(first), len(data))
		b := min(int(second), len(data)-a)
		r := NewReader(bytes.NewReader(data[a:]), 16)
		r.Resume(data[:a])
		seen := make([]byte, b)
		if _, err := io.ReadFull(r, seen); err != nil {
			t.Fatal(err)
		}
		r.Resume(r.Pending(seen))
		replay, err := io.ReadAll(r)
		if err != nil || !bytes.Equal(replay, data) {
			t.Fatalf("replay changed %d bytes: %v", len(data), err)
		}
	})
}
