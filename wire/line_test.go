package wire

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReadLineFraming(t *testing.T) {
	r := NewReader(strings.NewReader("first\r\nsecond\rthird\n\nlast\r"), 16)
	for _, want := range []string{"first", "second", "third", "", "last"} {
		got, err := r.ReadLine(MaxPacketLength)
		if err != nil || got != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	if _, err := r.ReadLine(MaxPacketLength); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestCommandAtBufferBoundary(t *testing.T) {
	cmd := strings.Repeat("X", MaxCommandLength)
	for _, suffix := range []string{"\r\n", "\n", "\r"} {
		r := NewReader(strings.NewReader(cmd+suffix+"next\r\n"), 128*1024)
		if r.r.Size() > MaxCommandLength {
			t.Fatalf("read buffer includes space beyond the command limit: %d", r.r.Size())
		}
		if got, err := r.ReadLine(MaxCommandLength); got != cmd || err != nil {
			t.Fatalf("boundary command length %d: %v", len(got), err)
		}
		if got, err := r.ReadLine(MaxCommandLength); got != "next" || err != nil {
			t.Fatalf("following command %q: %v", got, err)
		}
	}
}

func BenchmarkCommandReader(b *testing.B) {
	const packet = "SRC>APRS,qAR,GATE:!4903.50N/07201.75W>mobile\r\n"
	b.Run("session", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			r := NewReader(strings.NewReader(packet), 128*1024)
			if _, err := r.ReadLine(MaxCommandLength); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("packet", func(b *testing.B) {
		const n = 512
		payload := strings.Repeat(packet, n)
		source := strings.NewReader(payload)
		r := NewReader(source, 128*1024)
		b.ReportAllocs()
		for i := 0; b.Loop(); i++ {
			if i%n == 0 {
				source.Reset(payload)
			}
			if _, err := r.ReadLine(MaxCommandLength); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestReadLineLimits(t *testing.T) {
	for _, ending := range []string{"\r\n", "\n", "\r"} {
		input := strings.Repeat("a", MaxPacketLength)
		r := NewReader(strings.NewReader(input+ending), 16)
		if got, err := r.ReadLine(MaxPacketLength); got != input || err != nil {
			t.Fatalf("boundary line rejected: %v", err)
		}
	}
	for _, input := range []string{strings.Repeat("a", MaxPacketLength+1), strings.Repeat("a", MaxPacketLength+1) + "\n"} {
		r := NewReader(strings.NewReader(input), 16)
		if got, err := r.ReadLine(MaxPacketLength); got != "" || !errors.Is(err, ErrTooLong) {
			t.Fatalf("oversized line: %q, %v", got, err)
		}
	}
	for _, input := range []string{"partial", "partial\x00\n"} {
		r := NewReader(strings.NewReader(input), 16)
		if got, err := r.ReadLine(MaxPacketLength); got != "" || err == nil {
			t.Fatalf("invalid line returned content: %q, %v", got, err)
		}
	}
}

func FuzzReadLine(f *testing.F) {
	f.Add("a\r\nb\nc\r", uint16(510))
	f.Add("\x00", uint16(1))
	f.Fuzz(func(t *testing.T, input string, limit uint16) {
		bound := int(limit) % (MaxCommandLength + 1)
		r := NewReader(strings.NewReader(input), 16)
		for {
			line, err := r.ReadLine(bound)
			if len(line) > bound || strings.ContainsAny(line, "\r\n\x00") {
				t.Fatalf("invalid framed line %q", line)
			}
			if err != nil && !errors.Is(err, ErrInvalidLine) {
				return
			}
		}
	})
}
