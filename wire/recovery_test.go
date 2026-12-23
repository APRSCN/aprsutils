package wire

import (
	"errors"
	"strings"
	"testing"
)

func TestInvalidLineDiscardsWholeRecord(t *testing.T) {
	for _, ending := range []string{"\r", "\n", "\r\n"} {
		r := NewReader(strings.NewReader("BAD\x00SRC>APRS:>must not become packet"+ending+"NEXT"+ending), 16)
		if line, err := r.ReadLine(MaxPacketLength); line != "" || !errors.Is(err, ErrInvalidLine) {
			t.Fatalf("invalid record: %q, %v", line, err)
		}
		if line, err := r.ReadLine(MaxPacketLength); line != "NEXT" || err != nil {
			t.Fatalf("next record: %q, %v", line, err)
		}
	}
	r := NewReader(strings.NewReader("\x00"+strings.Repeat("x", MaxPacketLength)+"\n"), 16)
	if _, err := r.ReadLine(MaxPacketLength); !errors.Is(err, ErrTooLong) {
		t.Fatalf("invalid input bypassed length limit: %v", err)
	}
}
