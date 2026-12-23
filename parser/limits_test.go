package parser

import (
	"strings"
	"testing"

	"github.com/APRSCN/aprsutils/wire"
)

func TestPacketLengthBoundary(t *testing.T) {
	prefix := "SRC>APRS:>"
	packet := prefix + strings.Repeat("x", wire.MaxPacketLength-len(prefix))
	for _, ending := range []string{"", "\n", "\r", "\r\n"} {
		if _, err := Parse(packet + ending); err != nil {
			t.Fatal(err)
		}
		if _, err := Parse(packet + "x" + ending); err == nil {
			t.Fatal("oversize packet accepted")
		}
	}
	for _, packet := range []string{"SRC>APRS:>a\x00b", "SRC>APRS:>a\rb", "SRC>APRS:>a\nb"} {
		if _, err := Parse(packet); err == nil {
			t.Fatal("embedded delimiter accepted")
		}
	}
}

func TestThirdPartyDepthAndOptions(t *testing.T) {
	packet := strings.Repeat("SRC>APRS:}", MaxThirdPartyDepth) + "SRC>INVALIDDEST:>hello"
	if _, err := Parse(packet); err == nil {
		t.Fatal("destination validation unexpectedly disabled")
	}
	p, err := Parse(packet, WithDisableToCallsignValidate())
	if err != nil {
		t.Fatal(err)
	}
	depth := 0
	for p.SubPacket != nil {
		depth++
		p = *p.SubPacket
	}
	if depth != MaxThirdPartyDepth {
		t.Fatalf("depth = %d", depth)
	}
	if _, err := Parse("SRC>APRS:}"+packet, WithDisableToCallsignValidate()); err == nil {
		t.Fatal("excessive nesting accepted")
	}
}

func FuzzParseBounded(f *testing.F) {
	f.Add("SRC>APRS:>hello")
	f.Add("SRC>APRS:}INNER>APRS:>hello")
	f.Add("OUTER>APRS:}INNER>DST,NET,GATE:!6013.69N/02450.97E&")
	f.Add("SRC>GPSMV:$GPRMC,184649,A,3832.7107,S,05844.1957,W")
	f.Add("SRC>GPSOD7:$GPGLL,9000.1,N,18000.1,E")
	f.Add("SRC>APRS:}blah blah")
	f.Fuzz(func(t *testing.T, s string) { _, _ = Parse(s, WithDisableToCallsignValidate()) })
}
