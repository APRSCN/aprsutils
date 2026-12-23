package qConstruct

import (
	"strings"
	"testing"

	"github.com/APRSCN/aprsutils/parser"
)

func TestSendOnlyPath(t *testing.T) {
	config := QConfig{ClientLogin: "GATE", ServerLogin: "NODE", ConnectionType: ConnectionSendOnly, IsVerified: true, DisallowOtherProtocols: true}
	for _, tc := range []struct{ packet, want string }{
		{"GATE>APRS:>direct", "TCPIP*,qAO,NODE"},
		{"GATE>APRS,TCPIP*:>direct", "TCPIP*,qAO,NODE"},
		{"GATE>APRS,WIDE1-1:>local", "TCPIP*,qAO,NODE"},
		{"GATE>APRS,TCPIP*,qAI,GATE:>direct", "TCPIP*,qAO,NODE"},
		{"SRC>APRS,WIDE1*,GATE,I:>legacy", "WIDE1*,qAo,GATE"},
		{"SRC>APRS,WIDE1*,qAR,GATE:>gated", "WIDE1*,qAo,GATE"},
		{"SRC>APRS,qAo,GATE:>gate", "qAo,GATE"},
		{"SRC>APRS,WIDE1*,qAR,OTHER:>indirect", "WIDE1*,qAO,GATE"},
		{"SRC>APRS:>indirect", "qAO,GATE"},
		{"SRC>APRS,qAZ,GATE:>local command", ""},
		{"SRC>APRS,qAI,OTHER,GATE:>second trace", ""},
		{"SRC>APRS,qAR,NODE:>loop", ""},
		{"GATE>APRS,qBR,GATE:>wrong network", ""},
		{"SRC>APRS,I:>bad legacy", ""},
	} {
		t.Run(tc.packet, func(t *testing.T) {
			p, err := parser.Parse(tc.packet)
			if err != nil {
				t.Fatal(err)
			}
			result, err := QConstruct(p, &config)
			if err != nil || result.ShouldDrop != (tc.want == "") || !result.ShouldDrop && strings.Join(result.Path, ",") != tc.want {
				t.Fatalf("result %+v, error %v, want %q", result, err, tc.want)
			}
		})
	}
}
