package qConstruct

import (
	"strings"
	"testing"

	"github.com/APRSCN/aprsutils/parser"
)

// Expected paths follow aprsc tests 20qconstr-verified and 22qconstr-uplink.
func TestAPRSCQPaths(t *testing.T) {
	for _, tc := range []struct {
		path, want string
		typ        ConnectionType
		login, ip  string
	}{
		{"DIGI1*,N5CAL-1,I", "DIGI1*,qAR,N5CAL-1", ConnectionVerified, "N5CAL-1", ""},
		{"DIGI1*,IGATE,I", "DIGI1*,qAr,IGATE", ConnectionVerified, "N5CAL-1", ""},
		{"DIGI1*,qAR", "DIGI1*,qAS,N5CAL-1", ConnectionVerified, "N5CAL-1", ""},
		{"DIGI1*,IGATE,I", "DIGI1*,qAo,IGATE", ConnectionVerifiedClientOnly, "N5CAL-1", ""},
		{"DIGI1*,IGATE,I", "DIGI1*,qAr,IGATE", ConnectionOutboundServer, "FAKEUP", "127.0.0.1"},
		{"", "qAS,7F000001", ConnectionOutboundServer, "FAKEUP", "127.0.0.1"},
		{"", "qAS,20010DB8000000000000000000001234", ConnectionOutboundServer, "FAKEUP", "2001:db8::1234"},
		{"DIGI1*,qAI,FOOBAR", "DIGI1*,qAI,FOOBAR,N5CAL-1,TESTING", ConnectionVerified, "N5CAL-1", ""},
		{"qAI,FOOBAR,N5CAL-1", "qAI,FOOBAR,N5CAL-1,TESTING", ConnectionVerified, "N5CAL-1", ""},
		{"qAI,FOOBAR", "qAI,FOOBAR,FAKEUP,TESTING", ConnectionOutboundServer, "FAKEUP", "::1"},
		{"qAI,FOOBAR,FAKEUP", "qAI,FOOBAR,FAKEUP,TESTING", ConnectionOutboundServer, "FAKEUP", "::1"},
		{"qAI,FOOBAR", "qAI,FOOBAR,TESTING", ConnectionCorePeer, "PEER", "::1"},
		{"DIGI1*,qAS,OLD,OLD2", "DIGI1*,TCPIP*,qAU,TESTING", ConnectionDirectUDP, "N5CAL-1", ""},
		{"DIGI1,TESTING,DIGI1*,qAR,IGATE", "DIGI1,TESTING,DIGI1*,qAR,IGATE", ConnectionVerified, "N5CAL-1", ""},
		{"qAR,20010DB8000000000000000000001234", "qAR,20010DB8000000000000000000001234", ConnectionVerified, "N5CAL-1", ""},
	} {
		raw := "SRC>APRS"
		if tc.path != "" {
			raw += "," + tc.path
		}
		raw += ":>test"
		cfg := &QConfig{ServerLogin: "TESTING", ClientLogin: tc.login, IsVerified: true, ConnectionType: tc.typ, RemoteIP: tc.ip}
		got, drop, loop := run(t, raw, cfg)
		if drop || loop || got != tc.want {
			t.Errorf("type %d path %q -> %q (drop=%v loop=%v), want %q", tc.typ, tc.path, got, drop, loop, tc.want)
		}
	}
}

func TestQRejectsMalformedAndLocalLoops(t *testing.T) {
	cfg := verifiedCfg("")
	policy := TransitPolicy{IsLocalLogin: func(call string) bool { return call == "MYC4LL-5" }}
	for _, path := range []string{"I", "qAC,OTHER", "WIDE1-1,TCPIP*,qAC,OTHER", "qOC,OTHER", "qAI,N5CAL-1,M0RE", "qAI,MYC4LL-5,N5CAL-1", "qAI,A,A", "qAU,SRC", "qZZ,OTHER", "qAR,GATES*", "qAR," + strings.Repeat("A", 31)} {
		p, err := parser.Parse("SRC>APRS," + path + ":>test")
		if err != nil {
			continue
		}
		r, err := QConstructWithPolicy(p, cfg, policy)
		if err == nil && !r.ShouldDrop {
			t.Errorf("accepted invalid Q path %q", path)
		}
	}
	if _, err := QConstruct(parser.Parsed{}, nil); err == nil {
		t.Fatal("nil config accepted")
	}
}

func TestQTransitPolicyIsPerCall(t *testing.T) {
	cfg := QConfig{ServerLogin: "TESTING", ClientLogin: "HUB", ConnectionType: ConnectionOutboundServer}
	// The released configuration is comparable, including as a map key
	names := map[QConfig]string{cfg: "regional"}
	p, err := parser.Parse("SRC>APRS,TCPXX*,qAX,OTHER:>test")
	if err != nil {
		t.Fatal(err)
	}
	strict, err := QConstructWithPolicy(p, &cfg, TransitPolicy{DisallowUnverified: true})
	if err != nil || !strict.ShouldDrop {
		t.Fatalf("unverified transit accepted: %+v %v", strict, err)
	}
	ordinary, err := QConstruct(p, &cfg)
	if err != nil || ordinary.ShouldDrop || names[cfg] != "regional" {
		t.Fatalf("policy changed a subsequent call: %+v %v", ordinary, err)
	}
}

func TestQUsesConfiguredProtocolForNewPaths(t *testing.T) {
	cfg := verifiedCfg("")
	cfg.QProtocolID = "Z"
	got, drop, _ := run(t, "SRC>APRS:>test", cfg)
	if drop || got != "qZS,N5CAL-1" {
		t.Fatalf("got %q, drop %v", got, drop)
	}
}

func TestQTypeProcessingPreservesProtocolID(t *testing.T) {
	for _, tc := range []struct {
		from, path, want string
		typ              ConnectionType
	}{
		{"SRC", "qOR,N5CAL-1", "qOo,N5CAL-1", ConnectionVerifiedClientOnly},
		{"SRC", "qOr,OTHER", "qOo,OTHER", ConnectionVerifiedClientOnly},
		{"SRC", "TCPIP*,qOC,N5CAL-1", "TCPIP*,qOO,N5CAL-1", ConnectionVerifiedClientOnly},
		{"SRC", "qOS,OTHER", "qOO,OTHER", ConnectionVerifiedClientOnly},
		{"SRC", "qOI,OTHER", "qOI,OTHER,N5CAL-1,TESTING", ConnectionVerified},
		{"N5CAL-1", "qOI,N5CAL-1", "qOI,N5CAL-1,TESTING", ConnectionVerified},
		{"SRC", "qOF,OTHER", "qOF,OTHER", ConnectionVerifiedClientOnly},
	} {
		cfg := &QConfig{ServerLogin: "TESTING", ClientLogin: "N5CAL-1", QProtocolID: "O",
			IsVerified: true, ConnectionType: tc.typ, DisallowOtherProtocols: true}
		got, drop, loop := run(t, tc.from+">APRS,"+tc.path+":>test", cfg)
		if drop || loop || got != tc.want {
			t.Errorf("%s -> %s (drop=%v loop=%v), want %s", tc.path, got, drop, loop, tc.want)
		}
	}
}

func FuzzQConstruct(f *testing.F) {
	for _, raw := range []string{"SRC>APRS:>test", "SRC>APRS,IGATE,I:>test", "SRC>APRS,qAI,20010DB8000000000000000000000001:>test"} {
		f.Add(raw, uint8(3))
	}
	f.Fuzz(func(t *testing.T, raw string, typ uint8) {
		p, err := parser.Parse(raw)
		if err != nil {
			return
		}
		before := strings.Join(p.Path, ",")
		_, _ = QConstruct(p, &QConfig{ServerLogin: "TESTING", ClientLogin: "IGATE", IsVerified: true, ConnectionType: ConnectionType(typ % 8), RemoteIP: "::1"})
		if strings.Join(p.Path, ",") != before {
			t.Fatal("Q processing mutated caller path")
		}
	})
}
