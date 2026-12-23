package aprsutils_test

import (
	"testing"

	"github.com/APRSCN/aprsutils"
	"github.com/APRSCN/aprsutils/parser"
)

func TestLoginAndTraceIdentifiers(t *testing.T) {
	for _, address := range []string{"7F000001", "20010db8000000000000000000000001", "deadbeef"} {
		if aprsutils.ValidateLoginCallsign(address) || !aprsutils.ValidateQIdentifier(address) {
			t.Errorf("address not confined to a Q trace: %q", address)
		}
	}
	for _, login := range []string{"N0CALL-9", "CALL-IS", "A0G81111", "DEADBEEF1"} {
		if !aprsutils.ValidateLoginCallsign(login) || !aprsutils.ValidateQIdentifier(login) {
			t.Errorf("invalid login: %q", login)
		}
	}
}

func TestCallsignGrammar(t *testing.T) {
	for _, s := range []string{"A", "ABC-12", "N0A-b", "ABCD12345", "OH2-RELAY"} {
		if !aprsutils.ValidateCallsign(s) {
			t.Errorf("rejected %q", s)
		}
	}
	for _, s := range []string{"", "-ABC", "ABC-", "ABC--1", "N0A-1-2", "ABCD123456", "AB\n", "K1ABC", "Aſ9"} {
		if aprsutils.ValidateCallsign(s) {
			t.Errorf("admitted %q", s)
		}
		if p, _ := parser.Parse(s + ">APRS:>invalid"); p.To != "" {
			t.Errorf("published invalid origin %q", s)
		}
	}
}
