package aprsutils

import "testing"

// Values generated with aprsc/src/passcode.c at fb006f90b7b9.
func TestPasscodeAPRSCVectors(t *testing.T) {
	for call, want := range map[string]int{
		"A": 13026, "AB": 12960, "ABC": 29088, "TEST1": 17907,
		"N0CALL": 13023, "N0CALL-10": 13023, "BG5HHP": 19645,
		"bg5hhp-7": 19645, "ABCDEFGHI": 15082, "ABCDEFGH": 29674,
	} {
		if got := Passcode(call); got != want {
			t.Errorf("Passcode(%q) = %d, want %d", call, got, want)
		}
	}
}

func TestPasscode(t *testing.T) {
	N0CALL := 13023

	withoutSSID := Passcode("N0CALL")
	withSSID := Passcode("N0CALL-10")

	if withoutSSID != N0CALL {
		t.Error("N0CALL passcode mismatch")
	}

	if withSSID != N0CALL {
		t.Error("N0CALL-10 passcode mismatch")
	}
}
