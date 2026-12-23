package aprsutils

import "strings"

// ValidateCallsign accepts a one to nine byte APRS-IS identifier with an
// optional alphanumeric SSID. Both parts use ASCII. As in aprsc, station and
// login identifiers may have an extended SSID.
func ValidateCallsign(callsign string) bool {
	if len(callsign) == 0 || len(callsign) > 9 {
		return false
	}
	hasSSID := false
	for i := range len(callsign) {
		c := callsign[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-' && i > 0 && i < len(callsign)-1 && !hasSSID:
			hasSSID = true
		default:
			return false
		}
	}
	return true
}

// ValidatePathCallsign checks a digipeater or network station identifier
// without the repeated marker. Unlike source and destination fields in
// aprsc, a route SSID has one or two characters and cannot start with zero.
func ValidatePathCallsign(call string) bool {
	if !ValidateCallsign(call) {
		return false
	}
	_, ssid, present := strings.Cut(call, "-")
	return !present || len(ssid) <= 2 && ssid[0] != '0'
}

// ValidateLoginCallsign checks an APRS-IS login that may appear in a Q path.
// Eight hexadecimal digits are reserved for an IPv4 trace address, even
// when the same identifier would be valid in a packet header.
func ValidateLoginCallsign(call string) bool {
	return ValidatePathCallsign(call) && !(len(call) == 8 && hexadecimal(call))
}

// ValidateQIdentifier also accepts the 32 hexadecimal digits representing
// an IPv6 address after the Q construct.
func ValidateQIdentifier(id string) bool {
	return ValidatePathCallsign(id) || len(id) == 32 && hexadecimal(id)
}

func hexadecimal(id string) bool {
	for i := range len(id) {
		c := id[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}
