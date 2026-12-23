package aprsutils

import "strings"

const key = 0x73e2

// Passcode calculates the APRS-IS checksum of a callsign, ignoring its SSID.
func Passcode(callsign string) int {
	rootCall, _, _ := strings.Cut(callsign, "-")
	rootCall = strings.ToUpper(rootCall)
	rootCall = rootCall[:min(len(rootCall), 9)]
	hash := key
	data := []byte(rootCall)
	length := len(data)

	for i := 0; i < length; i += 2 {
		hash ^= int(data[i]) << 8
		if i+1 < length {
			hash ^= int(data[i+1])
		}
	}

	return hash & 0x7fff
}
