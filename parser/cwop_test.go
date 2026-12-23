package parser

import "testing"

func TestCWOPSourceClassification(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"CW1234>APRS:>status", true},
		{"DW1>APRS:!6028.51N/02505.68E#", true},
		{"EW1234>APRS:}INNER>DST,NET,GATE:>status", true},
		{"OUTER>APRS:}CW1234>DST,NET,GATE:>status", false},
		{"FW1234>APRS:>status", false},
		{"CW1234-1>APRS:>status", false},
		{"CW123A>APRS:>status", false},
	} {
		p, err := Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.PacketType.Has(TypeCWOP); got != tc.want {
			t.Errorf("%s: CWOP=%v, want %v", tc.raw, got, tc.want)
		}
	}
}
