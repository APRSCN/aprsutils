package parser

import (
	"math"
	"testing"
)

func TestNMEAPosition(t *testing.T) {
	for _, sentence := range []string{
		"GPRMC,184649,A,3832.7107,S,05844.1957,W,0.000,0.0,130909,4.5,W*62",
		"GPRMC,184649,V,3832.7107,S,05844.1957,W,0.000,0.0,130909,4.5,W",
		"GPGGA,184649,3832.7107,S,05844.1957,W,1,12,1.0,6.8,M,-32.1,M,,",
		"GPGLL,3832.7107,S,05844.1957,W,184649,A",
		"GPWPL,3832.7107,S,05844.1957,W,WAYPOINT",
		"PNTS,1,0,13,09,2009,184649,3832.7107,S,05844.1957,W,0,000,5,comment,000,1",
	} {
		p, err := Parse("SRC>GPSMV:$" + sentence)
		if err != nil {
			t.Fatal(err)
		}
		if !p.HasPosition || !p.PacketType.Has(TypeNMEA) || !p.PacketType.Has(TypePosition) ||
			math.Abs(p.Lat-(-38.54517833333333)) > 1e-8 || math.Abs(p.Lon-(-58.736595)) > 1e-8 {
			t.Errorf("%s: type=%v position=%v %f,%f", sentence, p.PacketType, p.HasPosition, p.Lat, p.Lon)
		}
		if len(p.Symbol) != 2 || p.Symbol[0] != ">" || p.Symbol[1] != "/" {
			t.Errorf("GPSMV symbol: %v", p.Symbol)
		}
	}
}

func TestNMEAMalformedPosition(t *testing.T) {
	for _, sentence := range []string{
		"GPRMO,184649,A,3832.7107,S,05844.1957,W",
		"GPRMC,184649,X,3832.7107,S,05844.1957,W",
		"GPRMC,184649,A,3832.7107,S",
		"GPGGA,,,,,,0,00,,,,,,,*66",
		"GPGLL,3860.0,N,05800.0,E", "GPGLL,9000.1,N,05800.0,E",
		"GPGLL,3800.0,N,18000.1,E", "GPGLL,3800.0,N,05800.0,N",
		"GPGLL,38NaN,N,05800.0,E", "GPGLL,381e1,N,05800.0,E",
		"GPGLL,38-1,N,05800.0,E", "GPGLL,38+1,N,05800.0,E",
	} {
		p, _ := Parse("SRC>GPSMV:$" + sentence)
		if p.HasPosition || p.PacketType.Has(TypePosition) || len(p.Symbol) != 0 {
			t.Errorf("invalid position from %q: %+v", sentence, p)
		}
	}
}

func TestNMEADestinationSymbols(t *testing.T) {
	for dst, want := range map[string]string{
		"GPSMV": ">/", "GPSMW": "?/", "SPCC30": ">/", "SYME30": ">\\",
		"GPSOD": "#\\", "GPSOD7": "#7", "GPSPA-1": "A/", "GPSLX": "x/",
		"APRS": "", "GPSC99": "", "GPSMZ": "",
	} {
		p, err := Parse("SRC>" + dst + ":$GPGLL,0000.0,N,00000.0,E")
		if err != nil || !p.HasPosition {
			t.Fatalf("%s: %v", dst, err)
		}
		got := ""
		if len(p.Symbol) == 2 {
			got = p.Symbol[0] + p.Symbol[1]
		}
		if got != want {
			t.Errorf("%s symbol=%q, want %q", dst, got, want)
		}
	}
}
