package parser

import "testing"

func TestRoutingIdentifiers(t *testing.T) {
	for _, path := range []string{"DIGI-", "DIGI--1", "DIGI-000", "DIGI-0", "DIGI-01", "DIGI-111*", "-A*", "WIDE1-1**", "qAR,DIGI-0", "qAR,AA--1", "qAR,12345678901234567890123456789XYZ"} {
		if p, err := Parse("SRC>APRS," + path + ":>test"); err == nil || p.To != "" {
			t.Errorf("accepted invalid path %q", path)
		}
	}
	for _, path := range []string{"WIDE1-1*,WIDE2-2", "TCPIP*,qAC,IGATE-12", "qAR,IGATE-A", "qAS,20010db800000000000000000000abcd", "qAS,FFFFFFFF"} {
		if _, err := Parse("EL-111>APRS-0," + path + ":>test"); err != nil {
			t.Errorf("valid path %q: %v", path, err)
		}
	}
}
