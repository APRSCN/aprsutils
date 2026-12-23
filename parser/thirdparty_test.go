package parser

import (
	"strings"
	"testing"
)

func TestThirdPartyDecodedFields(t *testing.T) {
	for _, tc := range []struct {
		body string
		kind PacketType
	}{
		{"!6013.69NR02450.97E&", TypePosition},
		{";MEETING  *111111z6013.69N/02450.97E&", TypeObject},
		{")MEETING!6013.69N/02450.97E&", TypeItem},
		{":DEST     :hello{42", TypeMessage},
	} {
		raw := "OUTER>APRS,RF,qAR,GATE:}MIDDLE>DST,NET,GATE:}INNER>DST,NET,GATE:" + tc.body
		p, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if p.Raw != raw || p.From != "OUTER" || p.To != "APRS" || strings.Join(p.Path, ",") != "RF,qAR,GATE" {
			t.Fatalf("outer header lost: %+v", p)
		}
		if !p.PacketType.Has(tc.kind) || !p.PacketType.Has(TypeThirdParty) {
			t.Errorf("missing inner type for %q: %v", tc.body, p.PacketType)
		}
		if tc.kind != TypeMessage && (!p.HasPosition || p.Lat < 60 || p.Lon < 24) {
			t.Errorf("inner position lost: %+v", p)
		}
		if tc.kind == TypeMessage && (p.Addressee != "DEST" || p.MessageText != "hello" || p.MsgNo != "42") {
			t.Errorf("inner message lost: %+v", p)
		}
		if tc.kind.Has(TypeObject|TypeItem) && p.ObjectName != "MEETING" {
			t.Errorf("inner object name = %q", p.ObjectName)
		}
	}
}

func TestThirdPartyOpaqueBody(t *testing.T) {
	for _, body := range []string{"}blah blah", "}text:more", "}TOOLONGSOURCE>DST,NET,GATE:>opaque"} {
		p, err := Parse("OUTER>APRS:" + body)
		if err != nil || p.SubPacket != nil || p.PacketType.Has(TypeThirdParty) {
			t.Errorf("opaque %q: parsed=%+v, err=%v", body, p, err)
		}
	}
}
