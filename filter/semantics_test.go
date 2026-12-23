package filter

import (
	"testing"

	"github.com/APRSCN/aprsutils/parser"
)

func TestUsedDigipeaterPrefix(t *testing.T) {
	f := Compile("D/OH7RDA/OH9*")
	for _, tc := range []struct {
		path []string
		want bool
	}{
		{[]string{"OH7RDA", "OH8RDA*", "qAR", "IGATE"}, true},
		{[]string{"OH7RDA", "OH8RDA", "qAR", "IGATE"}, false},
		{[]string{"OH9RDA", "OH8RDA*", "qAR", "IGATE"}, true},
		{[]string{"OTHER*", "OH7RDA", "qAR", "IGATE"}, false},
		{[]string{"OTHER*", "qAR", "OH7RDA"}, false},
	} {
		if got := f.Match(&parser.Parsed{Path: tc.path}, nil); got != tc.want {
			t.Errorf("path %v: got %v", tc.path, got)
		}
	}
}

func TestRequiredSymbolOverlay(t *testing.T) {
	for _, tc := range []struct {
		spec, table string
		want        bool
	}{
		{"s//#/T", "T", true}, {"s//#/T", "N", false}, {"s//#/T", "\\", false},
		{"s//#", "T", true}, {"s//#", "N", true}, {"s//#", "\\", true}, {"s//#", "/", false},
	} {
		if got := Compile(tc.spec).Match(&parser.Parsed{Symbol: []string{"#", tc.table}}, nil); got != tc.want {
			t.Errorf("%s table %s: %v", tc.spec, tc.table, got)
		}
	}
}

func TestPositionlessPacketsUseHistoryForRange(t *testing.T) {
	p := &parser.Parsed{From: "SRC", PacketType: parser.TypeStatus}
	ctx := fixedCtx{client: &Position{Lat: 60, Lon: 25}, stations: map[string]Position{
		"SRC": {Lat: 60, Lon: 25}, "FRIEND": {Lat: 60, Lon: 25},
	}}
	for _, spec := range []string{"r/60/25/10", "a/61/24/59/26", "m/10", "f/FRIEND/10", "t/s/FRIEND/10"} {
		if !Compile(spec).Match(p, ctx) {
			t.Errorf("history did not satisfy %s", spec)
		}
		if Compile(spec).Match(p, fixedCtx{}) {
			t.Errorf("unknown location satisfied %s", spec)
		}
	}
	if p.HasPosition || Compile("t/p").Match(p, ctx) {
		t.Fatal("history changed packet type")
	}
	p.HasPosition, p.Lat, p.Lon = true, 0, 0
	if Compile("r/60/25/10").Match(p, ctx) {
		t.Fatal("history overrode an explicit position")
	}
}

type analyticsContext struct{ fixedCtx }

func (analyticsContext) KnownIGate(call string) bool { return call == "KNOWN" }

func TestQAnalyticsUsesEntryHistory(t *testing.T) {
	f := Compile("q//I")
	for _, tc := range []struct {
		q, entry string
		want     bool
	}{
		{"qAR", "NEW", true}, {"qAr", "NEW", true}, {"qAO", "NEW", false},
		{"qAC", "KNOWN", true}, {"qAS", "KNOWN", true}, {"qAS", "NEW", false},
	} {
		p := &parser.Parsed{Path: []string{tc.q, tc.entry}}
		if got := f.Match(p, analyticsContext{}); got != tc.want {
			t.Errorf("%v: got %v", p.Path, got)
		}
	}
}

func TestNonFiniteFiltersRejected(t *testing.T) {
	for _, s := range []string{"r/NaN/0/1", "r/0/Inf/1", "m/+Inf", "f/SRC/NaN", "a/NaN/0/0/0", "t/s/SRC/NaN", "t/s/SRC", "r/91/0/1", "b/", "q//unknown"} {
		if _, err := CompileChecked(s); err == nil {
			t.Errorf("accepted %q", s)
		}
	}
}
