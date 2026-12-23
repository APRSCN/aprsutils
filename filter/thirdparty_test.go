package filter

import "testing"

func TestThirdPartyFilterIdentity(t *testing.T) {
	p := mustParse(t, "OUTER>APRS,DIGI*,qAR,GATE:}MIDDLE>DST,NET,OTHER:}INNER>DST,NET,OTHER:!6013.69N/02450.97E&")
	for rule, want := range map[string]bool{
		"p/OUT": true, "b/OUTER": true, "p/IN": true, "b/INNER": true,
		"p/MID": false, "b/MIDDLE": false,
		"p/OUT -b/INNER": false, "p/IN -p/OUT": false,
		"r/60.228/24.8495/5": true, "t/p": true, "s/&": true,
		"u/APRS": true, "u/DST": false, "d/DIGI": true, "e/GATE": true,
	} {
		f, err := CompileChecked(rule)
		if err != nil {
			t.Fatal(err)
		}
		if got := f.Match(p, nil); got != want {
			t.Errorf("%s = %v, want %v", rule, got, want)
		}
	}
	obj := mustParse(t, "OUTER>APRS:}INNER>DST,NET,GATE:)MEETING!6013.69N/02450.97E&")
	for rule, want := range map[string]bool{"b/OUTER": true, "b/INNER": false, "p/IN": false, "o/MEETING": true} {
		if got := Compile(rule).Match(obj, nil); got != want {
			t.Errorf("object %s = %v, want %v", rule, got, want)
		}
	}
}
