package filter

import (
	"strings"
	"testing"

	"github.com/APRSCN/aprsutils/parser"
)

func TestCompileCheckedRejectsInvalidFilters(t *testing.T) {
	for _, input := range []string{
		"/x", "//", "-/x", "-", "filter/x", "unknown/x",
		"p/OK /x", strings.Repeat("p/X ", MaxSpecs+1), strings.Repeat("x", MaxLength+1),
	} {
		t.Run(input[:min(len(input), 30)], func(t *testing.T) {
			if f, err := CompileChecked(input); err == nil || f != nil {
				t.Fatalf("invalid input produced filter %v, error %v", f, err)
			}
			_ = Compile(input) // The compatibility API must not panic either.
		})
	}
}

func TestCompileCheckedUppercaseAndLimits(t *testing.T) {
	f, err := CompileChecked("P/SRC -B/SRC2")
	if err != nil {
		t.Fatal(err)
	}
	if !f.Match(&parser.Parsed{From: "SRC1"}, nil) || f.Match(&parser.Parsed{From: "SRC2"}, nil) {
		t.Fatal("case-insensitive filter types or negative precedence failed")
	}
	if _, err := CompileChecked(strings.TrimSpace(strings.Repeat("p/X ", MaxSpecs))); err != nil {
		t.Fatal(err)
	}
	if _, err := CompileChecked("p/" + strings.Repeat("X", MaxLength-2)); err != nil {
		t.Fatal(err)
	}
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{"", "/x", "//", "-/x", "P/SRC", "r/60/25/100", "s//>/A", "q//I"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		legacy := Compile(s)
		_ = legacy.Match(&parser.Parsed{From: "SRC"}, nil)
		compiled, err := CompileChecked(s)
		if err == nil {
			if compiled == nil || compiled.String() != s {
				t.Fatal("successful compile lost the filter")
			}
			_ = compiled.Match(&parser.Parsed{From: "SRC"}, nil)
		}
	})
}
