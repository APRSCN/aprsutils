package filter

import (
	"strings"
	"testing"
)

func TestWildcardBoundaries(t *testing.T) {
	for _, tc := range []struct {
		pattern, call string
		want          bool
	}{
		{"*", "A", true},
		{"", "A", false},
		{"A*A", "A", false},
		{"A*A", "AA", true},
		{"*AB*BC", "ABC", false},
		{"A**B*C", "axxbBC", true},
		{"A**B*C", "AXBCX", false},
		{"**B**", "aBc", true},
		{"*A*A", "bAaa", true},
		{"a*B", "AABX", false},
		{"A*B", "xAB", false},
	} {
		if got := matchWild(tc.pattern, tc.call); got != tc.want {
			t.Errorf("%q on %q = %v, want %v", tc.pattern, tc.call, got, tc.want)
		}
	}
}

// Compare the allocation-free matcher to a small independent recurrence
// over ASCII callsigns. A star consumes zero or more bytes.
func FuzzWildcard(f *testing.F) {
	f.Add("A**B*C", "A12BBBC")
	f.Add("SRC*", "src01")
	f.Add("*A*A", "A")
	f.Fuzz(func(t *testing.T, p, call string) {
		if len(p) > 24 || len(call) > 24 || p == "" {
			return
		}
		for _, s := range []string{p, call} {
			for i := range len(s) {
				if s[i] >= 128 {
					return
				}
			}
		}
		u, v := strings.ToUpper(p), strings.ToUpper(call)
		match := make([]bool, len(v)+1)
		match[0] = true
		for i := range len(u) {
			if u[i] == '*' {
				for j := 1; j < len(match); j++ {
					match[j] = match[j] || match[j-1]
				}
			} else {
				for j := len(v); j > 0; j-- {
					match[j] = match[j-1] && u[i] == v[j-1]
				}
				match[0] = false
			}
		}
		if got := matchWild(p, call); got != match[len(v)] {
			t.Fatalf("%q on %q = %v", p, call, got)
		}
	})
}
