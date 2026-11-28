package graph

import "testing"

func TestWholeToInt(t *testing.T) {
	cases := []struct {
		in, want any
	}{
		{200.0, int64(200)},
		{1.803618393e9, int64(1803618393)},
		{-3.0, int64(-3)},
		{0.5, 0.5},
		{1e300, 1e300},
		{"200", "200"},
		{true, true},
	}
	for _, c := range cases {
		if got := wholeToInt(c.in); got != c.want {
			t.Errorf("wholeToInt(%v) = %#v, want %#v", c.in, got, c.want)
		}
	}
}
