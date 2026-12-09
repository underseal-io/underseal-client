package ckks

import (
	"reflect"
	"testing"
)

// TestWireOrder: the key parts' wire order for given inputs.
func TestWireOrder(t *testing.T) {
	for _, c := range []struct {
		order []string
		steps []int
		want  []string
	}{
		{nil, []int{1, 5, 2}, []string{"relin", "1", "2", "5"}},
		{[]string{}, []int{3}, []string{"relin", "3"}},
		{[]string{"2", "relin", "96", "1"}, []int{1, 2, 5, 96}, []string{"2", "relin", "96", "1", "5"}},
		{[]string{"16", "relin", "1", "16", "7"}, []int{1, 16}, []string{"16", "relin", "1"}},
		{[]string{"relin"}, nil, []string{"relin"}},
		{[]string{"007", "x"}, []int{7}, []string{"relin", "7"}}, // a server never sends "x"
	} {
		if got := WireOrder(c.order, c.steps); !reflect.DeepEqual(got, c.want) {
			t.Errorf("WireOrder(%q, %v) = %q, want %q", c.order, c.steps, got, c.want)
		}
	}
}
