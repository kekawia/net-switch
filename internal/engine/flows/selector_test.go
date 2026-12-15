package flows

import "testing"

func TestIncompleteReconnectCannotWidenAnotherSelector(t *testing.T) {
	for _, s := range []Selector{
		{Line: "B", App: "unrelated"},
		{IDs: []uint64{1}, NotLine: "A"},
		{IPv6: true, App: "unrelated"},
	} {
		if err := s.Validate(); err == nil {
			t.Fatalf("accepted incomplete reconnect selector %+v", s)
		}
	}
	for _, s := range []Selector{{App: "cut"}, {App: "moved", NotLine: "A"}} {
		if err := s.Validate(); err != nil {
			t.Fatalf("refused %+v: %v", s, err)
		}
	}
}
