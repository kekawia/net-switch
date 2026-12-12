package harness

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// Part says which part of a run split across several CI jobs this job runs:
// Index of Count, both counted from 1. The zero Part is the whole run.
type Part struct{ Index, Count int }

// unknownSeconds is the time a case missing from the measured table counts
// for: a new case is usually a short one.
const unknownSeconds = 5.0

// ParsePart reads "k/n" with 1 <= k <= n. An empty string is the whole run.
func ParsePart(text string) (Part, error) {
	if text == "" {
		return Part{}, nil
	}
	index, count, ok := strings.Cut(text, "/")
	k, errK := strconv.Atoi(index)
	n, errN := strconv.Atoi(count)
	if !ok || errK != nil || errN != nil || n < 1 || k < 1 || k > n {
		return Part{}, fmt.Errorf("part %q: want k/n with 1 <= k <= n", text)
	}
	return Part{Index: k, Count: n}, nil
}

func (p Part) String() string {
	if p.Count == 0 {
		return "all"
	}
	return fmt.Sprintf("%d/%d", p.Index, p.Count)
}

// Pick divides cases into p.Count parts of about equal time and returns part
// p.Index, in the cases' own order. seconds holds each case's measured time;
// it only decides the balance. Every case lands in exactly one part whatever
// the table says, so a stale or missing time never drops a case.
//
// The split is the longest-first greedy one: take the cases longest first
// and give each to the part with the least time so far (ties to the lower
// part, equal times by ID), which stays within 4/3 of the best split.
func (p Part) Pick(cases []*Case, seconds map[string]float64) []*Case {
	if p.Count <= 1 {
		return cases
	}
	weight := func(c *Case) float64 {
		if s, ok := seconds[c.ID]; ok {
			return s
		}
		return unknownSeconds
	}
	order := make([]*Case, len(cases))
	copy(order, cases)
	sort.SliceStable(order, func(i, j int) bool {
		if wi, wj := weight(order[i]), weight(order[j]); wi != wj {
			return wi > wj
		}
		return order[i].ID < order[j].ID
	})
	load := make([]float64, p.Count)
	mine := map[*Case]bool{}
	for _, c := range order {
		least := 0
		for i := range load {
			if load[i] < load[least] {
				least = i
			}
		}
		load[least] += weight(c)
		if least == p.Index-1 {
			mine[c] = true
		}
	}
	var out []*Case
	for _, c := range cases {
		if mine[c] {
			out = append(out, c)
		}
	}
	return out
}
