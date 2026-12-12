package harness

import (
	"fmt"
	"testing"
)

func TestParsePart(t *testing.T) {
	for text, want := range map[string]Part{"": {}, "1/1": {1, 1}, "2/4": {2, 4}, "4/4": {4, 4}} {
		got, err := ParsePart(text)
		if err != nil || got != want {
			t.Errorf("ParsePart(%q) = %v, %v; want %v", text, got, err, want)
		}
	}
	for _, text := range []string{"0/4", "5/4", "4", "a/b", "1/0", "-1/2", "1/2/3"} {
		if _, err := ParsePart(text); err == nil {
			t.Errorf("ParsePart(%q) accepted", text)
		}
	}
}

func TestPartsCoverEveryCaseOnce(t *testing.T) {
	var cases []*Case
	for i := range 40 {
		cases = append(cases, &Case{ID: fmt.Sprintf("group%d.case-%02d", i%5, i)})
	}
	// Some measured, some not, some measured cases that no longer exist.
	seconds := map[string]float64{"group0.case-00": 130, "group1.case-01": 88, "group2.case-07": 50, "gone.case": 400}
	for count := 1; count <= 6; count++ {
		seen := map[string]int{}
		for index := 1; index <= count; index++ {
			part := Part{Index: index, Count: count}.Pick(cases, seconds)
			if count > 1 && len(part) == 0 {
				t.Errorf("part %d/%d is empty", index, count)
			}
			last := -1
			for _, c := range part {
				seen[c.ID]++
				at := position(cases, c)
				if at < last {
					t.Errorf("part %d/%d changed the cases' order at %s", index, count, c.ID)
				}
				last = at
			}
		}
		if len(seen) != len(cases) {
			t.Errorf("%d parts ran %d of %d cases", count, len(seen), len(cases))
		}
		for id, n := range seen {
			if n != 1 {
				t.Errorf("%d parts ran %s %d times", count, id, n)
			}
		}
	}
}

func TestPartsBalanceMeasuredTime(t *testing.T) {
	// The measured Linux times of 2026-12-11 in miniature: one long case,
	// a few medium ones and many short ones.
	seconds := map[string]float64{"a": 131, "b": 88, "c": 51, "d": 34, "e": 32, "f": 25, "g": 23, "h": 21, "i": 21}
	var cases []*Case
	for id := range seconds {
		cases = append(cases, &Case{ID: id})
	}
	for i := range 60 {
		id := fmt.Sprintf("short.%02d", i)
		seconds[id] = 3
		cases = append(cases, &Case{ID: id})
	}
	total := 0.0
	for _, s := range seconds {
		total += s
	}
	for count := 2; count <= 5; count++ {
		longest := 0.0
		for index := 1; index <= count; index++ {
			sum := 0.0
			for _, c := range (Part{Index: index, Count: count}).Pick(cases, seconds) {
				sum += seconds[c.ID]
			}
			longest = max(longest, sum)
		}
		// No part may take longer than the even share or the longest case,
		// whichever is more, plus one short case of slack.
		if bound := max(total/float64(count), 131) + 3; longest > bound {
			t.Errorf("%d parts: longest part %.0fs, want at most %.0fs", count, longest, bound)
		}
	}
}

func TestPartIsTheSameOnEveryCall(t *testing.T) {
	cases := []*Case{{ID: "x"}, {ID: "y"}, {ID: "z"}, {ID: "w"}}
	seconds := map[string]float64{"x": 1, "y": 1, "z": 1, "w": 1}
	first := fmt.Sprint(ids(Part{Index: 1, Count: 2}.Pick(cases, seconds)))
	for range 20 {
		if again := fmt.Sprint(ids(Part{Index: 1, Count: 2}.Pick(cases, seconds))); again != first {
			t.Fatalf("part 1/2 was %s, then %s", first, again)
		}
	}
}

func position(cases []*Case, c *Case) int {
	for i, other := range cases {
		if other == c {
			return i
		}
	}
	return -1
}

func ids(cases []*Case) []string {
	var out []string
	for _, c := range cases {
		out = append(out, c.ID)
	}
	return out
}
