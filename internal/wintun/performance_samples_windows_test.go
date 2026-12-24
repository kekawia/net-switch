//go:build windows

package wintun

import (
	"errors"
	"fmt"
	"math"
	"strings"
)

type performanceSample struct {
	Status string   `json:"status"`
	Value  *float64 `json:"value"` // JSON null means absent, never zero throughput
	Error  string   `json:"error,omitempty"`
	Pair   int      `json:"pair"`
	Mode   string   `json:"mode"`
	Metric string   `json:"metric"`
	cause  error
}

func (s *performanceSample) finish(value float64, err error) {
	if err == nil && (value <= 0 || math.IsNaN(value) || math.IsInf(value, 0)) {
		err = fmt.Errorf("unusable measured value %g", value)
	}
	s.Status, s.Value, s.Error, s.cause = "valid", &value, "", nil
	if err != nil {
		s.Status, s.Value, s.Error, s.cause = "invalid", nil, err.Error(), err
	}
}

func newPerformanceSamples(pairs int, mode, metric string) []performanceSample {
	samples := make([]performanceSample, pairs)
	for i := range samples {
		samples[i] = performanceSample{Status: "invalid", Error: "sample not executed", Pair: i, Mode: mode, Metric: metric}
	}
	return samples
}

// referenceFault reports whether a sample of the signed DLL failed on the
// DLL's own account: its reader rejected a ring entry, or it delivered bytes
// that were never sent. Both are the 0.14.1 driver's defects seen through the
// official library. They are driver evidence and no measure of our session,
// so they are reported and never fail a comparison (the release gate approved
// on 2026-11-10). The in-process reference is our own reader and writer and
// is never excused.
func referenceFault(s performanceSample) bool { return referenceCause(s.Mode, s.cause) }

func referenceCause(mode string, err error) bool {
	return mode == "dll" && (errors.Is(err, ErrCorrupt) || errors.Is(err, errPayloadIntegrity))
}

// referenceOracleFault reports whether the TCP oracle's verdict on a fixture
// is only the signed DLL's wrong bytes, which its sample already reports. An
// oracle that could not see every byte is never excused, in any mode.
func referenceOracleFault(mode string, err error) bool {
	return referenceCause(mode, err) && !errors.Is(err, errDiagnosticIncomplete)
}

// firstLine is what a reference fault's log line shows of its error. A UDP
// client's error carries the client's whole output, whose test and result
// lines the integrity summary would read as this run's own; the full error is
// in the sample's JSON report.
func firstLine(err error) string {
	line, _, _ := strings.Cut(err.Error(), "\n")
	return line
}

// validPairs is how many of the matched pairs a ratio needs: nine of twelve.
// The others may be lost to reference faults.
func validPairs(pairs int) int { return (3*pairs + 3) / 4 }

var errTooFewPairs = errors.New("too few pairs for a ratio")

// pairedSampleRatios returns one ratio per pair whose two samples are valid.
// A pair whose DLL sample is a reference fault is left out; every other
// invalid sample fails the comparison, as does having too few pairs left.
func pairedSampleRatios(ours, dll []performanceSample, reference ...string) ([]float64, error) {
	mode := "dll"
	if len(reference) != 0 {
		mode = reference[0]
	}
	if len(ours) == 0 || len(ours) != len(dll) {
		return nil, fmt.Errorf("integrity-invalid comparison: incomplete matched pairs ours=%d DLL=%d", len(ours), len(dll))
	}
	var invalid error
	var a, b []float64
	for i := range ours {
		usable := true
		for _, side := range []struct {
			samples []performanceSample
			mode    string
		}{{ours, "ours"}, {dll, mode}} {
			s := side.samples[i]
			identified := s.Pair == i && s.Mode == side.mode && s.Metric == ours[0].Metric
			if identified && referenceFault(s) {
				usable = false
			} else if !identified || s.Status != "valid" || s.Value == nil || s.Error != "" {
				cause := s.cause
				if cause == nil {
					cause = fmt.Errorf("%s (status=%s, pair=%d, mode=%s, metric=%s)", s.Error, s.Status, s.Pair, s.Mode, s.Metric)
				}
				invalid = errors.Join(invalid, fmt.Errorf("pair=%d mode=%s metric=%s: %w", i, side.mode, s.Metric, cause))
				usable = false
			}
		}
		if usable {
			a, b = append(a, *ours[i].Value), append(b, *dll[i].Value)
		}
	}
	if invalid != nil {
		return nil, fmt.Errorf("integrity-invalid comparison: %w", invalid)
	}
	if len(a) < validPairs(len(ours)) {
		return nil, fmt.Errorf("integrity-invalid comparison: only %d of %d pairs are left after reference faults, fewer than %d: %w", len(a), len(ours), validPairs(len(ours)), errTooFewPairs)
	}
	ratios, err := pairedRatios(a, b)
	if err != nil {
		return nil, fmt.Errorf("integrity-invalid comparison: %w", err)
	}
	return ratios, nil
}

// balancedRatio judges the pairs that measured ours first and those that
// measured the reference first on their own, and returns the middle between the
// two medians. On GitHub's faster ARM64 machines whoever is measured second is
// 15 to 20% slower, and one median over all pairs then lands in either group by
// chance: our own session against itself scored 0.84 on 2026-12-24.
// pairedSampleRatios has checked the samples and leaves pairs of both kinds.
func balancedRatio(ours, reference []performanceSample) float64 {
	var byOrder [2][]float64
	for i := range ours {
		if ours[i].Value != nil && reference[i].Value != nil {
			byOrder[i%2] = append(byOrder[i%2], *ours[i].Value / *reference[i].Value)
		}
	}
	return math.Sqrt(median(byOrder[0]) * median(byOrder[1]))
}
