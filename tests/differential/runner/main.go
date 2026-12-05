package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/kekawia/net-switch/tests/testsupport"
	"os"
	"time"
)

func main() {
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 4*1024*1024)
	writer := bufio.NewWriter(os.Stdout)
	defer writer.Flush()
	for scanner.Scan() {
		var request struct {
			testsupport.Call
			Timezone string `json:"timezone"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if request.Name == "zoneTransitions" {
			result, err := zoneTransitions(request.Args)
			if err == nil {
				err = json.NewEncoder(writer).Encode(result)
			}
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			continue
		}
		runner := testsupport.New()
		if request.Timezone != "" {
			location, err := time.LoadLocation(request.Timezone)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			runner.Location = location
		}
		result, _ := runner.Call(request.Call)
		if err := json.NewEncoder(writer).Encode(result); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := scanner.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// zoneTransitions reports the clock rules this runner has for a zone between
// two instants (Unix milliseconds): the UTC offset in seconds at the first,
// then every change. Go reads the system's time-zone files on Linux, while
// Node uses the copy built into it, so a country that changes its rules can
// make the two disagree with no change in either program.
func zoneTransitions(args []json.RawMessage) (any, error) {
	var zone string
	var from, to int64
	if len(args) != 3 {
		return nil, fmt.Errorf("zoneTransitions wants zone, from and to, got %d arguments", len(args))
	}
	for i, target := range []any{&zone, &from, &to} {
		if err := json.Unmarshal(args[i], target); err != nil {
			return nil, err
		}
	}
	location, err := time.LoadLocation(zone)
	if err != nil {
		return nil, err
	}
	at := time.UnixMilli(from).In(location)
	_, offset := at.Zone()
	changes := [][2]int64{}
	for {
		_, end := at.ZoneBounds()
		if end.IsZero() || end.UnixMilli() > to {
			break
		}
		at = end.In(location)
		_, next := at.Zone()
		changes = append(changes, [2]int64{at.UnixMilli(), int64(next)})
	}
	return map[string]any{"offset": offset, "changes": changes}, nil
}
