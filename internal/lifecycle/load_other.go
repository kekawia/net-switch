//go:build !windows

package lifecycle

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

// readProcessorTime adds up the first line of /proc/stat: user, nice, system,
// idle, iowait, irq, softirq and steal. A processor waiting for a disk is idle.
// The fields after steal are already part of user and nice.
func readProcessorTime() (t processorTime) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return t
	}
	defer f.Close()
	line, _ := bufio.NewReader(f).ReadString('\n')
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return t
	}
	for i, field := range fields[1:9] {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return processorTime{}
		}
		t.total += n
		if i == 3 || i == 4 {
			t.idle += n
		}
	}
	return t
}

// memoryLoad is the load average and available memory where /proc has them.
func memoryLoad() string {
	parts := []string{}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		if fields := strings.Fields(string(b)); len(fields) >= 3 {
			parts = append(parts, "load "+strings.Join(fields[:3], " "))
		}
	}
	if f, err := os.Open("/proc/meminfo"); err == nil {
		defer f.Close()
		s := bufio.NewScanner(f)
		for s.Scan() {
			fields := strings.Fields(s.Text())
			if len(fields) >= 2 && fields[0] == "MemAvailable:" {
				if kb, err := strconv.ParseFloat(fields[1], 64); err == nil {
					parts = append(parts, strconv.FormatFloat(kb/(1<<20), 'f', 1, 64)+" GB memory available")
				}
				break
			}
		}
	}
	if len(parts) == 0 {
		return "memory unknown"
	}
	return strings.Join(parts, ", ")
}
