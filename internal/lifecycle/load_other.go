//go:build !windows

package lifecycle

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"time"
)

func readLoad() pcLoad {
	idle, total := processorTime(firstLine("/proc/stat"))
	return pcLoad{at: time.Now(), idle: idle, total: total, waiting: memoryWait(firstLine("/proc/pressure/memory"))}
}

// firstLine is "" where the kernel has no such file: some are built or
// started without memory pressure.
func firstLine(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	line, _ := bufio.NewReader(f).ReadString('\n')
	return line
}

// processorTime adds up the first line of /proc/stat: user, nice, system,
// idle, iowait, irq, softirq and steal. A processor waiting for a disk is idle.
// The fields after steal are already part of user and nice.
func processorTime(line string) (idle, total uint64) {
	fields := strings.Fields(line)
	if len(fields) < 9 || fields[0] != "cpu" {
		return 0, 0
	}
	for i, field := range fields[1:9] {
		n, err := strconv.ParseUint(field, 10, 64)
		if err != nil {
			return 0, 0
		}
		total += n
		if i == 3 || i == 4 {
			idle += n
		}
	}
	return idle, total
}

// memoryWait takes the total, in microseconds, from
// "some avg10=0.00 avg60=0.00 avg300=0.00 total=0".
func memoryWait(line string) time.Duration {
	if !strings.HasPrefix(line, "some ") {
		return 0
	}
	_, total, _ := strings.Cut(strings.TrimSpace(line), " total=")
	n, _ := strconv.ParseInt(total, 10, 64)
	return time.Duration(n) * time.Microsecond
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
