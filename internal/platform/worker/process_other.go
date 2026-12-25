//go:build !windows && !linux

package worker

import (
	"context"
	"fmt"
)

func RemoveImages(context.Context) error { return nil }

func Start(string, []string) (Process, error) {
	return nil, fmt.Errorf("restricted OS workers are not implemented on this platform yet")
}
