//go:build !darwin && !linux

package wire

import "math"

func freeSpace(string) uint64 { return math.MaxUint64 }
