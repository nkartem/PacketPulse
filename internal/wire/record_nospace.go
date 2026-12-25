//go:build !darwin && !linux

package wire

import (
	"io/fs"
	"math"
)

func freeSpace(string) uint64 { return math.MaxUint64 }

const openSafe = 0

func ownedBy(fs.FileInfo, int) bool { return true }
func singleLink(fs.FileInfo) bool   { return true }
