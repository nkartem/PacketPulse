//go:build !darwin && !linux

package wire

import (
	"io/fs"
	"math"
	"os"
)

func freeSpace(string) uint64 { return math.MaxUint64 }

const openSafe = 0

func isMine(fs.FileInfo) bool                  { return true }
func sameOwner(a, b fs.FileInfo) bool          { return true }
func singleLink(fs.FileInfo) bool              { return true }
func giveLike(f *os.File, _ fs.FileInfo) error { return nil }
