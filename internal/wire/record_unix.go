//go:build darwin || linux

package wire

import (
	"math"
	"syscall"
)

// freeSpace — свободное место на диске с этой папкой.
func freeSpace(dir string) uint64 {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return math.MaxUint64 // не узнали: пусть решает сама запись в файл
	}
	return uint64(st.Bavail) * uint64(st.Bsize)
}
