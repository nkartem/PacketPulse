//go:build darwin || linux

package wire

import (
	"io/fs"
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

// openSafe: не идти по ссылке и не ждать, если вместо файла подложили канал.
const openSafe = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func ownedBy(fi fs.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uid >= 0 && int(st.Uid) == uid
}

// singleLink: у файла одно имя, то есть это не жёсткая ссылка на чужой файл.
func singleLink(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
