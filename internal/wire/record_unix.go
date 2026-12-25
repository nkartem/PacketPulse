//go:build darwin || linux

package wire

import (
	"io/fs"
	"math"
	"os"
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

func owner(fi fs.FileInfo) (uid, gid int, ok bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, false
	}
	return int(st.Uid), int(st.Gid), true
}

func isMine(fi fs.FileInfo) bool {
	uid, _, ok := owner(fi)
	return ok && uid == os.Geteuid()
}

func sameOwner(a, b fs.FileInfo) bool {
	ua, _, ok1 := owner(a)
	ub, _, ok2 := owner(b)
	return ok1 && ok2 && ua == ub
}

// giveLike отдаёт файл хозяину папки. Не вышло — ошибка: чужой файл в папке
// пользователя потом нельзя отличить от подложенного.
func giveLike(f *os.File, dir fs.FileInfo) error {
	uid, gid, ok := owner(dir)
	if !ok || uid == os.Geteuid() {
		return nil
	}
	return f.Chown(uid, gid)
}

// singleLink: у файла одно имя, то есть это не жёсткая ссылка на чужой файл.
func singleLink(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Nlink == 1
}
