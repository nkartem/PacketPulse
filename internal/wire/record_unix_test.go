//go:build darwin || linux

package wire

import (
	"io/fs"
	"syscall"
	"testing"
)

type fakeInfo struct {
	fs.FileInfo
	st syscall.Stat_t
}

func (f fakeInfo) Sys() any { return &f.st }

// Файл root в папке пользователя не отдаём, даже если у него одно имя.
func TestSameOwner(t *testing.T) {
	user, root := fakeInfo{st: syscall.Stat_t{Uid: 501}}, fakeInfo{st: syscall.Stat_t{Uid: 0}}
	if sameOwner(root, user) || sameOwner(user, root) || !sameOwner(user, user) || !sameOwner(root, root) {
		t.Error("хозяин файла и папки должен совпадать")
	}
}
